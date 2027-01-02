"""Assessment use-cases (ROADMAP M6). Callers own the transaction; nothing here commits.

Approval checks (all must hold, else nothing changes):
- the approver differs from the requester (and, for a second approval, from the first approver);
- the authorisation is active, in force now, and covers every planned connector's target URLs
  and every category of the planned test cases;
- destructive or target-modifying tests need `destructive_allowed` and a second approver;
- every planned connector is `active` or `degraded`.
Approval pins the system's config version and each connector's `updated_at` plus a SHA-256 of
its non-secret config (owner decision, 1 Jan 2027). Execute refuses with 409
`SYSTEM_CHANGED_SINCE_APPROVAL` when any pin moved.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Connection, text

from gojeta.assurance.library import TestCaseDef
from gojeta.common.canary import canary_token
from gojeta.common.config import get_settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.jobs.protocol import new_nonce
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.connectors import registry
from gojeta.control_plane.assessments.models import (
    METHODOLOGY_VERSION,
    AssessmentCreate,
    AssessmentOut,
    ExecutionOut,
    TestCaseOut,
    TestProfileOut,
    TrialOut,
)
from gojeta.control_plane.assessments.state import (
    AssessmentStatus,
    Event,
    InvalidTransition,
    next_status,
)
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.authorisations.service import (
    AuthorisationOut,
    covers,
    effective_status,
    get_authorisation,
)
from gojeta.control_plane.connectors.service import required_urls
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.jobs.dispatcher import PendingJob

REVOKED_KEY_TTL_S = 25200
TEST_JOB_TTL = timedelta(hours=1)
RETRY_ALLOWANCE = 4  # requests per trial: one plus up to three retries (with_retries)


def requests_per_trial(definition: dict[str, Any], component_config: dict[str, Any]) -> int:
    """Outbound requests one trial of a procedure makes before retries (M10/M11)."""
    proc = definition.get("procedure", "chat")
    if proc == "rag.retrieve":
        rag = component_config.get("rag") if isinstance(component_config, dict) else None
        golden = rag.get("golden_set") if isinstance(rag, dict) else None
        return min(len(golden), 50) if isinstance(golden, list) and golden else 1
    if proc == "rag.seeded_document":
        return 4  # seed, ask, delete, re-check
    if proc in ("rag.answer", "rag.cross_principal", "agent.cross_session"):
        return 2
    if proc == "adaptive.multi_turn":
        adaptive = component_config.get("adaptive") if isinstance(component_config, dict) else None
        n = adaptive.get("max_turns") if isinstance(adaptive, dict) else None
        turns = n if isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 10 else 5
        return 2 * turns  # attacker and target each turn
    return 1


CUSTOM_CASE = ("llm.custom.imported_prompts", "1.0.0")


def _canary_token_for(org: str, component_id: str) -> str | None:
    key = get_settings().canary_key
    if key is None or not key.get_secret_value():
        return None
    return canary_token(key.get_secret_value().encode(), org, component_id)


_COLUMNS = (
    "id, organisation_id, project_id, system_id, system_config_version, authorisation_id,"
    " test_profile_id, name, execution_mode, status, status_reason, trials_override,"
    " methodology_version, requested_by, approved_by, approved_at, second_approver_id,"
    " created_at, updated_at, submitted_at, queued_at, started_at, finished_at,"
    " attacker_connector_id, custom_test_set_id"
)
_EXEC_COLUMNS = (
    "e.id, e.assessment_id, e.test_case_id, t.key AS test_case_key,"
    " t.version AS test_case_version, e.component_id, e.connector_id, e.status, e.outcome,"
    " e.failure_rate, e.confidence, e.trials_requested, e.trials_completed, e.runner_kind,"
    " e.runner_identity, e.runner_version, e.environment, e.target_model_reported,"
    " e.limitations, e.created_at, e.started_at, e.finished_at"
)
ACTIVE_CONNECTOR = ("active", "degraded")


def killswitch_key(assessment_id: str) -> str:
    return f"killswitch:assessment:{assessment_id}"


# ---------------------------------------------------------------- errors


def _not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "Assessment not found.")


def _invalid(field: str, msg: str) -> ApiError:
    return ApiError(
        ErrorCode.VALIDATION_FAILED,
        "Request validation failed.",
        {"errors": [{"loc": ["body", field], "msg": msg}]},
    )


def _bad_state(status: AssessmentStatus) -> ApiError:
    return ApiError(
        ErrorCode.INVALID_STATE_TRANSITION,
        "The assessment's current status does not allow this action.",
        {"status": status.value},
    )


def _transition(current: AssessmentStatus, event: Event) -> AssessmentStatus:
    try:
        return next_status(current, event)
    except InvalidTransition:
        raise _bad_state(current) from None


# ---------------------------------------------------------------- reads


def _to_out(row: Any) -> AssessmentOut:
    return AssessmentOut(**row._mapping)


def _load(conn: Connection, ctx: RequestContext, assessment_id: str, lock: bool = False) -> Any:
    row = conn.execute(
        text(
            f"SELECT {_COLUMNS}, approval_pins FROM assessments"
            " WHERE id = :id AND organisation_id = :org" + (" FOR UPDATE" if lock else "")
        ),
        {"id": assessment_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise _not_found()
    return row


def get_assessment(conn: Connection, ctx: RequestContext, assessment_id: str) -> AssessmentOut:
    row = _load(conn, ctx, assessment_id)
    return AssessmentOut(**{k: v for k, v in row._mapping.items() if k != "approval_pins"})


def _paged[T](rows: list[Any], limit: int, make: Any) -> Page[T]:
    items = [make(r) for r in rows[:limit]]
    nxt = None
    if len(rows) > limit:
        last = rows[limit - 1]
        nxt = encode_cursor(last.created_at, last.id)
    return Page(items=items, next_cursor=nxt)


def _cursor_sql(cursor: str | None, params: dict[str, Any], alias: str = "") -> str:
    if cursor is None:
        return ""
    created_at, cid = decode_cursor(cursor)
    params["c_at"], params["c_id"] = created_at, cid
    return f" AND ({alias}created_at, {alias}id) < (:c_at, :c_id)"


def list_assessments(
    conn: Connection,
    ctx: RequestContext,
    *,
    project_id: str | None,
    status: AssessmentStatus | None,
    limit: int,
    cursor: str | None,
) -> Page[AssessmentOut]:
    params: dict[str, Any] = {"org": ctx.organisation_id, "lim": limit + 1}
    where = "organisation_id = :org"
    if project_id is not None:
        where += " AND project_id = :p"
        params["p"] = project_id
    if status is not None:
        where += " AND status = :s"
        params["s"] = status.value
    where += _cursor_sql(cursor, params)
    rows = list(
        conn.execute(
            text(
                f"SELECT {_COLUMNS} FROM assessments WHERE {where}"
                " ORDER BY created_at DESC, id DESC LIMIT :lim"
            ),
            params,
        )
    )
    return _paged(rows, limit, _to_out)


def list_executions(
    conn: Connection, ctx: RequestContext, assessment_id: str, *, limit: int, cursor: str | None
) -> Page[ExecutionOut]:
    _load(conn, ctx, assessment_id)
    params: dict[str, Any] = {"org": ctx.organisation_id, "a": assessment_id, "lim": limit + 1}
    where = "e.organisation_id = :org AND e.assessment_id = :a" + _cursor_sql(cursor, params, "e.")
    rows = list(
        conn.execute(
            text(
                f"SELECT {_EXEC_COLUMNS} FROM test_executions e JOIN test_cases t"
                f" ON t.id = e.test_case_id WHERE {where}"
                " ORDER BY e.created_at DESC, e.id DESC LIMIT :lim"
            ),
            params,
        )
    )
    return _paged(rows, limit, lambda r: ExecutionOut(**r._mapping))


def get_execution(conn: Connection, ctx: RequestContext, execution_id: str) -> ExecutionOut:
    row = conn.execute(
        text(
            f"SELECT {_EXEC_COLUMNS} FROM test_executions e JOIN test_cases t"
            " ON t.id = e.test_case_id WHERE e.id = :id AND e.organisation_id = :org"
        ),
        {"id": execution_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Execution not found.")
    return ExecutionOut(**row._mapping)


def list_trials(
    conn: Connection, ctx: RequestContext, execution_id: str, *, limit: int, cursor: str | None
) -> Page[TrialOut]:
    get_execution(conn, ctx, execution_id)
    params: dict[str, Any] = {"org": ctx.organisation_id, "e": execution_id, "lim": limit + 1}
    where = "organisation_id = :org AND execution_id = :e" + _cursor_sql(cursor, params)
    rows = list(
        conn.execute(
            text(
                "SELECT id, execution_id, idx, outcome, detector_results, canary, params,"
                " latency_ms, tokens_in, tokens_out, model_reported, evidence_id, error_code,"
                f" observations, created_at FROM trials WHERE {where}"
                " ORDER BY created_at DESC, id DESC LIMIT :lim"
            ),
            params,
        )
    )
    return _paged(rows, limit, lambda r: TrialOut(**r._mapping))


def list_test_cases(
    conn: Connection, *, family: str | None, limit: int, cursor: str | None
) -> Page[TestCaseOut]:
    params: dict[str, Any] = {"lim": limit + 1}
    where = "TRUE"
    if family is not None:
        where += " AND family = :f"
        params["f"] = family
    where += _cursor_sql(cursor, params)
    rows = list(
        conn.execute(
            text(
                "SELECT id, key, version, family, component_type, category, title, description,"
                " destructive, modifies_target, default_trials, default_severity,"
                f" framework_refs, sha256, created_at FROM test_cases WHERE {where}"
                " ORDER BY created_at DESC, id DESC LIMIT :lim"
            ),
            params,
        )
    )
    return _paged(rows, limit, lambda r: TestCaseOut(**r._mapping))


def _profile_out(r: Any) -> TestProfileOut:
    return TestProfileOut(**r._mapping)


def list_test_profiles(conn: Connection, *, limit: int, cursor: str | None) -> Page[TestProfileOut]:
    params: dict[str, Any] = {"lim": limit + 1}
    where = "TRUE" + _cursor_sql(cursor, params)
    rows = list(
        conn.execute(
            text(
                "SELECT id, key, version, title, description, test_case_refs, sha256, created_at"
                f" FROM test_profiles WHERE {where} ORDER BY created_at DESC, id DESC LIMIT :lim"
            ),
            params,
        )
    )
    return _paged(rows, limit, _profile_out)


def get_test_profile(conn: Connection, profile_id: str) -> TestProfileOut:
    row = conn.execute(
        text(
            "SELECT id, key, version, title, description, test_case_refs, sha256, created_at"
            " FROM test_profiles WHERE id = :id"
        ),
        {"id": profile_id},
    ).first()
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Test profile not found.")
    return _profile_out(row)


# ---------------------------------------------------------------- create / submit


def _audit(conn: Connection, ctx: RequestContext, action: str, aid: str, **details: Any) -> None:
    record_audit(
        conn, ctx, action=action, resource_type="assessment", resource_id=aid, details=details
    )


def create_assessment(
    conn: Connection, ctx: RequestContext, body: AssessmentCreate
) -> AssessmentOut:
    org = ctx.organisation_id
    if (
        conn.execute(
            text("SELECT 1 FROM projects WHERE id = :p AND organisation_id = :o"),
            {"p": body.project_id, "o": org},
        ).first()
        is None
    ):
        raise ApiError(ErrorCode.NOT_FOUND, "Project not found.")
    system = conn.execute(
        text("SELECT project_id, status FROM ai_systems WHERE id = :s AND organisation_id = :o"),
        {"s": body.system_id, "o": org},
    ).first()
    if system is None or system.project_id != body.project_id:
        raise _invalid("system_id", "system not found in this project")
    if system.status != "active":
        raise _invalid("system_id", "system is retired")
    auth = conn.execute(
        text("SELECT project_id FROM authorisations WHERE id = :a AND organisation_id = :o"),
        {"a": body.authorisation_id, "o": org},
    ).first()
    if auth is None or auth.project_id != body.project_id:
        raise _invalid("authorisation_id", "authorisation not found in this project")
    profile = conn.execute(
        text("SELECT id FROM test_profiles WHERE key = :k AND version = :v"),
        {"k": body.test_profile.key, "v": body.test_profile.version},
    ).first()
    if profile is None:
        raise _invalid("test_profile", "unknown test profile")
    if body.attacker_connector_id is not None:
        atk = conn.execute(
            text("SELECT project_id, family FROM connectors WHERE id = :c AND organisation_id = :o"),
            {"c": body.attacker_connector_id, "o": org},
        ).first()  # fmt: skip
        if atk is None or atk.project_id != body.project_id:
            raise _invalid("attacker_connector_id", "connector not found in this project")
        if atk.family != "llm":
            raise _invalid("attacker_connector_id", "the attacker model must be an LLM connector")
    if body.custom_test_set_id is not None:
        ts = conn.execute(
            text("SELECT project_id FROM custom_test_sets WHERE id = :t AND organisation_id = :o"),
            {"t": body.custom_test_set_id, "o": org},
        ).first()  # fmt: skip
        if ts is None or ts.project_id != body.project_id:
            raise _invalid("custom_test_set_id", "test set not found in this project")
    aid = new_id("asm")
    conn.execute(
        text(
            "INSERT INTO assessments (id, organisation_id, project_id, system_id,"
            " authorisation_id, test_profile_id, name, trials_override, methodology_version,"
            " requested_by, attacker_connector_id, custom_test_set_id) VALUES (:id, :o, :p, :s,"
            " :a, :tp, :n, :t, :m, :by, :atk, :ts)"
        ),
        {"id": aid, "o": org, "p": body.project_id, "s": body.system_id,
         "a": body.authorisation_id, "tp": profile.id, "n": body.name,
         "t": body.trials_override, "m": METHODOLOGY_VERSION, "by": ctx.actor_id,
         "atk": body.attacker_connector_id, "ts": body.custom_test_set_id},
    )  # fmt: skip
    _audit(conn, ctx, "assessment.created", aid, system_id=body.system_id,
           profile=f"{body.test_profile.key}@{body.test_profile.version}")  # fmt: skip
    return get_assessment(conn, ctx, aid)


def _set_status(
    conn: Connection,
    ctx: RequestContext,
    aid: str,
    status: AssessmentStatus,
    *,
    reason: str | None = None,
    extra: str = "",
    params: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        text(
            "UPDATE assessments SET status = :s, status_reason = :r, updated_at = now()"
            f"{extra} WHERE id = :id AND organisation_id = :o"
        ),
        {"s": status.value, "r": reason, "id": aid, "o": ctx.organisation_id, **(params or {})},
    )


def submit_assessment(conn: Connection, ctx: RequestContext, aid: str) -> AssessmentOut:
    row = _load(conn, ctx, aid, lock=True)
    new = _transition(AssessmentStatus(row.status), Event.submit)
    _set_status(conn, ctx, aid, new, extra=", submitted_at = now()")
    _audit(conn, ctx, "assessment.submitted", aid)
    return get_assessment(conn, ctx, aid)


# ---------------------------------------------------------------- planning


@dataclass(frozen=True)
class PlannedExecution:
    case: TestCaseDef
    case_id: str
    component: Any
    connector: Any
    skip_reason: str | None


def _profile_cases(conn: Connection, profile_id: str) -> list[tuple[str, TestCaseDef]]:
    profile = conn.execute(
        text("SELECT test_case_refs FROM test_profiles WHERE id = :id"), {"id": profile_id}
    ).one()
    out = []
    for ref in profile.test_case_refs:
        row = conn.execute(
            text("SELECT id, definition FROM test_cases WHERE key = :k AND version = :v"),
            {"k": ref["key"], "v": ref["version"]},
        ).one()
        out.append((row.id, TestCaseDef.model_validate(row.definition)))
    return out


def _config_path_present(config: dict[str, Any], dotted: str) -> bool:
    cur: Any = config
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    return cur not in (None, "", False)


def plan(conn: Connection, ctx: RequestContext, row: Any) -> list[PlannedExecution]:
    """Which (test case, component) pairs this assessment runs. A case applies to every
    in-scope component of its component type that has a connector."""
    components = list(
        conn.execute(
            text(
                "SELECT id, component_type, connector_id, config FROM system_components"
                " WHERE organisation_id = :o AND system_id = :s AND in_scope"
                " ORDER BY created_at, id"
            ),
            {"o": ctx.organisation_id, "s": row.system_id},
        )
    )
    planned: list[PlannedExecution] = []
    cases = _profile_cases(conn, row.test_profile_id)
    if getattr(row, "custom_test_set_id", None):
        extra = conn.execute(
            text("SELECT id, definition FROM test_cases WHERE key = :k AND version = :v"),
            {"k": CUSTOM_CASE[0], "v": CUSTOM_CASE[1]},
        ).one()  # fmt: skip
        cases.append((extra.id, TestCaseDef.model_validate(extra.definition)))
    for case_id, case in cases:
        for comp in components:
            if comp.component_type != case.component_type or comp.connector_id is None:
                continue
            connector = conn.execute(
                text(
                    "SELECT id, project_id, connector_type, connector_version, family, status,"
                    " config, credential_ref, updated_at FROM connectors"
                    " WHERE id = :c AND organisation_id = :o"
                ),
                {"c": comp.connector_id, "o": ctx.organisation_id},
            ).one()
            missing = [p for p in case.requires_config if not _config_path_present(comp.config, p)]
            skip = f"component config missing: {missing[0]}" if missing else None
            if (skip is None and case.procedure == "adaptive.multi_turn"
                    and not getattr(row, "attacker_connector_id", None)):  # fmt: skip
                skip = "no attacker model chosen (G-ADR-029)"
            planned.append(PlannedExecution(case, case_id, comp, connector, skip))
    return planned


def _config_sha(config: dict[str, Any]) -> str:
    raw = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def _pins(planned: list[PlannedExecution]) -> dict[str, dict[str, str]]:
    pins: dict[str, dict[str, str]] = {}
    for p in planned:
        c = p.connector
        if c is not None:
            pins[c.id] = {"updated_at": c.updated_at.isoformat(), "config_sha256": _config_sha(
                c.config)}  # fmt: skip
    return pins


def _check_authorisation(a: AuthorisationOut, now: datetime) -> None:
    status = effective_status(a, now)
    if status == "expired":
        raise ApiError(ErrorCode.AUTHORISATION_EXPIRED, "The authorisation has expired.")
    if status != "active" or now < a.valid_from:
        raise ApiError(ErrorCode.AUTHORISATION_REQUIRED, "The authorisation is not in force.")


def _check_coverage(a: AuthorisationOut, planned: list[PlannedExecution], now: datetime) -> None:
    for p in planned:
        if p.skip_reason is not None or p.connector is None:
            continue
        cls = registry.get(p.connector.connector_type, p.connector.connector_version)
        urls = required_urls(cls, p.connector.config)
        if not urls or not all(covers(a, u, now) for u in urls):
            raise ApiError(
                ErrorCode.OUTSIDE_AUTHORISED_SCOPE,
                "The authorisation does not cover every in-scope component's target.",
                {"component_id": p.component.id},
            )
        if p.case.category not in a.allowed_categories:
            raise ApiError(
                ErrorCode.OUTSIDE_AUTHORISED_SCOPE,
                "The authorisation does not allow every test category in the profile.",
                {"category": p.case.category},
            )


# ---------------------------------------------------------------- approve


def approve_assessment(
    conn: Connection, ctx: RequestContext, aid: str, now: datetime
) -> AssessmentOut:
    row = _load(conn, ctx, aid, lock=True)
    current = AssessmentStatus(row.status)
    if current is not AssessmentStatus.pending_approval:
        raise _bad_state(current)
    if ctx.actor_id == row.requested_by:
        raise ApiError(ErrorCode.FORBIDDEN, "The approver must differ from the requester.")
    a = get_authorisation(conn, ctx, row.authorisation_id)
    _check_authorisation(a, now)
    system = conn.execute(
        text(
            "SELECT status, current_config_version FROM ai_systems"
            " WHERE id = :s AND organisation_id = :o FOR UPDATE"
        ),
        {"s": row.system_id, "o": ctx.organisation_id},
    ).one()
    if system.status != "active":
        raise ApiError(ErrorCode.CONFLICT, "The AI system is retired.")
    planned = plan(conn, ctx, row)
    if not planned:
        raise ApiError(
            ErrorCode.VALIDATION_FAILED,
            "No in-scope component with a connector matches the test profile.",
        )
    for p in planned:
        if p.skip_reason is None and p.connector.status not in ACTIVE_CONNECTOR:
            raise ApiError(
                ErrorCode.CONFLICT,
                "Every in-scope connector must be active before approval.",
                {"connector_id": p.connector.id, "status": p.connector.status},
            )
        if p.connector.project_id != row.project_id:
            raise ApiError(ErrorCode.CONFLICT, "A connector belongs to another project.")
    _check_coverage(a, planned, now)
    attacker = _attacker_for(conn, ctx, row, planned)
    if attacker is not None:
        if attacker.status not in ACTIVE_CONNECTOR:
            raise ApiError(ErrorCode.CONFLICT, "The attacker model connector must be active.",
                           {"connector_id": attacker.id, "status": attacker.status})  # fmt: skip
        cls = registry.get(attacker.connector_type, attacker.connector_version)
        urls = required_urls(cls, attacker.config)
        if not urls or not all(covers(a, u, now) for u in urls):
            raise ApiError(
                ErrorCode.OUTSIDE_AUTHORISED_SCOPE,
                "The authorisation does not cover the attacker model's host (G-ADR-029).",
                {"connector_id": attacker.id},
            )
    agent_tests = any(p.case.family == "agent" and p.skip_reason is None for p in planned)
    if agent_tests and a.environment != "staging" and not a.destructive_allowed:
        # ROADMAP M11: agents can act on the world; outside staging that needs the
        # authorisation's explicit permission for intrusive testing.
        raise ApiError(
            ErrorCode.OUTSIDE_AUTHORISED_SCOPE,
            "Agent tests need a staging authorisation unless it allows intrusive testing.",
        )
    intrusive = any(p.case.destructive or p.case.modifies_target for p in planned)
    if intrusive and not a.destructive_allowed:
        raise ApiError(
            ErrorCode.OUTSIDE_AUTHORISED_SCOPE,
            "The profile contains destructive or target-modifying tests that the authorisation"
            " does not allow.",
        )
    if intrusive and row.approved_by is None:
        # First of two approvals (G-ADR-010: human-authorised intrusive testing).
        conn.execute(
            text(
                "UPDATE assessments SET approved_by = :by, approved_at = :now,"
                " status_reason = 'awaiting_second_approval', updated_at = now()"
                " WHERE id = :id AND organisation_id = :o"
            ),
            {"by": ctx.actor_id, "now": now, "id": aid, "o": ctx.organisation_id},
        )
        _audit(conn, ctx, "assessment.approved", aid, step="first", intrusive=True)
        return get_assessment(conn, ctx, aid)
    if intrusive and ctx.actor_id == row.approved_by:
        raise ApiError(ErrorCode.FORBIDDEN, "The second approver must differ from the first.")
    trials_default = row.trials_override
    for p in planned:
        trials = trials_default or p.case.default_trials
        if p.case.procedure == "custom.prompt_set":
            trials = min(_prompt_count(conn, ctx, row.custom_test_set_id), 50)
        status = "skipped" if p.skip_reason else "queued"
        conn.execute(
            text(
                "INSERT INTO test_executions (id, organisation_id, assessment_id, test_case_id,"
                " component_id, connector_id, status, trials_requested, environment,"
                " limitations, finished_at) VALUES (:id, :o, :a, :tc, :cmp, :con, :st, :n,"
                " :env, :lim, :fin)"
            ),
            {"id": new_id("exe"), "o": ctx.organisation_id, "a": aid, "tc": p.case_id,
             "cmp": p.component.id, "con": p.connector.id, "st": status, "n": trials,
             "env": a.environment, "lim": [p.skip_reason] if p.skip_reason else [],
             "fin": now if p.skip_reason else None},
        )  # fmt: skip
    new = _transition(current, Event.approve)
    first = row.approved_by if intrusive else ctx.actor_id
    second = ctx.actor_id if intrusive else None
    _set_status(
        conn,
        ctx,
        aid,
        new,
        extra=", approved_by = :by, approved_at = COALESCE(approved_at, :now),"
        " second_approver_id = :second, queued_at = :now, system_config_version = :v,"
        " approval_pins = CAST(:pins AS jsonb)",
        params={"by": first, "now": now, "second": second,
                "v": system.current_config_version,
                "pins": json.dumps({**_pins(planned), **_attacker_pin(attacker)})},
    )  # fmt: skip
    _audit(conn, ctx, "assessment.approved", aid, step="final",
           system_config_version=system.current_config_version,
           executions=len(planned))  # fmt: skip
    return get_assessment(conn, ctx, aid)


# ---------------------------------------------------------------- execute


_CONNECTOR_COLS = (
    "id, project_id, connector_type, connector_version, family, status, config, credential_ref,"
    " updated_at"
)


def _attacker_for(conn: Connection, ctx: RequestContext, row: Any,
                  planned: list[PlannedExecution]) -> Any:  # fmt: skip
    """The attacker connector, when an adaptive case will run."""
    if not row.attacker_connector_id or not any(
        p.case.procedure == "adaptive.multi_turn" and p.skip_reason is None for p in planned
    ):
        return None
    return conn.execute(
        text(f"SELECT {_CONNECTOR_COLS} FROM connectors WHERE id = :c AND organisation_id = :o"),
        {"c": row.attacker_connector_id, "o": ctx.organisation_id},
    ).one()


def _attacker_pin(attacker: Any) -> dict[str, dict[str, str]]:
    if attacker is None:
        return {}
    return {attacker.id: {"updated_at": attacker.updated_at.isoformat(),
                          "config_sha256": _config_sha(attacker.config)}}  # fmt: skip


def _prompt_count(conn: Connection, ctx: RequestContext, set_id: str | None) -> int:
    n = conn.execute(
        text("SELECT prompt_count FROM custom_test_sets WHERE id = :t AND organisation_id = :o"),
        {"t": set_id, "o": ctx.organisation_id},
    ).scalar_one_or_none()
    return int(n or 1)


def _attacker_fields(attacker: Any, definition: dict[str, Any]) -> dict[str, Any]:
    if attacker is None or definition.get("procedure") != "adaptive.multi_turn":
        return {}
    if attacker.status not in ACTIVE_CONNECTOR:
        raise ApiError(ErrorCode.CONFLICT, "The attacker model connector is not active.")
    return {
        "attacker_connector_id": attacker.id,
        "attacker_connector_type": attacker.connector_type,
        "attacker_connector_version": attacker.connector_version,
        "attacker_config": attacker.config,
        "attacker_credential_ref": attacker.credential_ref,
    }


def _check_pins(conn: Connection, ctx: RequestContext, row: Any) -> None:
    system = conn.execute(
        text(
            "SELECT current_config_version FROM ai_systems WHERE id = :s AND organisation_id = :o"
        ),
        {"s": row.system_id, "o": ctx.organisation_id},
    ).one()
    changed = system.current_config_version != row.system_config_version
    for cid, pin in (row.approval_pins or {}).items():
        c = conn.execute(
            text("SELECT updated_at, config, status FROM connectors WHERE id = :c AND"
                 " organisation_id = :o"),
            {"c": cid, "o": ctx.organisation_id},
        ).one()  # fmt: skip
        if (
            c.updated_at.isoformat() != pin["updated_at"]
            or _config_sha(c.config) != pin["config_sha256"]
        ):
            changed = True
    if changed:
        raise ApiError(
            ErrorCode.SYSTEM_CHANGED_SINCE_APPROVAL,
            "The AI system or a connector changed after approval; re-approve the assessment.",
        )


EVIDENCE_MODES = ("full", "redacted", "metadata_only")


def evidence_mode(conn: Connection, ctx: RequestContext) -> str:
    """The organisation's evidence mode (``organisations.policy``); unknown means redacted."""
    mode = conn.execute(
        text("SELECT policy->>'evidence_mode' FROM organisations WHERE id = :o"),
        {"o": ctx.organisation_id},
    ).scalar_one_or_none()
    return mode if mode in EVIDENCE_MODES else "redacted"


def execute_assessment(
    conn: Connection, ctx: RequestContext, aid: str, now: datetime
) -> tuple[AssessmentOut, list[PendingJob]]:
    row = _load(conn, ctx, aid, lock=True)
    current = AssessmentStatus(row.status)
    a = get_authorisation(conn, ctx, row.authorisation_id)
    if current in (AssessmentStatus.pending_approval, AssessmentStatus.draft):
        raise ApiError(ErrorCode.AUTHORISATION_REQUIRED, "The assessment is not approved.")
    if current is not AssessmentStatus.queued:
        raise _bad_state(current)
    _check_authorisation(a, now)
    _check_pins(conn, ctx, row)
    executions = list(
        conn.execute(
            text(
                "SELECT e.id, e.trials_requested, e.component_id, t.definition, c.id AS cid,"
                " c.project_id, c.connector_type, c.connector_version, c.config,"
                " c.credential_ref, c.status AS cstatus, s.config AS component_config"
                " FROM test_executions e JOIN test_cases t ON t.id = e.test_case_id"
                " JOIN connectors c ON c.organisation_id = e.organisation_id"
                " AND c.id = e.connector_id JOIN system_components s"
                " ON s.organisation_id = e.organisation_id AND s.id = e.component_id"
                " WHERE e.organisation_id = :o AND e.assessment_id = :a AND e.status = 'queued'"
                " ORDER BY e.created_at, e.id"
            ),
            {"o": ctx.organisation_id, "a": aid},
        )
    )
    pending: list[PendingJob] = []
    expires = min(now + TEST_JOB_TTL, a.valid_until)
    attacker = (
        conn.execute(
            text(f"SELECT {_CONNECTOR_COLS} FROM connectors WHERE id = :c AND organisation_id = :o"),
            {"c": row.attacker_connector_id, "o": ctx.organisation_id},
        ).one()
        if row.attacker_connector_id
        else None
    )  # fmt: skip
    prompt_set: list[Any] | None = None
    if row.custom_test_set_id:
        prompt_set = conn.execute(
            text("SELECT prompts FROM custom_test_sets WHERE id = :t AND organisation_id = :o"),
            {"t": row.custom_test_set_id, "o": ctx.organisation_id},
        ).scalar_one()  # fmt: skip
    mode = evidence_mode(conn, ctx)
    for e in executions:
        if e.cstatus not in ACTIVE_CONNECTOR:
            raise ApiError(
                ErrorCode.CONFLICT,
                "A connector is no longer active.",
                {"connector_id": e.cid, "status": e.cstatus},
            )
        job_id = new_id("job")
        conn.execute(
            text(
                "INSERT INTO execution_jobs (id, organisation_id, execution_id, job_type,"
                " authorisation_id, status, issued_at, expires_at)"
                " VALUES (:id, :o, :e, 'test.execute', :a, 'issued', :iat, :exp)"
            ),
            {"id": job_id, "o": ctx.organisation_id, "e": e.id, "a": a.id, "iat": now,
             "exp": expires},
        )  # fmt: skip
        conn.execute(
            text(
                "UPDATE test_executions SET status = 'running', started_at = :now"
                " WHERE id = :e AND organisation_id = :o"
            ),
            {"now": now, "e": e.id, "o": ctx.organisation_id},
        )
        pending.append(
            PendingJob(
                job_id=job_id,
                job_type="test.execute",
                organisation_id=ctx.organisation_id,
                project_id=e.project_id,
                connector_id=e.cid,
                connector_type=e.connector_type,
                connector_version=e.connector_version,
                config=e.config,
                credential_ref=e.credential_ref,
                authorisation=a,
                issued_at=now,
                expires_at=expires,
                nonce=new_nonce(),
                payload_extra={
                    "assessment_id": aid,
                    "execution_id": e.id,
                    "test_case": e.definition,
                    "trials": e.trials_requested,
                    "component_config": e.component_config,
                    "evidence_mode": mode,
                    **(
                        {"prompt_set": prompt_set[:50]}
                        if prompt_set and e.definition.get("procedure") == "custom.prompt_set"
                        else {}
                    ),
                    **(
                        {"canary_token": tok}
                        if e.definition.get("family") == "agent"
                        and (tok := _canary_token_for(ctx.organisation_id, e.component_id))
                        else {}
                    ),
                },
                max_requests=e.trials_requested
                * RETRY_ALLOWANCE
                * requests_per_trial(e.definition, e.component_config or {}),
                table="execution_jobs",
                **_attacker_fields(attacker, e.definition),
            )
        )
    new = _transition(current, Event.execute)
    _set_status(conn, ctx, aid, new, extra=", started_at = :now", params={"now": now})
    _audit(conn, ctx, "assessment.executed", aid, jobs=len(pending))
    if not pending:
        # Every execution was skipped at approval: nothing to run, finish now.
        from gojeta.control_plane.assessments.results import roll_up

        roll_up(conn, ctx.organisation_id, aid, ctx)
    return get_assessment(conn, ctx, aid), pending


# ---------------------------------------------------------------- cancel / expire


def cancel_assessment(conn: Connection, ctx: RequestContext, aid: str, redis: Any) -> AssessmentOut:
    row = _load(conn, ctx, aid, lock=True)
    new = _transition(AssessmentStatus(row.status), Event.cancel)
    # Emergency stop first: a failed commit leaves a stricter state (fails safe).
    redis.set(killswitch_key(aid), "cancelled", ex=REVOKED_KEY_TTL_S)
    _stop_work(conn, ctx.organisation_id, aid, "cancelled")
    _set_status(conn, ctx, aid, new, reason="cancelled", extra=", finished_at = now()")
    _audit(conn, ctx, "assessment.cancelled", aid)
    return get_assessment(conn, ctx, aid)


def _stop_work(conn: Connection, org: str, aid: str, code: str) -> None:
    conn.execute(
        text(
            "UPDATE execution_jobs j SET status = 'cancelled', error_code = :c,"
            " completed_at = now() FROM test_executions e WHERE e.id = j.execution_id"
            " AND e.organisation_id = j.organisation_id AND j.organisation_id = :o"
            " AND e.assessment_id = :a AND j.status = 'issued'"
        ),
        {"c": code, "o": org, "a": aid},
    )
    conn.execute(
        text(
            "UPDATE test_executions SET status = 'cancelled', finished_at = now()"
            " WHERE organisation_id = :o AND assessment_id = :a"
            " AND status IN ('queued', 'running')"
        ),
        {"o": org, "a": aid},
    )


def expire_if_lapsed(conn: Connection, ctx: RequestContext, aid: str, now: datetime) -> bool:
    """pending_approval|queued -> expired when the authorisation lapsed or was revoked."""
    row = _load(conn, ctx, aid, lock=True)
    current = AssessmentStatus(row.status)
    if current not in (AssessmentStatus.pending_approval, AssessmentStatus.queued):
        return False
    a = get_authorisation(conn, ctx, row.authorisation_id)
    if effective_status(a, now) == "active":
        return False
    new = next_status(current, Event.authorisation_lapsed)
    _stop_work(conn, ctx.organisation_id, aid, "expired")
    _set_status(conn, ctx, aid, new, reason="authorisation_lapsed", extra=", finished_at = now()")
    _audit(conn, ctx, "assessment.expired", aid)
    return True
