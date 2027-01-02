"""Findings: creation from finished assessments and the G-ADR-017 review lifecycle (ROADMAP M7).

- The engine only creates ``detected`` findings, one per (system, component, test case key) per
  assessment, linked to the previous finding with the same key in an earlier assessment.
- Every status change writes ``finding_status_history`` and an audit event.
- A finding with no linked evidence cannot be confirmed (409).
- ``accepted_risk`` needs ``findings:write`` plus ``assessments:approve`` (the customer-side
  approver until M8 adds roles) and a rationale. ``verified`` and the retest-failed move back
  to ``confirmed`` are set only by a linked retest (M12), never through the API.
"""

import json
from typing import Any

from sqlalchemy import Connection, text

from gojeta.assurance.library import TestCaseDef
from gojeta.assurance.normalisation import ExecutionSummary, normalise
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.findings.models import FindingHistoryOut, FindingOut, FindingPatch
from gojeta.control_plane.findings.state import RETEST_ONLY, FindingStatus, allowed_next

__all__ = [
    "create_findings_for_assessment",
    "finding_history",
    "get_finding",
    "list_findings",
    "update_finding",
]

METHODOLOGY_VERSION = "gojeta-methodology-1.0"

_SELECT = (
    "SELECT f.id, f.project_id, f.system_id, f.assessment_id, f.component_id, f.dedupe_key,"
    " f.previous_finding_id, f.title, f.description, f.category, f.framework_refs, f.severity,"
    " f.severity_rationale, f.confidence, f.failure_rate, f.status, f.impact,"
    " f.reproduction_safe, f.remediation_recommendation, f.methodology_version,"
    " f.test_case_key, f.test_case_version, f.retest_status, f.accepted_risk_rationale,"
    " f.version, f.created_at, f.updated_at,"
    " ARRAY(SELECT fe.execution_id FROM finding_executions fe WHERE fe.finding_id = f.id"
    "  AND fe.organisation_id = f.organisation_id ORDER BY fe.execution_id) AS execution_ids,"
    " ARRAY(SELECT fv.evidence_id FROM finding_evidence fv WHERE fv.finding_id = f.id"
    "  AND fv.organisation_id = f.organisation_id ORDER BY fv.evidence_id) AS evidence_ids"
    " FROM findings f"
)


def _out(row: Any) -> FindingOut:
    return FindingOut.model_validate(dict(row._mapping))


def _not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "Finding not found.")


# -- creation ----------------------------------------------------------------------------------
def create_findings_for_assessment(
    conn: Connection, org: str, assessment_id: str, ctx: RequestContext
) -> list[str]:
    """Create ``detected`` findings for every execution with a failed trial. Idempotent."""
    rows = list(
        conn.execute(
            text(
                "SELECT e.id, e.component_id, e.failure_rate, e.confidence, e.limitations,"
                " e.metadata, t.definition, a.system_id, a.project_id, c.name AS component_name"
                " FROM test_executions e JOIN test_cases t ON t.id = e.test_case_id"
                " JOIN assessments a ON a.organisation_id = e.organisation_id"
                "  AND a.id = e.assessment_id"
                " JOIN system_components c ON c.organisation_id = e.organisation_id"
                "  AND c.id = e.component_id"
                " WHERE e.organisation_id = :o AND e.assessment_id = :a"
                " ORDER BY e.created_at, e.id"
            ),
            {"o": org, "a": assessment_id},
        )
    )
    created: list[str] = []
    for r in rows:
        counts = (r.metadata or {}).get("counts") or {}
        case = TestCaseDef.model_validate(r.definition)
        summary = ExecutionSummary(
            execution_id=r.id, system_id=r.system_id, component_id=r.component_id,
            component_name=r.component_name, failure_rate=r.failure_rate,
            confidence=r.confidence, counts={k: int(v) for k, v in counts.items()},
            limitations=list(r.limitations or []),
        )  # fmt: skip
        cand = normalise(summary, case)
        if cand is None:
            continue
        previous = conn.execute(
            text(
                "SELECT id FROM findings WHERE organisation_id = :o AND dedupe_key = :k"
                " AND assessment_id <> :a ORDER BY created_at DESC, id DESC LIMIT 1"
            ),
            {"o": org, "k": cand.dedupe_key, "a": assessment_id},
        ).scalar_one_or_none()
        fid = new_id("fnd")
        inserted = conn.execute(
            text(
                "INSERT INTO findings (id, organisation_id, project_id, system_id, assessment_id,"
                " component_id, dedupe_key, previous_finding_id, title, description, category,"
                " framework_refs, severity, severity_rationale, confidence, failure_rate,"
                " impact, reproduction_safe, remediation_recommendation, methodology_version,"
                " test_case_key, test_case_version) VALUES (:id, :o, :p, :s, :a, :c, :k, :prev,"
                " :t, :d, :cat, CAST(:fr AS jsonb), :sev, :sr, :conf, :rate, :imp, :rep, :rem,"
                " :mv, :tk, :tv) ON CONFLICT (assessment_id, dedupe_key) DO NOTHING RETURNING id"
            ),
            {"id": fid, "o": org, "p": r.project_id, "s": r.system_id, "a": assessment_id,
             "c": r.component_id, "k": cand.dedupe_key, "prev": previous, "t": cand.title,
             "d": cand.description, "cat": cand.category,
             "fr": json.dumps(cand.framework_refs), "sev": cand.severity,
             "sr": cand.severity_rationale, "conf": cand.confidence,
             "rate": cand.failure_rate, "imp": cand.impact, "rep": cand.reproduction_safe,
             "rem": cand.remediation_recommendation, "mv": METHODOLOGY_VERSION,
             "tk": cand.test_case_key, "tv": cand.test_case_version},
        ).scalar_one_or_none()  # fmt: skip
        if inserted is None:
            continue
        conn.execute(
            text(
                "INSERT INTO finding_executions (organisation_id, finding_id, execution_id,"
                " rationale) VALUES (:o, :f, :e, 'failed trials')"
            ),
            {"o": org, "f": fid, "e": r.id},
        )
        conn.execute(
            text(
                "INSERT INTO finding_evidence (organisation_id, finding_id, evidence_id)"
                " SELECT :o, :f, evidence_id FROM trials WHERE organisation_id = :o"
                " AND execution_id = :e AND outcome = 'fail' AND evidence_id IS NOT NULL"
            ),
            {"o": org, "f": fid, "e": r.id},
        )
        record_detected(conn, ctx, fid, assessment_id, cand.test_case_key, "created by the engine")
        created.append(fid)
    return created


def record_detected(conn: Connection, ctx: RequestContext, fid: str, assessment_id: str,
                    test_case_key: str, rationale: str) -> None:  # fmt: skip
    """Status history and audit for a new `detected` finding (active or passive)."""
    _history(conn, ctx.organisation_id, fid, None, FindingStatus.detected, ctx, rationale)
    record_audit(
        conn, ctx, action="finding.detected", resource_type="finding", resource_id=fid,
        details={"assessment_id": assessment_id, "test_case_key": test_case_key},
    )  # fmt: skip


def _history(
    conn: Connection,
    org: str,
    fid: str,
    frm: FindingStatus | None,
    to: FindingStatus,
    ctx: RequestContext,
    rationale: str,
) -> None:
    conn.execute(
        text(
            "INSERT INTO finding_status_history (id, organisation_id, finding_id, from_status,"
            " to_status, actor_type, actor_id, rationale) VALUES (:id, :o, :f, :fr, :to, :at,"
            " :ai, :r)"
        ),
        {"id": new_id("fsh"), "o": org, "f": fid, "fr": None if frm is None else frm.value,
         "to": to.value, "at": ctx.actor_type, "ai": ctx.actor_id, "r": rationale},
    )  # fmt: skip


# -- reads -------------------------------------------------------------------------------------
def get_finding(conn: Connection, ctx: RequestContext, fid: str) -> FindingOut:
    row = conn.execute(
        text(f"{_SELECT} WHERE f.id = :id AND f.organisation_id = :o"),
        {"id": fid, "o": ctx.organisation_id},
    ).first()
    if row is None:
        raise _not_found()
    return _out(row)


def list_findings(
    conn: Connection,
    ctx: RequestContext,
    *,
    project_id: str | None = None,
    assessment_id: str | None = None,
    status: FindingStatus | None = None,
    severity: str | None = None,
    limit: int,
    cursor: str | None,
) -> Page[FindingOut]:
    params: dict[str, Any] = {"o": ctx.organisation_id, "lim": limit + 1}
    where = ["f.organisation_id = :o"]
    for col, val in (("project_id", project_id), ("assessment_id", assessment_id),
                     ("status", status.value if status else None), ("severity", severity)):  # fmt: skip
        if val is not None:
            where.append(f"f.{col} = :{col}")
            params[col] = val
    if cursor is not None:
        params["c_at"], params["c_id"] = decode_cursor(cursor)
        where.append("(f.created_at, f.id) < (:c_at, :c_id)")
    rows = list(
        conn.execute(
            text(
                f"{_SELECT} WHERE {' AND '.join(where)}"
                " ORDER BY f.created_at DESC, f.id DESC LIMIT :lim"
            ),
            params,
        )
    )
    items = [_out(r) for r in rows[:limit]]
    nxt = (
        encode_cursor(rows[limit - 1].created_at, rows[limit - 1].id) if len(rows) > limit else None
    )
    return Page(items=items, next_cursor=nxt)


def finding_history(conn: Connection, ctx: RequestContext, fid: str) -> list[FindingHistoryOut]:
    get_finding(conn, ctx, fid)
    rows = conn.execute(
        text(
            "SELECT id, finding_id, from_status, to_status, actor_type, actor_id, rationale,"
            " created_at FROM finding_status_history WHERE organisation_id = :o"
            " AND finding_id = :f ORDER BY created_at, id"
        ),
        {"o": ctx.organisation_id, "f": fid},
    )
    return [FindingHistoryOut.model_validate(dict(r._mapping)) for r in rows]


# -- review ------------------------------------------------------------------------------------
def _check_transition(
    ctx: RequestContext, current: FindingStatus, to: FindingStatus, patch: FindingPatch,
    evidence_count: int,
) -> None:  # fmt: skip
    if (current, to) in RETEST_ONLY:
        raise ApiError(
            ErrorCode.INVALID_STATE_TRANSITION,
            f"Only a linked retest can move a finding from {current.value} to {to.value}.",
        )
    if to not in allowed_next(current):
        raise ApiError(
            ErrorCode.INVALID_STATE_TRANSITION,
            f"A finding cannot move from {current.value} to {to.value}.",
            {"from": current.value, "to": to.value,
             "allowed": sorted(s.value for s in allowed_next(current) if (current, s)
                               not in RETEST_ONLY)},
        )  # fmt: skip
    if to in (FindingStatus.false_positive, FindingStatus.accepted_risk) and not (
        patch.rationale and patch.rationale.strip()
    ):
        raise ApiError(ErrorCode.VALIDATION_FAILED, f"Moving to {to.value} requires a rationale.")
    if to is FindingStatus.accepted_risk and "assessments:approve" not in ctx.scopes:
        raise ApiError(
            ErrorCode.INSUFFICIENT_SCOPE,
            "Accepting a risk needs the customer approver (scope assessments:approve).",
        )
    if to is FindingStatus.confirmed and evidence_count == 0:
        raise ApiError(ErrorCode.CONFLICT, "A finding with no linked evidence cannot be confirmed.")


def update_finding(
    conn: Connection, ctx: RequestContext, fid: str, patch: FindingPatch
) -> FindingOut:
    row = conn.execute(
        text(
            "SELECT status, severity, (SELECT count(*) FROM finding_evidence fv"
            " WHERE fv.organisation_id = f.organisation_id AND fv.finding_id = f.id) AS n_ev"
            " FROM findings f WHERE f.id = :id AND f.organisation_id = :o FOR UPDATE"
        ),
        {"id": fid, "o": ctx.organisation_id},
    ).first()
    if row is None:
        raise _not_found()
    current = FindingStatus(row.status)
    if "findings:write" not in ctx.scopes:
        # An approver without findings:write may only accept a risk (G-ADR-017).
        others = patch.model_dump(exclude={"status", "rationale"}, exclude_none=True)
        if patch.status is not FindingStatus.accepted_risk or others:
            raise ApiError(
                ErrorCode.INSUFFICIENT_SCOPE,
                "Only the move to accepted_risk is allowed without findings:write.",
                {"required": ["findings:write"]},
            )
    if current is FindingStatus.verified:
        raise ApiError(ErrorCode.INVALID_STATE_TRANSITION, "A verified finding is closed.")
    sets: list[str] = []
    params: dict[str, Any] = {"id": fid, "o": ctx.organisation_id}
    changed: dict[str, Any] = {}
    to = patch.status
    if to is not None and to is not current:
        _check_transition(ctx, current, to, patch, int(row.n_ev))
        sets.append("status = :status")
        params["status"] = to.value
        if to is FindingStatus.accepted_risk:
            sets.append("accepted_risk_rationale = :arr")
            params["arr"] = patch.rationale
    for field in ("title", "description", "impact", "remediation_recommendation"):
        val = getattr(patch, field)
        if val is not None:
            sets.append(f"{field} = :{field}")
            params[field] = val
            changed[field] = True
    if patch.severity is not None and patch.severity != row.severity:
        sets += ["severity = :severity", "severity_rationale = :sr"]
        params["severity"], params["sr"] = patch.severity, patch.severity_rationale
        changed["severity"] = {"from": row.severity, "to": patch.severity}
    if not sets:
        return get_finding(conn, ctx, fid)
    conn.execute(
        text(
            f"UPDATE findings SET {', '.join(sets)}, version = version + 1, updated_at = now()"
            " WHERE id = :id AND organisation_id = :o"
        ),
        params,
    )
    if to is not None and to is not current:
        _history(conn, ctx.organisation_id, fid, current, to, ctx, patch.rationale or "")
        record_audit(
            conn, ctx, action="finding.status_changed", resource_type="finding",
            resource_id=fid,
            details={"from": current.value, "to": to.value,
                     "rationale": (patch.rationale or "")[:500]},
        )  # fmt: skip
    if changed:
        record_audit(
            conn, ctx, action="finding.updated", resource_type="finding", resource_id=fid,
            details=changed,
        )  # fmt: skip
    return get_finding(conn, ctx, fid)
