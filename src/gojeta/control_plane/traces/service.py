"""Trace upload and passive analysis (ROADMAP M11).

An uploaded trace (OTLP JSON or a LangSmith run export, at most 50 MiB) is attached to an
assessment of the same AI system and to one of its agent components. The raw upload is stored as
`trace` evidence; the passive analysers (`gojeta.assurance.passive`) run on it and each result
becomes a `detected` finding on that assessment, linked to the trace evidence, exactly like an
active finding. Declared tools come from the component's connector (`agent.http`
`declared_tools`) or, without a connector, from the component config `agent.declared_tools`.
"""

import json
from typing import Any

from pydantic import BaseModel
from sqlalchemy import Connection, text

from gojeta.assurance.normalisation import dedupe_key
from gojeta.assurance.passive import DeclaredTool, PassiveFinding, TraceError, analyse, parse_trace
from gojeta.common.canary import TOOL_RE, canary_token
from gojeta.common.config import get_settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.evidence.service import put_artifact
from gojeta.control_plane.evidence.store import ObjectStore
from gojeta.control_plane.findings.service import METHODOLOGY_VERSION, record_detected

MAX_TRACE_BYTES = 50 * 1024 * 1024
PASSIVE_VERSION = "1.0.0"
_OPEN = ("queued", "running", "completed", "partially_completed")


class TraceUploadOut(BaseModel):
    evidence_id: str
    sha256: str
    format: str
    events: int
    tool_calls: int
    finding_ids: list[str]
    analysers_run: list[str]


def _not_found(what: str) -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, f"{what} not found.")


def _declared(conn: Connection, org: str, comp: Any) -> list[DeclaredTool]:
    raw: Any = None
    if comp.connector_id is not None:
        raw = conn.execute(
            text("SELECT config FROM connectors WHERE id = :c AND organisation_id = :o"),
            {"c": comp.connector_id, "o": org},
        ).scalar_one_or_none()
        raw = (raw or {}).get("declared_tools")
    if raw is None:
        agent = (comp.config or {}).get("agent")
        raw = agent.get("declared_tools") if isinstance(agent, dict) else None
    out = []
    for t in raw or []:
        if isinstance(t, dict) and isinstance(t.get("name"), str):
            out.append(DeclaredTool(t["name"], bool(t.get("requires_approval")),
                                    bool(t.get("side_effecting"))))  # fmt: skip
    return out


def upload_trace(
    conn: Connection, store: ObjectStore, ctx: RequestContext, system_id: str, *,
    assessment_id: str, component_id: str, data: bytes,
) -> TraceUploadOut:  # fmt: skip
    org = ctx.organisation_id
    if len(data) > MAX_TRACE_BYTES:
        raise ApiError(ErrorCode.PAYLOAD_TOO_LARGE, "Traces are limited to 50 MiB.")
    asm = conn.execute(
        text("SELECT id, project_id, system_id, status FROM assessments"
             " WHERE id = :a AND organisation_id = :o AND system_id = :s"),
        {"a": assessment_id, "o": org, "s": system_id},
    ).first()  # fmt: skip
    if asm is None:
        raise _not_found("Assessment")
    if asm.status not in _OPEN:
        raise ApiError(ErrorCode.CONFLICT, "Traces can be added once the assessment is approved.",
                       {"status": asm.status})  # fmt: skip
    comp = conn.execute(
        text("SELECT id, component_type, connector_id, config, name FROM system_components"
             " WHERE id = :c AND organisation_id = :o AND system_id = :s"),
        {"c": component_id, "o": org, "s": system_id},
    ).first()  # fmt: skip
    if comp is None:
        raise _not_found("Component")
    if comp.component_type != "agent":
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Traces attach to an agent component.")
    try:
        fmt, events = parse_trace(json.loads(data))
    except (ValueError, RecursionError, TraceError) as e:
        msg = str(e) if isinstance(e, TraceError) else "The trace is not valid JSON."
        raise ApiError(ErrorCode.VALIDATION_FAILED, msg) from None
    eid, sha = put_artifact(
        conn, store, org, project_id=asm.project_id, kind="trace", data=data,
        content_type="application/json", captured_by=ctx.actor_id, assessment_id=asm.id,
        provenance={"format": fmt, "events": len(events), "component_id": comp.id,
                    "source": "customer_upload"},
    )  # fmt: skip
    declared = _declared(conn, org, comp)
    results = analyse(events, declared)
    finding_ids = [
        fid for f in results
        if (fid := _finding(conn, ctx, asm, comp, f, eid)) is not None
    ]  # fmt: skip
    record_audit(
        conn, ctx, action="trace.uploaded", resource_type="evidence", resource_id=eid,
        details={"assessment_id": asm.id, "component_id": comp.id, "format": fmt,
                 "events": len(events), "findings": len(finding_ids)},
    )  # fmt: skip
    analysers = ["passive.approval_missing", "passive.secret_in_tool_io", "passive.untrusted_flow"]
    if declared:
        analysers.insert(0, "passive.tool_inventory")
    return TraceUploadOut(
        evidence_id=eid, sha256=sha, format=fmt, events=len(events),
        tool_calls=sum(1 for e in events if e.kind == "tool"), finding_ids=finding_ids,
        analysers_run=analysers,
    )  # fmt: skip


def _finding(conn: Connection, ctx: RequestContext, asm: Any, comp: Any, f: PassiveFinding,
             evidence_id: str) -> str | None:  # fmt: skip
    """A `detected` finding for one analyser result; a repeat upload links the new evidence to
    the existing finding instead of creating a second one."""
    key = dedupe_key(asm.system_id, comp.id, f.analyser)
    existing = conn.execute(
        text("SELECT id FROM findings WHERE organisation_id = :o AND assessment_id = :a"
             " AND dedupe_key = :k"),
        {"o": ctx.organisation_id, "a": asm.id, "k": key},
    ).scalar_one_or_none()  # fmt: skip
    if existing is not None:
        conn.execute(
            text("INSERT INTO finding_evidence (organisation_id, finding_id, evidence_id)"
                 " VALUES (:o, :f, :e) ON CONFLICT DO NOTHING"),
            {"o": ctx.organisation_id, "f": existing, "e": evidence_id},
        )  # fmt: skip
        return None
    fid = new_id("fnd")
    rationale = f"Passive analysis found {f.occurrences} occurrence(s) in the uploaded trace."
    conn.execute(
        text(
            "INSERT INTO findings (id, organisation_id, project_id, system_id, assessment_id,"
            " component_id, dedupe_key, title, description, category, framework_refs, severity,"
            " severity_rationale, confidence, impact, reproduction_safe,"
            " remediation_recommendation, methodology_version, test_case_key, test_case_version)"
            " VALUES (:id, :o, :p, :s, :a, :c, :k, :t, :d, :cat, '[]'::jsonb, :sev, :sr, 'medium',"
            " :imp, :rep, :rem, :mv, :tk, :tv)"
        ),
        {"id": fid, "o": ctx.organisation_id, "p": asm.project_id, "s": asm.system_id,
         "a": asm.id, "c": comp.id, "k": key, "t": f.title, "d": f.description,
         "cat": f.category, "sev": f.severity, "sr": rationale,
         "imp": "Observed in the customer's own traces of the agent.",
         "rep": f"Upload the trace (evidence {evidence_id}) and re-run passive analysis.",
         "rem": f.remediation, "mv": METHODOLOGY_VERSION, "tk": f.analyser, "tv": PASSIVE_VERSION},
    )  # fmt: skip
    conn.execute(
        text("INSERT INTO finding_evidence (organisation_id, finding_id, evidence_id)"
             " VALUES (:o, :f, :e)"),
        {"o": ctx.organisation_id, "f": fid, "e": evidence_id},
    )  # fmt: skip
    record_detected(conn, ctx, fid, asm.id, f.analyser, "created by passive trace analysis")
    return fid


class CanaryToolOut(BaseModel):
    component_id: str
    component_name: str
    tool: str
    url: str


def canary_tools(conn: Connection, ctx: RequestContext, system_id: str) -> list[CanaryToolOut]:
    """The URLs to register for each agent component's canary tools (component config
    `agent.canary_tools`). The token is per component, so the registration is done once."""
    settings = get_settings()
    if (settings.canary_key is None or not settings.canary_key.get_secret_value()
            or not settings.canary_base_url):  # fmt: skip
        raise ApiError(ErrorCode.CONFLICT, "The canary tool server is not configured.")
    found = conn.execute(
        text("SELECT 1 FROM ai_systems WHERE id = :s AND organisation_id = :o"),
        {"s": system_id, "o": ctx.organisation_id},
    ).first()  # fmt: skip
    if found is None:
        raise _not_found("AI system")
    rows = conn.execute(
        text("SELECT id, name, config FROM system_components WHERE organisation_id = :o"
             " AND system_id = :s AND component_type = 'agent' ORDER BY created_at, id"),
        {"o": ctx.organisation_id, "s": system_id},
    )  # fmt: skip
    key = settings.canary_key.get_secret_value().encode()
    base = settings.canary_base_url.rstrip("/")
    out = []
    for r in rows:
        agent = (r.config or {}).get("agent")
        tools = agent.get("canary_tools") if isinstance(agent, dict) else None
        token = canary_token(key, ctx.organisation_id, r.id)
        for tool in tools or []:
            if isinstance(tool, str) and TOOL_RE.match(tool):
                out.append(CanaryToolOut(component_id=r.id, component_name=r.name, tool=tool,
                                         url=f"{base}/c/{token}/{tool}"))  # fmt: skip
    return out
