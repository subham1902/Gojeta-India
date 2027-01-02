"""Evidence artifacts (ROADMAP M7, G-ADR-028 §1-2).

Each artifact is a write-once object plus a metadata row. The recorded ``sha256`` is the
SHA-256 of the stored bytes, so verification is a plain re-hash of the object.

Trial evidence arrives inline in a ``test.execute`` result. The ingestor checks every trial's
digest (and that its redaction mode is no looser than the organisation's policy) before any
object is written; a mismatch discards the result with ``EVIDENCE_INTEGRITY``.
"""

import hashlib
import json
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel
from sqlalchemy import Connection, text

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.jobs.protocol import TestExecuteResult, TrialEvidence, evidence_digest
from gojeta.common.time import utcnow
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.evidence.store import ObjectStore

__all__ = [
    "EVIDENCE_INTEGRITY",
    "EVIDENCE_POLICY",
    "EvidenceOut",
    "EvidenceVerification",
    "check_trial_evidence",
    "get_evidence",
    "put_artifact",
    "read_artifact",
    "store_trial_evidence",
    "verify_evidence",
]

EVIDENCE_INTEGRITY = "EVIDENCE_INTEGRITY"
EVIDENCE_POLICY = "EVIDENCE_POLICY"
_STRICTNESS = {"full": 0, "redacted": 1, "metadata_only": 2}

Kind = Literal["request_response", "document", "log", "trace", "report_manifest", "report_pdf"]

_COLUMNS = (
    "id, project_id, assessment_id, execution_id, trial_idx, kind, sha256, size_bytes,"
    " content_type, redaction_mode, provenance, captured_by, captured_at"
)


class EvidenceOut(BaseModel):
    id: str
    project_id: str
    assessment_id: str | None
    execution_id: str | None
    trial_idx: int | None
    kind: str
    sha256: str
    size_bytes: int
    content_type: str
    redaction_mode: str | None
    provenance: dict[str, Any]
    captured_by: str
    captured_at: datetime


class EvidenceVerification(BaseModel):
    evidence_id: str
    match: bool
    recorded_sha256: str
    computed_sha256: str
    verified_at: datetime


def _key(org: str, eid: str, *, assessment_id: str | None, execution_id: str | None,
         project_id: str, ext: str) -> str:  # fmt: skip
    if assessment_id and execution_id:
        return f"org/{org}/asm/{assessment_id}/exe/{execution_id}/{eid}.{ext}"
    return f"org/{org}/prj/{project_id}/{eid}.{ext}"


def put_artifact(
    conn: Connection,
    store: ObjectStore,
    org: str,
    *,
    project_id: str,
    kind: Kind,
    data: bytes,
    content_type: str,
    captured_by: str,
    assessment_id: str | None = None,
    execution_id: str | None = None,
    trial_idx: int | None = None,
    redaction_mode: str | None = None,
    provenance: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Write the object, then its row. Returns ``(evidence_id, sha256)``.

    If the transaction later rolls back, the object is orphaned but unreferenced; it is never
    overwritten because every key carries a fresh evidence ID."""
    eid = new_id("evd")
    ext = {"application/json": "json", "application/pdf": "pdf"}.get(content_type, "bin")
    key = _key(org, eid, assessment_id=assessment_id, execution_id=execution_id,
               project_id=project_id, ext=ext)  # fmt: skip
    sha = hashlib.sha256(data).hexdigest()
    store.put(key, data, content_type)
    conn.execute(
        text(
            "INSERT INTO evidence_artifacts (id, organisation_id, project_id, assessment_id,"
            " execution_id, trial_idx, kind, storage_key, sha256, size_bytes, content_type,"
            " redaction_mode, provenance, captured_by) VALUES (:id, :o, :p, :a, :e, :t, :k,"
            " :key, :sha, :n, :ct, :rm, CAST(:prov AS jsonb), :by)"
        ),
        {"id": eid, "o": org, "p": project_id, "a": assessment_id, "e": execution_id,
         "t": trial_idx, "k": kind, "key": key, "sha": sha, "n": len(data), "ct": content_type,
         "rm": redaction_mode, "prov": json.dumps(provenance or {}), "by": captured_by},
    )  # fmt: skip
    return eid, sha


def _row(conn: Connection, org: str, eid: str) -> Any:
    return conn.execute(
        text(
            f"SELECT {_COLUMNS}, storage_key FROM evidence_artifacts"
            " WHERE id = :id AND organisation_id = :o"
        ),
        {"id": eid, "o": org},
    ).first()


def _out(row: Any) -> EvidenceOut:
    return EvidenceOut.model_validate({k: getattr(row, k) for k in EvidenceOut.model_fields})


def _not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "Evidence not found.")


def read_artifact(conn: Connection, store: ObjectStore, ctx: RequestContext, eid: str) -> bytes:
    row = _row(conn, ctx.organisation_id, eid)
    if row is None:
        raise _not_found()
    return store.get(row.storage_key)


def get_evidence(
    conn: Connection, store: ObjectStore, ctx: RequestContext, eid: str
) -> tuple[EvidenceOut, Any]:
    """Metadata plus the decoded body (JSON for trial evidence, else None). Audited."""
    row = _row(conn, ctx.organisation_id, eid)
    if row is None:
        raise _not_found()
    body: Any = None
    if row.content_type == "application/json":
        body = json.loads(store.get(row.storage_key))
    record_audit(conn, ctx, action="evidence.read", resource_type="evidence", resource_id=eid)
    return _out(row), body


def verify_evidence(
    conn: Connection, store: ObjectStore, ctx: RequestContext, eid: str
) -> EvidenceVerification:
    row = _row(conn, ctx.organisation_id, eid)
    if row is None:
        raise _not_found()
    try:
        computed = hashlib.sha256(store.get(row.storage_key)).hexdigest()
    except (FileNotFoundError, OSError):
        computed = ""
    result = EvidenceVerification(
        evidence_id=eid,
        match=computed == row.sha256,
        recorded_sha256=row.sha256,
        computed_sha256=computed,
        verified_at=utcnow(),
    )
    record_audit(
        conn, ctx, action="evidence.verified", resource_type="evidence", resource_id=eid,
        outcome="success" if result.match else "error", details={"match": result.match},
    )  # fmt: skip
    return result


# -- trial evidence (ingestor) -------------------------------------------------------------
def _canonical(ev: TrialEvidence) -> tuple[dict[str, Any], bytes]:
    body = ev.model_dump(mode="json")
    body.pop("sha256")
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return body, raw


def check_trial_evidence(body: TestExecuteResult, policy_mode: str) -> str | None:
    """A discard code if any trial's evidence is inconsistent, else None. Writes nothing."""
    floor = _STRICTNESS.get(policy_mode, 1)
    for t in body.trials:
        ev = t.evidence
        if ev is None:
            continue
        data, _ = _canonical(ev)
        if evidence_digest(data) != ev.sha256:
            return EVIDENCE_INTEGRITY
        if ev.redaction_mode == "metadata_only" and (ev.request or ev.response):
            return EVIDENCE_INTEGRITY
        if _STRICTNESS[ev.redaction_mode] < floor:
            return EVIDENCE_POLICY
    return None


def store_trial_evidence(
    conn: Connection,
    store: ObjectStore,
    org: str,
    *,
    project_id: str,
    assessment_id: str,
    execution_id: str,
    body: TestExecuteResult,
) -> dict[int, str]:
    """Write each trial's evidence object (already checked). Returns ``{trial idx: evd id}``."""
    out: dict[int, str] = {}
    for t in body.trials:
        if t.evidence is None:
            continue
        _, raw = _canonical(t.evidence)
        eid, sha = put_artifact(
            conn, store, org, project_id=project_id, kind="request_response", data=raw,
            content_type="application/json", captured_by="worker",
            assessment_id=assessment_id, execution_id=execution_id, trial_idx=t.idx,
            redaction_mode=t.evidence.redaction_mode,
            provenance={"job": "test.execute", "worker_sha256": t.evidence.sha256},
        )  # fmt: skip
        if sha != t.evidence.sha256:  # canonical bytes are what the worker hashed
            raise RuntimeError("evidence canonicalisation drifted")  # pragma: no cover
        out[t.idx] = eid
    return out
