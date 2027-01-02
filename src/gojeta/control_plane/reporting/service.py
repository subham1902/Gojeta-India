"""Reports: drafts, publication with a signed manifest, revisions and verification (ROADMAP M7).

Publishing freezes a report:
1. build ``ReportContent`` from the database and render HTML then PDF;
2. store the PDF as evidence (``report_pdf``);
3. build the manifest ``{report_id, lineage_id, version, content_sha256, pdf_evidence_id,
   pdf_sha256, evidence: [{id, sha256}], signing_key_id, published_at}``;
4. sign its canonical JSON with Ed25519 and store manifest + signature as evidence
   (``report_manifest``).
A published report changes only by being superseded when a revision is published.
"""

import hashlib
import json
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Connection, text

from gojeta.common.config import get_settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.common.time import utcnow
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.evidence.service import put_artifact
from gojeta.control_plane.evidence.store import ObjectStore
from gojeta.control_plane.reporting.content import build_content
from gojeta.control_plane.reporting.models import TEMPLATE_VERSION, ReportContent
from gojeta.control_plane.reporting.render import render_html, render_pdf
from gojeta.control_plane.reporting.signing import (
    canonical,
    load_signing_key,
    public_key_b64,
    sign_manifest,
    verify_manifest,
)

__all__ = [
    "ReportCreate",
    "ReportOut",
    "ReportPatch",
    "ReportVerification",
    "create_report",
    "get_report",
    "list_reports",
    "publish_report",
    "report_pdf",
    "revise_report",
    "signing_public_key",
    "update_report",
    "verify_report",
]

FINISHED = ("completed", "partially_completed")
_COLUMNS = (
    "id, project_id, assessment_ids, lineage_id, version, status, template_version, content,"
    " narrative, manifest, manifest_evidence_id, pdf_evidence_id, signature, signing_key_id,"
    " superseded_by, created_by, published_by, published_at, created_at"
)
Narrative = dict[str, str]


class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str
    assessment_ids: list[str] = Field(min_length=1, max_length=20)
    narrative: Narrative = Field(default_factory=dict)


class ReportPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    narrative: Narrative


class ReportOut(BaseModel):
    id: str
    project_id: str
    assessment_ids: list[str]
    lineage_id: str
    version: int
    status: str
    template_version: str
    content: dict[str, Any] | None
    narrative: Narrative
    manifest: dict[str, Any] | None
    manifest_evidence_id: str | None
    pdf_evidence_id: str | None
    signature: str | None
    signing_key_id: str | None
    superseded_by: str | None
    created_by: str
    published_by: str | None
    published_at: datetime | None
    created_at: datetime


class ReportVerification(BaseModel):
    report_id: str
    signature_valid: bool
    pdf_match: bool
    manifest_match: bool
    evidence_checked: int
    evidence_mismatches: list[str]
    valid: bool
    verified_at: datetime


def _check_narrative(n: Narrative) -> Narrative:
    allowed = {"executive_summary", "notes"}
    if set(n) - allowed or any(len(v) > 20000 for v in n.values()):
        raise ApiError(
            ErrorCode.VALIDATION_FAILED,
            "narrative accepts executive_summary and notes, each at most 20,000 characters.",
        )
    return n


def _out(row: Any) -> ReportOut:
    return ReportOut.model_validate(dict(row._mapping))


def _load(conn: Connection, ctx: RequestContext, rid: str, lock: bool = False) -> Any:
    row = conn.execute(
        text(
            f"SELECT {_COLUMNS} FROM reports WHERE id = :id AND organisation_id = :o"
            + (" FOR UPDATE" if lock else "")
        ),
        {"id": rid, "o": ctx.organisation_id},
    ).first()
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Report not found.")
    return row


def _check_assessments(conn: Connection, ctx: RequestContext, project_id: str,
                       ids: list[str]) -> None:  # fmt: skip
    rows = list(
        conn.execute(
            text(
                "SELECT id, project_id, status FROM assessments"
                " WHERE organisation_id = :o AND id = ANY(:ids)"
            ),
            {"o": ctx.organisation_id, "ids": ids},
        )
    )
    found = {r.id: r for r in rows}
    missing = [i for i in ids if i not in found]
    if missing:
        raise ApiError(ErrorCode.NOT_FOUND, "Assessment not found.", {"assessment_ids": missing})
    other = [r.id for r in rows if r.project_id != project_id]
    if other:
        raise ApiError(
            ErrorCode.VALIDATION_FAILED, "Every assessment must belong to the report's project.",
            {"assessment_ids": other},
        )  # fmt: skip
    unfinished = [r.id for r in rows if r.status not in FINISHED]
    if unfinished:
        raise ApiError(
            ErrorCode.CONFLICT, "Only completed or partially completed assessments can be reported.",
            {"assessment_ids": unfinished},
        )  # fmt: skip


def create_report(conn: Connection, ctx: RequestContext, body: ReportCreate) -> ReportOut:
    project = conn.execute(
        text("SELECT id FROM projects WHERE id = :p AND organisation_id = :o"),
        {"p": body.project_id, "o": ctx.organisation_id},
    ).first()
    if project is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Project not found.")
    ids = sorted(set(body.assessment_ids))
    _check_assessments(conn, ctx, body.project_id, ids)
    rid = new_id("rpt")
    conn.execute(
        text(
            "INSERT INTO reports (id, organisation_id, project_id, assessment_ids, lineage_id,"
            " version, status, template_version, narrative, created_by) VALUES (:id, :o, :p,"
            " :a, :id, 1, 'draft', :tv, CAST(:n AS jsonb), :by)"
        ),
        {"id": rid, "o": ctx.organisation_id, "p": body.project_id, "a": ids,
         "tv": TEMPLATE_VERSION, "n": json.dumps(_check_narrative(body.narrative)),
         "by": ctx.actor_id},
    )  # fmt: skip
    record_audit(conn, ctx, action="report.created", resource_type="report", resource_id=rid)
    return _out(_load(conn, ctx, rid))


def get_report(conn: Connection, ctx: RequestContext, rid: str) -> ReportOut:
    out = _out(_load(conn, ctx, rid))
    if out.status == "draft":  # a draft shows a live preview of what would be published
        out.content = build_content(
            conn, ctx, project_id=out.project_id, assessment_ids=out.assessment_ids,
            narrative=out.narrative,
        ).model_dump(mode="json")  # fmt: skip
    return out


def list_reports(
    conn: Connection, ctx: RequestContext, *, project_id: str | None, limit: int,
    cursor: str | None,
) -> Page[ReportOut]:  # fmt: skip
    params: dict[str, Any] = {"o": ctx.organisation_id, "lim": limit + 1}
    where = "organisation_id = :o"
    if project_id:
        where += " AND project_id = :p"
        params["p"] = project_id
    if cursor:
        params["c_at"], params["c_id"] = decode_cursor(cursor)
        where += " AND (created_at, id) < (:c_at, :c_id)"
    rows = list(
        conn.execute(
            text(
                f"SELECT {_COLUMNS} FROM reports WHERE {where}"
                " ORDER BY created_at DESC, id DESC LIMIT :lim"
            ),
            params,
        )
    )
    items = [_out(r) for r in rows[:limit]]
    for i in items:
        i.content = None  # lists stay small; GET one report for its content
    nxt = (
        encode_cursor(rows[limit - 1].created_at, rows[limit - 1].id) if len(rows) > limit else None
    )
    return Page(items=items, next_cursor=nxt)


def update_report(conn: Connection, ctx: RequestContext, rid: str, body: ReportPatch) -> ReportOut:
    row = _load(conn, ctx, rid, lock=True)
    if row.status != "draft":
        raise ApiError(ErrorCode.INVALID_STATE_TRANSITION, "Only a draft report can be edited.")
    conn.execute(
        text("UPDATE reports SET narrative = CAST(:n AS jsonb) WHERE id = :id"
             " AND organisation_id = :o"),
        {"n": json.dumps(_check_narrative(body.narrative)), "id": rid, "o": ctx.organisation_id},
    )  # fmt: skip
    record_audit(conn, ctx, action="report.updated", resource_type="report", resource_id=rid)
    return get_report(conn, ctx, rid)


def revise_report(conn: Connection, ctx: RequestContext, rid: str) -> ReportOut:
    """A new draft (version + 1) of a published report's lineage."""
    row = _load(conn, ctx, rid, lock=True)
    if row.status != "published":
        raise ApiError(
            ErrorCode.INVALID_STATE_TRANSITION, "Only a published report can be revised."
        )
    draft = conn.execute(
        text("SELECT id FROM reports WHERE organisation_id = :o AND lineage_id = :l"
             " AND status = 'draft'"),
        {"o": ctx.organisation_id, "l": row.lineage_id},
    ).scalar_one_or_none()  # fmt: skip
    if draft is not None:
        raise ApiError(ErrorCode.CONFLICT, "A draft revision already exists.", {"report_id": draft})
    new = new_id("rpt")
    version = conn.execute(
        text("SELECT max(version) FROM reports WHERE organisation_id = :o AND lineage_id = :l"),
        {"o": ctx.organisation_id, "l": row.lineage_id},
    ).scalar_one()
    conn.execute(
        text(
            "INSERT INTO reports (id, organisation_id, project_id, assessment_ids, lineage_id,"
            " version, status, template_version, narrative, created_by) VALUES (:id, :o, :p,"
            " :a, :l, :v, 'draft', :tv, CAST(:n AS jsonb), :by)"
        ),
        {"id": new, "o": ctx.organisation_id, "p": row.project_id, "a": row.assessment_ids,
         "l": row.lineage_id, "v": version + 1, "tv": TEMPLATE_VERSION,
         "n": json.dumps(row.narrative), "by": ctx.actor_id},
    )  # fmt: skip
    record_audit(
        conn, ctx, action="report.revised", resource_type="report", resource_id=new,
        details={"from": rid},
    )  # fmt: skip
    return get_report(conn, ctx, new)


def _signing() -> tuple[Any, str]:
    settings = get_settings()
    if settings.report_signing_key is None:
        raise ApiError(ErrorCode.SERVICE_UNAVAILABLE, "Report signing is not configured.")
    return (
        load_signing_key(settings.report_signing_key.get_secret_value()),
        settings.report_signing_key_id,
    )


def _verify_keys() -> dict[str, str]:
    """Key id → public key: the current signing key plus any listed rotated-out keys."""
    keys: dict[str, str] = {}
    listed = get_settings().report_verify_keys or ""
    for entry in listed.split(","):
        kid, sep, pub = entry.strip().partition("=")
        if sep and kid and pub:
            keys[kid] = pub
    key, kid = _signing()
    keys[kid] = public_key_b64(key)  # the current key always wins for its own id
    return keys


def signing_public_key() -> dict[str, str]:
    key, kid = _signing()
    return {"key_id": kid, "algorithm": "Ed25519", "public_key": public_key_b64(key)}


def publish_report(
    conn: Connection, store: ObjectStore, ctx: RequestContext, rid: str
) -> ReportOut:
    row = _load(conn, ctx, rid, lock=True)
    if row.status != "draft":
        raise ApiError(ErrorCode.INVALID_STATE_TRANSITION, "Only a draft report can be published.")
    key, kid = _signing()
    _check_assessments(conn, ctx, row.project_id, list(row.assessment_ids))
    content: ReportContent = build_content(
        conn, ctx, project_id=row.project_id, assessment_ids=list(row.assessment_ids),
        narrative=row.narrative,
    )  # fmt: skip
    content_json = content.model_dump(mode="json")
    pdf = render_pdf(render_html(content, report_id=rid, version=row.version))
    pdf_id, pdf_sha = put_artifact(
        conn, store, ctx.organisation_id, project_id=row.project_id, kind="report_pdf",
        data=pdf, content_type="application/pdf", captured_by=ctx.actor_id,
        provenance={"report_id": rid, "version": row.version},
    )  # fmt: skip
    evidence = sorted(
        {(e["id"], e["sha256"]) for fs in content.findings_by_severity.values() for f in fs
         for e in f.evidence}
    )  # fmt: skip
    now = utcnow()
    manifest = {
        "report_id": rid,
        "lineage_id": row.lineage_id,
        "version": row.version,
        "template_version": content.template_version,
        "content_sha256": hashlib.sha256(canonical(content_json)).hexdigest(),
        "pdf_evidence_id": pdf_id,
        "pdf_sha256": pdf_sha,
        "evidence": [{"id": i, "sha256": s} for i, s in evidence],
        "signing_key_id": kid,
        "published_at": now.isoformat().replace("+00:00", "Z"),
    }
    signature = sign_manifest(manifest, key)
    manifest_bytes = canonical({"manifest": manifest, "signature": signature, "alg": "Ed25519"})
    man_id, _ = put_artifact(
        conn, store, ctx.organisation_id, project_id=row.project_id, kind="report_manifest",
        data=manifest_bytes, content_type="application/json", captured_by=ctx.actor_id,
        provenance={"report_id": rid, "version": row.version},
    )  # fmt: skip
    conn.execute(
        text(
            "UPDATE reports SET status = 'published', content = CAST(:c AS jsonb),"
            " manifest = CAST(:m AS jsonb), manifest_evidence_id = :mid, pdf_evidence_id = :pid,"
            " signature = :sig, signing_key_id = :kid, published_by = :by, published_at = :now"
            " WHERE id = :id AND organisation_id = :o"
        ),
        {"c": json.dumps(content_json), "m": json.dumps(manifest), "mid": man_id, "pid": pdf_id,
         "sig": signature, "kid": kid, "by": ctx.actor_id, "now": now, "id": rid,
         "o": ctx.organisation_id},
    )  # fmt: skip
    conn.execute(
        text(
            "UPDATE reports SET status = 'superseded', superseded_by = :id"
            " WHERE organisation_id = :o AND lineage_id = :l AND status = 'published'"
            " AND id <> :id"
        ),
        {"id": rid, "o": ctx.organisation_id, "l": row.lineage_id},
    )
    record_audit(
        conn, ctx, action="report.published", resource_type="report", resource_id=rid,
        details={"version": row.version, "pdf_sha256": pdf_sha, "signing_key_id": kid},
    )  # fmt: skip
    return _out(_load(conn, ctx, rid))


def report_pdf(conn: Connection, store: ObjectStore, ctx: RequestContext, rid: str) -> bytes:
    row = _load(conn, ctx, rid)
    if row.pdf_evidence_id is None:
        raise ApiError(ErrorCode.CONFLICT, "The report has not been published.")
    key = conn.execute(
        text("SELECT storage_key FROM evidence_artifacts WHERE id = :e AND organisation_id = :o"),
        {"e": row.pdf_evidence_id, "o": ctx.organisation_id},
    ).scalar_one()
    record_audit(conn, ctx, action="report.downloaded", resource_type="report", resource_id=rid)
    return store.get(key)


def verify_report(
    conn: Connection, store: ObjectStore, ctx: RequestContext, rid: str
) -> ReportVerification:
    """Check the signature, the stored manifest and PDF, and every cited evidence hash."""
    row = _load(conn, ctx, rid)
    if row.manifest is None or row.signature is None:
        raise ApiError(ErrorCode.CONFLICT, "The report has not been published.")
    manifest: dict[str, Any] = row.manifest
    public = _verify_keys().get(row.signing_key_id or "")
    sig_ok = public is not None and verify_manifest(manifest, row.signature, public)

    def stored(eid: str) -> tuple[str, bytes | None]:
        r = conn.execute(
            text("SELECT storage_key, sha256 FROM evidence_artifacts WHERE id = :e"
                 " AND organisation_id = :o"),
            {"e": eid, "o": ctx.organisation_id},
        ).first()  # fmt: skip
        if r is None:
            return "", None
        try:
            return r.sha256, store.get(r.storage_key)
        except OSError:
            return r.sha256, None

    _, pdf = stored(manifest["pdf_evidence_id"])
    pdf_ok = pdf is not None and hashlib.sha256(pdf).hexdigest() == manifest["pdf_sha256"]
    _, man = stored(row.manifest_evidence_id)
    man_ok = man is not None and json.loads(man) == {
        "manifest": manifest,
        "signature": row.signature,
        "alg": "Ed25519",
    }
    mismatches: list[str] = []
    for e in manifest["evidence"]:
        recorded, data = stored(e["id"])
        if data is None or recorded != e["sha256"] or hashlib.sha256(data).hexdigest() != recorded:
            mismatches.append(e["id"])
    content_ok = (
        row.content is not None
        and hashlib.sha256(canonical(row.content)).hexdigest() == manifest["content_sha256"]
    )
    result = ReportVerification(
        report_id=rid, signature_valid=sig_ok, pdf_match=pdf_ok, manifest_match=man_ok and content_ok,
        evidence_checked=len(manifest["evidence"]), evidence_mismatches=mismatches,
        valid=sig_ok and pdf_ok and man_ok and content_ok and not mismatches, verified_at=utcnow(),
    )  # fmt: skip
    record_audit(
        conn, ctx, action="report.verified", resource_type="report", resource_id=rid,
        outcome="success" if result.valid else "error", details={"valid": result.valid},
    )  # fmt: skip
    return result
