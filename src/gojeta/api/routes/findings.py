"""Findings and their review lifecycle (ROADMAP M7, G-ADR-017)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from gojeta.api.deps import Tx, require_any_scope, require_scopes
from gojeta.api.envelope import Envelope, ListEnvelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.pagination import PageParams
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.findings import service
from gojeta.control_plane.findings.models import (
    FindingHistoryOut,
    FindingOut,
    FindingPatch,
    Severity,
)
from gojeta.control_plane.findings.state import FindingStatus

router = APIRouter(prefix="/v1/findings", tags=["findings"])

Reader = Annotated[RequestContext, Depends(require_scopes("findings:read"))]
Writer = Annotated[
    RequestContext, Depends(require_any_scope("findings:write", "assessments:approve"))
]
_ID = r"^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$"


@router.get("", response_model=ListEnvelope[FindingOut])
def list_findings(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
    project_id: Annotated[str | None, Query(pattern=_ID)] = None,
    assessment_id: Annotated[str | None, Query(pattern=_ID)] = None,
    status: FindingStatus | None = None,
    severity: Severity | None = None,
) -> dict[str, Any]:
    r = service.list_findings(
        conn, ctx, project_id=project_id, assessment_id=assessment_id, status=status,
        severity=severity, limit=page.limit, cursor=page.cursor,
    )  # fmt: skip
    body = envelope([i.model_dump(mode="json") for i in r.items])
    body["meta"]["next_cursor"] = r.next_cursor
    return body


@router.get("/{finding_id}", response_model=Envelope[FindingOut])
def get_finding(finding_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(service.get_finding(conn, ctx, finding_id).model_dump(mode="json"))


@router.get("/{finding_id}/history", response_model=Envelope[list[FindingHistoryOut]])
def finding_history(finding_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    items = service.finding_history(conn, ctx, finding_id)
    return envelope([i.model_dump(mode="json") for i in items])


@router.patch("/{finding_id}", response_model=Envelope[FindingOut])
def update_finding(
    finding_id: str, body: FindingPatch, ctx: Writer, claimed: Idem, conn: Tx
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.update_finding(conn, ctx, finding_id, body)
        return 200, envelope(out.model_dump(mode="json"))

    return run_once(conn, claimed, handler)
