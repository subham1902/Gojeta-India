"""Reports: drafts, signed publication, revisions, PDF download and verification (ROADMAP M7)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from fastapi import status as http_status
from fastapi.responses import Response

from gojeta.api.deps import Tx, get_object_store, require_scopes
from gojeta.api.envelope import Envelope, ListEnvelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.pagination import PageParams
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.evidence.store import ObjectStore
from gojeta.control_plane.reporting import service
from gojeta.control_plane.reporting.service import (
    ReportCreate,
    ReportOut,
    ReportPatch,
    ReportVerification,
)

router = APIRouter(tags=["reports"])

Reader = Annotated[RequestContext, Depends(require_scopes("reports:read"))]
Writer = Annotated[RequestContext, Depends(require_scopes("reports:write"))]
StoreDep = Annotated[ObjectStore, Depends(get_object_store)]
_ID = r"^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$"


def _env(out: Any) -> dict[str, Any]:
    return envelope(out.model_dump(mode="json"))


@router.post(
    "/v1/reports", status_code=http_status.HTTP_201_CREATED, response_model=Envelope[ReportOut]
)
def create_report(body: ReportCreate, ctx: Writer, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 201, _env(service.create_report(conn, ctx, body))

    return run_once(conn, claimed, handler)


@router.get("/v1/reports", response_model=ListEnvelope[ReportOut])
def list_reports(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
    project_id: Annotated[str | None, Query(pattern=_ID)] = None,
) -> dict[str, Any]:
    r = service.list_reports(conn, ctx, project_id=project_id, limit=page.limit, cursor=page.cursor)
    body = envelope([i.model_dump(mode="json") for i in r.items])
    body["meta"]["next_cursor"] = r.next_cursor
    return body


@router.get("/v1/report-signing-key", response_model=Envelope[dict[str, str]])
def report_signing_key(ctx: Reader) -> dict[str, Any]:
    """The public key that verifies report manifests (Ed25519, raw, base64url)."""
    return envelope(service.signing_public_key())


@router.get("/v1/reports/{report_id}", response_model=Envelope[ReportOut])
def get_report(report_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return _env(service.get_report(conn, ctx, report_id))


@router.patch("/v1/reports/{report_id}", response_model=Envelope[ReportOut])
def update_report(report_id: str, body: ReportPatch, ctx: Writer, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 200, _env(service.update_report(conn, ctx, report_id, body))

    return run_once(conn, claimed, handler)


@router.post("/v1/reports/{report_id}/publish", response_model=Envelope[ReportOut])
def publish_report(report_id: str, ctx: Writer, claimed: Idem, conn: Tx, store: StoreDep) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 200, _env(service.publish_report(conn, store, ctx, report_id))

    return run_once(conn, claimed, handler)


@router.post(
    "/v1/reports/{report_id}/revise",
    status_code=http_status.HTTP_201_CREATED,
    response_model=Envelope[ReportOut],
)
def revise_report(report_id: str, ctx: Writer, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 201, _env(service.revise_report(conn, ctx, report_id))

    return run_once(conn, claimed, handler)


@router.post("/v1/reports/{report_id}/verify", response_model=Envelope[ReportVerification])
def verify_report(report_id: str, ctx: Reader, claimed: Idem, conn: Tx, store: StoreDep) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 200, _env(service.verify_report(conn, store, ctx, report_id))

    return run_once(conn, claimed, handler)


@router.get(
    "/v1/reports/{report_id}/pdf",
    response_class=Response,
    responses={200: {"content": {"application/pdf": {}}}},
)
def report_pdf(report_id: str, ctx: Reader, conn: Tx, store: StoreDep) -> Response:
    data = service.report_pdf(conn, store, ctx, report_id)
    return Response(
        data,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{report_id}.pdf"',
            "Cache-Control": "no-store",
        },
    )
