from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query
from fastapi import status as http_status
from redis import Redis

from gojeta.api.deps import Tx, get_object_store, get_redis, raw_body, require_scopes
from gojeta.api.envelope import Envelope, ListEnvelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.pagination import PageParams
from gojeta.control_plane.authorisations import service
from gojeta.control_plane.authorisations.service import (
    AuthorisationCreate,
    AuthorisationOut,
    AuthorisationRevoke,
)
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.evidence.store import ObjectStore

router = APIRouter(prefix="/v1/authorisations", tags=["authorisations"])

Reader = Annotated[RequestContext, Depends(require_scopes("authorisations:read"))]
Writer = Annotated[RequestContext, Depends(require_scopes("authorisations:write"))]
RedisDep = Annotated[Redis, Depends(get_redis)]


def _dump(a: AuthorisationOut) -> dict[str, Any]:
    return a.model_dump(mode="json")


@router.post(
    "", status_code=http_status.HTTP_201_CREATED, response_model=Envelope[AuthorisationOut]
)
def create_authorisation(body: AuthorisationCreate, ctx: Writer, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.create_authorisation(conn, ctx, body)
        return http_status.HTTP_201_CREATED, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.get("", response_model=ListEnvelope[AuthorisationOut])
def list_authorisations(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
    project_id: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, Any]:
    result = service.list_authorisations(
        conn, ctx, project_id=project_id, limit=page.limit, cursor=page.cursor
    )
    body = envelope([_dump(a) for a in result.items])
    body["meta"]["next_cursor"] = result.next_cursor
    return body


@router.get("/{authorisation_id}", response_model=Envelope[AuthorisationOut])
def get_authorisation(authorisation_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.get_authorisation(conn, ctx, authorisation_id)))


@router.post("/{authorisation_id}/revoke", response_model=Envelope[AuthorisationOut])
def revoke_authorisation(
    authorisation_id: str,
    body: AuthorisationRevoke,
    ctx: Writer,
    claimed: Idem,
    conn: Tx,
    redis_client: RedisDep,
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.revoke_authorisation(conn, ctx, authorisation_id, body.reason, redis_client)
        return http_status.HTTP_200_OK, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.post(
    "/{authorisation_id}/document",
    response_model=Envelope[AuthorisationOut],
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/pdf": {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
def attach_document(
    authorisation_id: str,
    ctx: Writer,
    claimed: Idem,
    conn: Tx,
    store: Annotated[ObjectStore, Depends(get_object_store)],
    data: Annotated[bytes, Depends(raw_body)],
    content_type: Annotated[str | None, Header()] = None,
) -> Any:
    """Attach the signed authorisation as a PDF (raw body, ``Content-Type: application/pdf``,
    at most 20 MiB). The file's SHA-256 must equal ``document_sha256``."""
    if (content_type or "").split(";")[0].strip().lower() != "application/pdf":
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Send the document as application/pdf.")

    def handler() -> tuple[int, dict[str, Any]]:
        out = service.attach_document(conn, store, ctx, authorisation_id, data)
        return http_status.HTTP_200_OK, envelope(_dump(out))

    return run_once(conn, claimed, handler)
