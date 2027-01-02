from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from fastapi import status as http_status
from pydantic import BaseModel

from gojeta.api.deps import Tx, require_scopes
from gojeta.api.envelope import Envelope, ListEnvelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.pagination import PageParams
from gojeta.control_plane.api_keys import service
from gojeta.control_plane.api_keys.service import ApiKeyCreate, ApiKeyOut
from gojeta.control_plane.context import RequestContext

router = APIRouter(prefix="/v1/api-keys", tags=["api-keys"])

Admin = Annotated[RequestContext, Depends(require_scopes("api_keys:admin"))]


class ApiKeyItem(BaseModel):
    id: str
    name: str
    prefix: str
    scopes: list[str]
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class ApiKeyCreated(BaseModel):
    id: str
    name: str
    prefix: str
    scopes: list[str]
    expires_at: datetime | None
    created_at: datetime
    api_key: str | None  # present only in the creating response; null on idempotent replay


def _item(key: ApiKeyOut) -> dict[str, Any]:
    return key.model_dump(mode="json", exclude={"organisation_id"})


def _created(key: ApiKeyOut, full_key: str | None) -> dict[str, Any]:
    d = key.model_dump(mode="json", include=set(ApiKeyCreated.model_fields) - {"api_key"})
    d["api_key"] = full_key
    return d


def _without_key(body: dict[str, Any]) -> dict[str, Any]:
    """What is persisted for replays: the response with the one-time key removed."""
    return {**body, "data": {**body["data"], "api_key": None}}


@router.post("", status_code=http_status.HTTP_201_CREATED, response_model=Envelope[ApiKeyCreated])
def create_api_key(body: ApiKeyCreate, ctx: Admin, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        key, full_key = service.create_api_key(
            conn,
            ctx,
            name=body.name,
            scopes=body.scopes,
            expires_at=body.expires_at,
            grantor_scopes=ctx.scopes,
        )
        return http_status.HTTP_201_CREATED, envelope(_created(key, full_key))

    return run_once(conn, claimed, handler, store=_without_key)


@router.get("", response_model=ListEnvelope[ApiKeyItem])
def list_api_keys(ctx: Admin, conn: Tx, page: Annotated[PageParams, Query()]) -> dict[str, Any]:
    result = service.list_api_keys(conn, ctx, limit=page.limit, cursor=page.cursor)
    body = envelope([_item(k) for k in result.items])
    body["meta"]["next_cursor"] = result.next_cursor
    return body


@router.post("/{key_id}/revoke", response_model=Envelope[ApiKeyItem])
def revoke_api_key(key_id: str, ctx: Admin, conn: Tx) -> dict[str, Any]:
    return envelope(_item(service.revoke_api_key(conn, ctx, key_id)))


@router.post(
    "/{key_id}/rotate",
    status_code=http_status.HTTP_201_CREATED,
    response_model=Envelope[ApiKeyCreated],
)
def rotate_api_key(key_id: str, ctx: Admin, claimed: Idem, conn: Tx) -> Any:
    """A replacement key (shown once); the old key stays valid for 24 hours."""

    def handler() -> tuple[int, dict[str, Any]]:
        key, full_key = service.rotate_api_key(conn, ctx, key_id)
        return http_status.HTTP_201_CREATED, envelope(_created(key, full_key))

    return run_once(conn, claimed, handler, store=_without_key)
