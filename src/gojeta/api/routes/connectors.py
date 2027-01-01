from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Body, Depends, Query
from fastapi import status as http_status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from redis import Redis

from gojeta.api.deps import Tx, get_dispatcher, get_redis, get_secret_store, require_scopes
from gojeta.api.envelope import Envelope, ListEnvelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.pagination import PageParams
from gojeta.common.time import utcnow
from gojeta.control_plane.connectors import service
from gojeta.control_plane.connectors.service import (
    ConnectorCreate,
    ConnectorHealthOut,
    ConnectorOut,
    ConnectorUpdate,
)
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.jobs.dispatcher import Dispatcher
from gojeta.control_plane.secrets.store import SecretStore

router = APIRouter(prefix="/v1/connectors", tags=["connectors"])

Reader = Annotated[RequestContext, Depends(require_scopes("connectors:read"))]
Writer = Annotated[RequestContext, Depends(require_scopes("connectors:write"))]
RedisDep = Annotated[Redis, Depends(get_redis)]
StoreDep = Annotated[SecretStore, Depends(get_secret_store)]
DispatcherDep = Annotated[Callable[[SecretStore], Dispatcher], Depends(get_dispatcher)]


class ConnectorRevoke(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _nul(cls, v: str | None) -> str | None:
        if v is not None and "\x00" in v:
            raise ValueError("must not contain NUL characters")
        return v


def _dump(c: BaseModel) -> dict[str, Any]:
    return c.model_dump(mode="json")


@router.post("", status_code=http_status.HTTP_201_CREATED, response_model=Envelope[ConnectorOut])
def create_connector(
    body: ConnectorCreate, ctx: Writer, claimed: Idem, conn: Tx, store: StoreDep
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.create_connector(conn, ctx, body, store)
        return http_status.HTTP_201_CREATED, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.get("", response_model=ListEnvelope[ConnectorOut])
def list_connectors(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
    project_id: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, Any]:
    items, nxt = service.list_connectors(
        conn, ctx, project_id=project_id, limit=page.limit, cursor=page.cursor
    )
    body = envelope([_dump(c) for c in items])
    body["meta"]["next_cursor"] = nxt
    return body


@router.get("/{connector_id}", response_model=Envelope[ConnectorOut])
def get_connector(connector_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.get_connector(conn, ctx, connector_id)))


@router.patch("/{connector_id}", response_model=Envelope[ConnectorOut])
def update_connector(
    connector_id: str, body: ConnectorUpdate, ctx: Writer, conn: Tx, store: StoreDep
) -> dict[str, Any]:
    return envelope(_dump(service.update_connector(conn, ctx, connector_id, body, store)))


@router.post(
    "/{connector_id}/validate",
    status_code=http_status.HTTP_202_ACCEPTED,
    response_model=Envelope[ConnectorOut],
)
def validate_connector(
    connector_id: str,
    ctx: Writer,
    claimed: Idem,
    conn: Tx,
    background: BackgroundTasks,
    make_dispatcher: DispatcherDep,
    store: StoreDep,
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out, pending = service.request_validation(conn, ctx, connector_id, utcnow())
        if pending is not None:
            dispatcher = make_dispatcher(store)  # 503 here rolls the state change back
            # Runs after the response, i.e. after Tx has committed the job row. A replayed
            # request never reaches this handler, so it never re-dispatches.
            background.add_task(dispatcher.dispatch, pending, ctx)
        return http_status.HTTP_202_ACCEPTED, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.post("/{connector_id}/suspend", response_model=Envelope[ConnectorOut])
def suspend_connector(
    connector_id: str, ctx: Writer, claimed: Idem, conn: Tx, redis_client: RedisDep
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.suspend_connector(conn, ctx, connector_id, redis_client)
        return http_status.HTTP_200_OK, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.post("/{connector_id}/revoke", response_model=Envelope[ConnectorOut])
def revoke_connector(
    connector_id: str,
    ctx: Writer,
    claimed: Idem,
    conn: Tx,
    redis_client: RedisDep,
    store: StoreDep,
    body: Annotated[ConnectorRevoke | None, Body()] = None,
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.revoke_connector(
            conn, ctx, connector_id, redis_client, store, body.reason if body else None
        )
        return http_status.HTTP_200_OK, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.get("/{connector_id}/health", response_model=Envelope[ConnectorHealthOut])
def connector_health(connector_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.get_health(conn, ctx, connector_id)))
