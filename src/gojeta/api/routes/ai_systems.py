from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, Response
from fastapi import status as http_status
from pydantic import BaseModel

from gojeta.api.deps import Tx, require_scopes
from gojeta.api.envelope import Envelope, ListEnvelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.pagination import PageParams
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.systems import service, versions
from gojeta.control_plane.systems.models import (
    AiSystemCreate,
    AiSystemOut,
    AiSystemUpdate,
    ComponentCreate,
    ComponentOut,
    ComponentUpdate,
    ConfigVersionOut,
    ConfigVersionSummary,
    SystemStatus,
)

router = APIRouter(prefix="/v1/ai-systems", tags=["ai-systems"])

Reader = Annotated[RequestContext, Depends(require_scopes("systems:read"))]
Writer = Annotated[RequestContext, Depends(require_scopes("systems:write"))]
_QUERY_ID = r"^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$"


def _dump(m: BaseModel) -> dict[str, Any]:
    return m.model_dump(mode="json")


def _list(items: list[Any], next_cursor: str | None) -> dict[str, Any]:
    body = envelope([_dump(i) for i in items])
    body["meta"]["next_cursor"] = next_cursor  # explicit null on the last page
    return body


# ---------------------------------------------------------------- systems


@router.post("", status_code=http_status.HTTP_201_CREATED, response_model=Envelope[AiSystemOut])
def create_ai_system(body: AiSystemCreate, ctx: Writer, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.create_system(conn, ctx, body)
        return http_status.HTTP_201_CREATED, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.get("", response_model=ListEnvelope[AiSystemOut])
def list_ai_systems(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
    project_id: Annotated[str | None, Query(max_length=64, pattern=_QUERY_ID)] = None,
    status: SystemStatus | None = None,
) -> dict[str, Any]:
    result = service.list_systems(
        conn, ctx, project_id=project_id, status=status, limit=page.limit, cursor=page.cursor
    )
    return _list(result.items, result.next_cursor)


@router.get("/{system_id}", response_model=Envelope[AiSystemOut])
def get_ai_system(system_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.get_system(conn, ctx, system_id)))


@router.patch("/{system_id}", response_model=Envelope[AiSystemOut])
def update_ai_system(system_id: str, body: AiSystemUpdate, ctx: Writer, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.update_system(conn, ctx, system_id, body)))


# ---------------------------------------------------------------- versions


@router.get("/{system_id}/versions", response_model=ListEnvelope[ConfigVersionSummary])
def list_ai_system_versions(
    system_id: str, ctx: Reader, conn: Tx, page: Annotated[PageParams, Query()]
) -> dict[str, Any]:
    result = versions.list_versions(conn, ctx, system_id, limit=page.limit, cursor=page.cursor)
    return _list(result.items, result.next_cursor)


@router.get("/{system_id}/versions/{version}", response_model=Envelope[ConfigVersionOut])
def get_ai_system_version(
    system_id: str,
    version: Annotated[int, Path(ge=1, le=2_147_483_647)],
    ctx: Reader,
    conn: Tx,
) -> dict[str, Any]:
    return envelope(_dump(versions.get_version(conn, ctx, system_id, version)))


# ---------------------------------------------------------------- components


@router.get("/{system_id}/components", response_model=ListEnvelope[ComponentOut])
def list_components(
    system_id: str, ctx: Reader, conn: Tx, page: Annotated[PageParams, Query()]
) -> dict[str, Any]:
    result = service.list_components(conn, ctx, system_id, limit=page.limit, cursor=page.cursor)
    return _list(result.items, result.next_cursor)


@router.post(
    "/{system_id}/components",
    status_code=http_status.HTTP_201_CREATED,
    response_model=Envelope[ComponentOut],
)
def create_component(
    system_id: str, body: ComponentCreate, ctx: Writer, claimed: Idem, conn: Tx
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.create_component(conn, ctx, system_id, body)
        return http_status.HTTP_201_CREATED, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.patch("/{system_id}/components/{component_id}", response_model=Envelope[ComponentOut])
def update_component(
    system_id: str, component_id: str, body: ComponentUpdate, ctx: Writer, conn: Tx
) -> dict[str, Any]:
    return envelope(_dump(service.update_component(conn, ctx, system_id, component_id, body)))


@router.delete(
    "/{system_id}/components/{component_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
def delete_component(system_id: str, component_id: str, ctx: Writer, conn: Tx) -> Response:
    service.delete_component(conn, ctx, system_id, component_id)
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)
