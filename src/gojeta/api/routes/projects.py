from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query
from fastapi import status as http_status

from gojeta.api.deps import Tx, require_scopes
from gojeta.api.envelope import Envelope, ListEnvelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.pagination import PageParams
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.projects import service
from gojeta.control_plane.projects.service import ProjectCreate, ProjectOut, ProjectUpdate

router = APIRouter(prefix="/v1/projects", tags=["projects"])

Reader = Annotated[RequestContext, Depends(require_scopes("projects:read"))]
Writer = Annotated[RequestContext, Depends(require_scopes("projects:write"))]
IdempotencyKey = Annotated[
    str | None,
    Header(
        alias="Idempotency-Key",
        description="Required on POST (1-128 chars). Same key and body replays the stored response.",
    ),
]


def _dump(project: ProjectOut) -> dict[str, Any]:
    return project.model_dump(mode="json")


@router.post("", status_code=http_status.HTTP_201_CREATED, response_model=Envelope[ProjectOut])
def create_project(body: ProjectCreate, ctx: Writer, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        project = service.create_project(conn, ctx, body)
        return http_status.HTTP_201_CREATED, envelope(_dump(project))

    return run_once(conn, claimed, handler)


@router.get("", response_model=ListEnvelope[ProjectOut])
def list_projects(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
) -> dict[str, Any]:
    result = service.list_projects(conn, ctx, limit=page.limit, cursor=page.cursor)
    body = envelope([_dump(p) for p in result.items])
    body["meta"]["next_cursor"] = result.next_cursor  # explicit null on the last page
    return body


@router.get("/{project_id}", response_model=Envelope[ProjectOut])
def get_project(project_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.get_project(conn, ctx, project_id)))


@router.patch("/{project_id}", response_model=Envelope[ProjectOut])
def update_project(
    project_id: str,
    body: ProjectUpdate,
    ctx: Writer,
    conn: Tx,
    idempotency_key: IdempotencyKey = None,
) -> dict[str, Any]:
    return envelope(_dump(service.update_project(conn, ctx, project_id, body)))
