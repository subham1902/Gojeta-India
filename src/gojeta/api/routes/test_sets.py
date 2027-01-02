from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query
from fastapi import status as http_status

from gojeta.api.deps import Tx, raw_body, require_scopes
from gojeta.api.envelope import Envelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.test_sets import service
from gojeta.control_plane.test_sets.service import TestSetOut

router = APIRouter(tags=["test-sets"])

Reader = Annotated[RequestContext, Depends(require_scopes("assessments:read"))]
Writer = Annotated[RequestContext, Depends(require_scopes("assessments:write"))]
_TYPES = {"application/json", "application/yaml", "application/x-yaml", "text/yaml"}


@router.post(
    "/v1/projects/{project_id}/test-sets/promptfoo",
    status_code=http_status.HTTP_201_CREATED,
    response_model=Envelope[TestSetOut],
    openapi_extra={"requestBody": {"required": True, "content": {
        "application/json": {"schema": {"type": "object"}},
        "application/yaml": {"schema": {"type": "string"}},
    }}},
)  # fmt: skip
def import_promptfoo(
    project_id: str,
    ctx: Writer,
    claimed: Idem,
    conn: Tx,
    data: Annotated[bytes, Depends(raw_body)],
    name: Annotated[str, Query(min_length=1, max_length=200)],
    content_type: Annotated[str | None, Header()] = None,
) -> Any:
    """Import promptfoo red-team output (its generated ``redteam.yaml``, as YAML or JSON) as a
    project test set. Only the prompts and plugin ids are kept."""
    ctype = (content_type or "").split(";")[0].strip().lower()
    if ctype not in _TYPES:
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Send JSON or YAML.")

    def handler() -> tuple[int, dict[str, Any]]:
        out = service.import_promptfoo(
            conn, ctx, project_id, name=name, data=data, content_type=ctype
        )
        return http_status.HTTP_201_CREATED, envelope(out.model_dump(mode="json"))

    return run_once(conn, claimed, handler)


@router.get("/v1/projects/{project_id}/test-sets", response_model=Envelope[list[TestSetOut]])
def list_test_sets(project_id: str, ctx: Reader, conn: Tx) -> Any:
    return envelope(
        [t.model_dump(mode="json") for t in service.list_test_sets(conn, ctx, project_id)]
    )


@router.get("/v1/test-sets/{set_id}", response_model=Envelope[TestSetOut])
def get_test_set(set_id: str, ctx: Reader, conn: Tx) -> Any:
    return envelope(service.get_test_set(conn, ctx, set_id).model_dump(mode="json"))
