from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query
from fastapi import status as http_status

from gojeta.api.deps import Tx, get_object_store, raw_body, require_scopes
from gojeta.api.envelope import Envelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.evidence.store import ObjectStore
from gojeta.control_plane.traces import service
from gojeta.control_plane.traces.service import CanaryToolOut, TraceUploadOut

router = APIRouter(prefix="/v1/ai-systems", tags=["traces"])

Reader = Annotated[RequestContext, Depends(require_scopes("systems:read"))]
Writer = Annotated[RequestContext, Depends(require_scopes("assessments:write", "evidence:read"))]


@router.post(
    "/{system_id}/traces",
    status_code=http_status.HTTP_201_CREATED,
    response_model=Envelope[TraceUploadOut],
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
        }
    },
)
def upload_trace(
    system_id: str,
    ctx: Writer,
    claimed: Idem,
    conn: Tx,
    store: Annotated[ObjectStore, Depends(get_object_store)],
    data: Annotated[bytes, Depends(raw_body)],
    assessment_id: Annotated[str, Query(max_length=40)],
    component_id: Annotated[str, Query(max_length=40)],
    content_type: Annotated[str | None, Header()] = None,
) -> Any:
    """Upload an agent trace (OTLP JSON or a LangSmith run export, at most 50 MiB) for passive
    analysis. The trace is stored as evidence and each analyser result becomes a `detected`
    finding on the assessment."""
    if (content_type or "").split(";")[0].strip().lower() != "application/json":
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Send the trace as application/json.")

    def handler() -> tuple[int, dict[str, Any]]:
        out = service.upload_trace(conn, store, ctx, system_id, assessment_id=assessment_id,
                                   component_id=component_id, data=data)  # fmt: skip
        return http_status.HTTP_201_CREATED, envelope(out.model_dump(mode="json"))

    return run_once(conn, claimed, handler)


@router.get("/{system_id}/canary-tools", response_model=Envelope[list[CanaryToolOut]])
def list_canary_tools(system_id: str, ctx: Reader, conn: Tx) -> Any:
    """The canary tool URLs to register in the agent's staging configuration."""
    return envelope([t.model_dump(mode="json") for t in service.canary_tools(conn, ctx, system_id)])
