from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from gojeta.api.deps import Tx, require_scopes
from gojeta.api.envelope import ListEnvelope, envelope
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.pagination import PageParams
from gojeta.control_plane.audit import service
from gojeta.control_plane.audit.service import AuditEventOut
from gojeta.control_plane.context import RequestContext

router = APIRouter(prefix="/v1/audit-events", tags=["audit"])

Reader = Annotated[RequestContext, Depends(require_scopes("audit:read"))]


@router.get("", response_model=ListEnvelope[AuditEventOut])
def list_audit_events(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
    resource_type: Annotated[str | None, Query(max_length=100)] = None,
    resource_id: Annotated[str | None, Query(max_length=200)] = None,
    action: Annotated[str | None, Query(max_length=100)] = None,
    since: Annotated[
        datetime | None, Query(description="Timezone-aware; events at or after.")
    ] = None,
) -> dict[str, Any]:
    if since is not None and since.tzinfo is None:
        raise ApiError(
            ErrorCode.VALIDATION_FAILED,
            "Request validation failed.",
            {
                "errors": [
                    {"loc": ["query", "since"], "msg": "since must include a timezone offset"}
                ]
            },
        )
    result = service.list_audit_events(
        conn,
        ctx,
        limit=page.limit,
        cursor=page.cursor,
        resource_type=resource_type,
        resource_id=resource_id,
        action=action,
        since=since,
    )
    body = envelope([e.model_dump(mode="json") for e in result.items])
    body["meta"]["next_cursor"] = result.next_cursor
    return body
