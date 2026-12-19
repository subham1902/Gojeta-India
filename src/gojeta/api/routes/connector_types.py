from typing import Annotated, Any

from fastapi import APIRouter, Depends

from gojeta.api.deps import get_context
from gojeta.api.envelope import ListEnvelope, envelope
from gojeta.connectors import registry
from gojeta.connectors.base.contract import ConnectorTypeInfo
from gojeta.control_plane.context import RequestContext

router = APIRouter(prefix="/v1/connector-types", tags=["connectors"])


@router.get("", response_model=ListEnvelope[ConnectorTypeInfo])
def list_connector_types(
    ctx: Annotated[RequestContext, Depends(get_context)],
) -> dict[str, Any]:
    """Registered connector types (any authenticated key)."""
    body = envelope([t.model_dump(mode="json") for t in registry.list_types()])
    body["meta"]["next_cursor"] = None
    return body
