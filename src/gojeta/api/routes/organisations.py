from typing import Annotated, Any

from fastapi import APIRouter, Depends
from sqlalchemy import Connection

from gojeta.api.deps import get_tx, require_scopes
from gojeta.api.envelope import envelope
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.organisations.service import get_organisation

any_key = require_scopes()  # any authenticated key
router = APIRouter(prefix="/v1/organisations", tags=["organisations"])


@router.get("/current")
def current_organisation(
    ctx: Annotated[RequestContext, Depends(any_key)],
    conn: Annotated[Connection, Depends(get_tx)],
) -> dict[str, Any]:
    org = get_organisation(conn, ctx.organisation_id)
    if org is None:  # key outlived its organisation: indistinguishable from not found
        raise ApiError(ErrorCode.NOT_FOUND, "Resource not found.")
    return envelope(org.model_dump(mode="json"))
