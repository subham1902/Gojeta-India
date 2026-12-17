from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from gojeta.api.deps import Tx, require_scopes
from gojeta.api.envelope import Envelope, envelope
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.organisations.service import get_organisation

any_key = require_scopes()  # any authenticated key
router = APIRouter(prefix="/v1/organisations", tags=["organisations"])


class OrganisationCurrent(BaseModel):
    id: str
    name: str
    slug: str
    kind: Literal["gojeta", "customer"]
    created_at: datetime


@router.get("/current", response_model=Envelope[OrganisationCurrent])
def current_organisation(
    ctx: Annotated[RequestContext, Depends(any_key)],
    conn: Tx,
) -> dict[str, Any]:
    org = get_organisation(conn, ctx.organisation_id)
    if org is None:  # key outlived its organisation: indistinguishable from not found
        raise ApiError(ErrorCode.NOT_FOUND, "Resource not found.")
    return envelope(OrganisationCurrent(**org.model_dump()).model_dump(mode="json"))
