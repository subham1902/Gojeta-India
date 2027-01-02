"""Evidence metadata, content and verification (ROADMAP M7)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from gojeta.api.deps import Tx, get_object_store, require_scopes
from gojeta.api.envelope import Envelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.evidence import service
from gojeta.control_plane.evidence.service import EvidenceOut, EvidenceVerification
from gojeta.control_plane.evidence.store import ObjectStore

router = APIRouter(tags=["evidence"])

Reader = Annotated[RequestContext, Depends(require_scopes("evidence:read"))]
ObjectStoreDep = Annotated[ObjectStore, Depends(get_object_store)]


class EvidenceWithBody(EvidenceOut):
    body: Any = None


@router.get("/v1/evidence/{evidence_id}", response_model=Envelope[EvidenceWithBody])
def get_evidence(evidence_id: str, ctx: Reader, conn: Tx, store: ObjectStoreDep) -> Any:
    meta, body = service.get_evidence(conn, store, ctx, evidence_id)
    return envelope({**meta.model_dump(mode="json"), "body": body})


@router.post("/v1/evidence/{evidence_id}/verify", response_model=Envelope[EvidenceVerification])
def verify_evidence(
    evidence_id: str, ctx: Reader, claimed: Idem, conn: Tx, store: ObjectStoreDep
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out: BaseModel = service.verify_evidence(conn, store, ctx, evidence_id)
        return 200, envelope(out.model_dump(mode="json"))

    return run_once(conn, claimed, handler)
