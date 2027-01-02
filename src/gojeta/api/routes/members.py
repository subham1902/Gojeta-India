"""Memberships and operator access grants (ROADMAP M8)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from fastapi import status as http_status

from gojeta.api.deps import Tx, require_scopes
from gojeta.api.envelope import Envelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.identity import service
from gojeta.control_plane.identity.service import (
    GrantCreate,
    GrantOut,
    MembershipCreate,
    MembershipOut,
    MembershipPatch,
)

router = APIRouter(tags=["members"])
Admin = Annotated[RequestContext, Depends(require_scopes("members:admin"))]


def _d(m: Any) -> dict[str, Any]:
    return m.model_dump(mode="json")  # type: ignore[no-any-return]


@router.get("/v1/memberships", response_model=Envelope[list[MembershipOut]])
def list_memberships(ctx: Admin, conn: Tx) -> dict[str, Any]:
    return envelope([_d(m) for m in service.list_memberships(conn, ctx)])


@router.post("/v1/memberships", status_code=201, response_model=Envelope[MembershipOut])
def create_membership(body: MembershipCreate, ctx: Admin, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 201, envelope(_d(service.create_membership(conn, ctx, body)))

    return run_once(conn, claimed, handler)


@router.patch("/v1/memberships/{membership_id}", response_model=Envelope[MembershipOut])
def update_membership(
    membership_id: str, body: MembershipPatch, ctx: Admin, claimed: Idem, conn: Tx
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 200, envelope(_d(service.update_membership(conn, ctx, membership_id, body)))

    return run_once(conn, claimed, handler)


@router.post("/v1/memberships/{membership_id}/remove", status_code=http_status.HTTP_200_OK)
def remove_membership(membership_id: str, ctx: Admin, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        service.remove_membership(conn, ctx, membership_id)
        return 200, envelope({"id": membership_id, "removed": True})

    return run_once(conn, claimed, handler)


@router.get("/v1/operator-grants", response_model=Envelope[list[GrantOut]])
def list_grants(ctx: Admin, conn: Tx) -> dict[str, Any]:
    return envelope([_d(g) for g in service.list_grants(conn, ctx)])


@router.post("/v1/operator-grants", status_code=201, response_model=Envelope[GrantOut])
def create_grant(body: GrantCreate, ctx: Admin, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 201, envelope(_d(service.create_grant(conn, ctx, body)))

    return run_once(conn, claimed, handler)


@router.post("/v1/operator-grants/{grant_id}/revoke", response_model=Envelope[GrantOut])
def revoke_grant(grant_id: str, ctx: Admin, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 200, envelope(_d(service.revoke_grant(conn, ctx, grant_id)))

    return run_once(conn, claimed, handler)
