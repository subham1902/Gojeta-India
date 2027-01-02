"""People: login resolution, session contexts, memberships and operator grants (ROADMAP M8).

- Login binds an IdP identity to an invited user by verified email on first sign-in; unknown
  people get no account (403).
- Every request re-reads the user's memberships, so removing a membership or disabling a user
  takes effect on the next request.
- An operator (role ``operator`` in a Gojeta organisation) works in a customer tenant only
  under an active grant from that tenant; without one the tenant does not exist for them (404).
  Operator actions are audited with ``actor_type='operator'``.
- Roles in ``MFA_ROLES`` need a multi-factor sign-in (``amr`` contains ``mfa``, or the configured
  ``acr``); otherwise every request gets 403 ``MFA_REQUIRED``.
"""

from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import Connection, text

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.time import utcnow
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import system_transaction, tenant_transaction
from gojeta.control_plane.identity.oidc import IdTokenClaims
from gojeta.control_plane.identity.roles import (
    MFA_ROLES,
    OPERATOR_TENANT_SCOPES,
    ROLES,
    Role,
    scopes_for,
)
from gojeta.control_plane.identity.sessions import Session

__all__ = [
    "GrantCreate",
    "GrantOut",
    "MembershipCreate",
    "MembershipOut",
    "MembershipPatch",
    "OrgChoice",
    "create_grant",
    "create_membership",
    "list_grants",
    "list_memberships",
    "orgs_for_user",
    "remove_membership",
    "resolve_login",
    "revoke_grant",
    "session_context",
    "update_membership",
]

MAX_GRANT = timedelta(days=30)


class OrgChoice(BaseModel):
    organisation_id: str
    name: str
    role: str
    via: str  # "membership" | "operator_grant"
    expires_at: datetime | None = None


def _auth_fail() -> ApiError:
    return ApiError(ErrorCode.AUTHENTICATION_REQUIRED, "Authentication required.")


# -- login -------------------------------------------------------------------------------------
def resolve_login(claims: IdTokenClaims) -> str:
    with system_transaction() as conn:
        row = conn.execute(
            text("SELECT * FROM auth_find_user(:i, :s)"),
            {"i": claims.issuer, "s": claims.subject},
        ).first()
        if row is None and claims.email:
            row = conn.execute(
                text("SELECT * FROM auth_claim_user(:i, :s, :e, :n, :v)"),
                {"i": claims.issuer, "s": claims.subject, "e": claims.email, "n": claims.name,
                 "v": claims.email_verified},
            ).first()  # fmt: skip
    if row is None:
        raise ApiError(
            ErrorCode.FORBIDDEN, "No Gojeta account for this sign-in. Ask for an invitation."
        )
    if row.status != "active":
        raise ApiError(ErrorCode.FORBIDDEN, "This account is disabled.")
    return str(row.user_id)


def orgs_for_user(user_id: str) -> list[OrgChoice]:
    with system_transaction() as conn:
        mems = list(conn.execute(text("SELECT * FROM auth_user_memberships(:u)"), {"u": user_id}))
        out = [
            OrgChoice(
                organisation_id=m.organisation_id, name=m.org_name, role=m.role, via="membership"
            )
            for m in mems
        ]
        if any(m.role == "operator" and m.org_kind == "gojeta" for m in mems):
            have = {o.organisation_id for o in out}
            for g in conn.execute(text("SELECT * FROM auth_operator_grants(:u)"), {"u": user_id}):
                if g.organisation_id not in have:
                    out.append(OrgChoice(organisation_id=g.organisation_id, name=g.org_name,
                                         role="operator", via="operator_grant",
                                         expires_at=g.expires_at))  # fmt: skip
    return out


def session_context(
    session: Session, *, request_id: str, ip: str | None, user_agent: str | None
) -> RequestContext:
    choices = {o.organisation_id: o for o in orgs_for_user(session.user_id)}
    choice = choices.get(session.active_org)
    if choice is None:
        raise _auth_fail()  # membership removed, grant expired or user disabled
    if choice.role in MFA_ROLES and not session.mfa:
        raise ApiError(
            ErrorCode.MFA_REQUIRED,
            "This role needs a multi-factor sign-in. Sign in again with MFA.",
        )
    if choice.via == "operator_grant":
        return RequestContext(
            organisation_id=choice.organisation_id, actor_type="operator",
            actor_id=session.user_id, scopes=OPERATOR_TENANT_SCOPES, request_id=request_id,
            ip=ip, user_agent=user_agent,
        )  # fmt: skip
    return RequestContext(
        organisation_id=choice.organisation_id, actor_type="user", actor_id=session.user_id,
        scopes=scopes_for(choice.role), request_id=request_id, ip=ip, user_agent=user_agent,
    )  # fmt: skip


# -- memberships -------------------------------------------------------------------------------
class MembershipCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(pattern=r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$", max_length=320)
    display_name: str = Field(default="", max_length=200)
    role: Role


class MembershipPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role


class MembershipOut(BaseModel):
    id: str
    organisation_id: str
    user_id: str
    email: str
    display_name: str
    status: str
    role: str
    last_login_at: datetime | None
    created_at: datetime


_MEMBER_SELECT = (
    "SELECT m.id, m.organisation_id, m.user_id, u.email, u.display_name, u.status, m.role,"
    " u.last_login_at, m.created_at FROM memberships m JOIN users u ON u.id = m.user_id"
)


def _org_kind(conn: Connection, ctx: RequestContext) -> str:
    return str(
        conn.execute(
            text("SELECT kind FROM organisations WHERE id = :o"), {"o": ctx.organisation_id}
        ).scalar_one()
    )


def _member(conn: Connection, ctx: RequestContext, mid: str) -> MembershipOut:
    row = conn.execute(
        text(f"{_MEMBER_SELECT} WHERE m.id = :id AND m.organisation_id = :o"),
        {"id": mid, "o": ctx.organisation_id},
    ).first()
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Membership not found.")
    return MembershipOut.model_validate(dict(row._mapping))


def list_memberships(conn: Connection, ctx: RequestContext) -> list[MembershipOut]:
    rows = conn.execute(
        text(f"{_MEMBER_SELECT} WHERE m.organisation_id = :o ORDER BY m.created_at, m.id"),
        {"o": ctx.organisation_id},
    )
    return [MembershipOut.model_validate(dict(r._mapping)) for r in rows]


def _check_role(conn: Connection, ctx: RequestContext, role: str) -> None:
    if role not in ROLES:
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Unknown role.")
    if role == "operator" and _org_kind(conn, ctx) != "gojeta":
        raise ApiError(
            ErrorCode.VALIDATION_FAILED, "The operator role exists only in Gojeta organisations."
        )


def create_membership(
    conn: Connection, ctx: RequestContext, body: MembershipCreate
) -> MembershipOut:
    _check_role(conn, ctx, body.role)
    uid = conn.execute(
        text("SELECT invite_user(:id, :e, :n)"),
        {"id": new_id("usr"), "e": body.email, "n": body.display_name},
    ).scalar_one()
    mid = new_id("mem")
    inserted = conn.execute(
        text(
            "INSERT INTO memberships (id, organisation_id, user_id, role, created_by)"
            " VALUES (:id, :o, :u, :r, :by) ON CONFLICT (organisation_id, user_id) DO NOTHING"
            " RETURNING id"
        ),
        {"id": mid, "o": ctx.organisation_id, "u": uid, "r": body.role, "by": ctx.actor_id},
    ).scalar_one_or_none()
    if inserted is None:
        raise ApiError(ErrorCode.CONFLICT, "This person is already a member.")
    record_audit(
        conn, ctx, action="membership.created", resource_type="membership", resource_id=mid,
        details={"user_id": uid, "role": body.role},
    )  # fmt: skip
    return _member(conn, ctx, mid)


def _guard_self(ctx: RequestContext, m: MembershipOut) -> None:
    if ctx.actor_type in ("user", "operator") and m.user_id == ctx.actor_id:
        raise ApiError(ErrorCode.CONFLICT, "You cannot change or remove your own membership.")


def update_membership(
    conn: Connection, ctx: RequestContext, mid: str, body: MembershipPatch
) -> MembershipOut:
    m = _member(conn, ctx, mid)
    _guard_self(ctx, m)
    _check_role(conn, ctx, body.role)
    conn.execute(
        text("UPDATE memberships SET role = :r WHERE id = :id AND organisation_id = :o"),
        {"r": body.role, "id": mid, "o": ctx.organisation_id},
    )
    record_audit(
        conn, ctx, action="membership.updated", resource_type="membership", resource_id=mid,
        details={"from": m.role, "to": body.role},
    )  # fmt: skip
    return _member(conn, ctx, mid)


def remove_membership(conn: Connection, ctx: RequestContext, mid: str) -> None:
    m = _member(conn, ctx, mid)
    _guard_self(ctx, m)
    conn.execute(
        text("DELETE FROM memberships WHERE id = :id AND organisation_id = :o"),
        {"id": mid, "o": ctx.organisation_id},
    )
    record_audit(
        conn, ctx, action="membership.removed", resource_type="membership", resource_id=mid,
        details={"user_id": m.user_id, "role": m.role},
    )  # fmt: skip


# -- operator grants ---------------------------------------------------------------------------
class GrantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operator_user_id: str
    reason: str = Field(min_length=3, max_length=1000)
    expires_at: datetime

    @field_validator("expires_at")
    @classmethod
    def _window(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("expires_at must include a timezone offset")
        now = utcnow()
        if v <= now or v > now + MAX_GRANT - timedelta(seconds=5):
            raise ValueError("expires_at must be in the future and at most 30 days ahead")
        return v


class GrantOut(BaseModel):
    id: str
    organisation_id: str
    operator_user_id: str
    reason: str
    granted_by: str
    auto_granted_by_contract: bool
    expires_at: datetime
    revoked_at: datetime | None
    created_at: datetime


_GRANT_COLS = (
    "id, organisation_id, operator_user_id, reason, granted_by, auto_granted_by_contract,"
    " expires_at, revoked_at, created_at"
)


def create_grant(conn: Connection, ctx: RequestContext, body: GrantCreate) -> GrantOut:
    if _org_kind(conn, ctx) == "gojeta":
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Grants are given by customer organisations.")
    if not conn.execute(
        text("SELECT auth_is_operator(:u)"), {"u": body.operator_user_id}
    ).scalar_one():
        raise ApiError(ErrorCode.NOT_FOUND, "Operator not found.")
    gid = new_id("opg")
    row = conn.execute(
        text(
            "INSERT INTO operator_access_grants (id, organisation_id, operator_user_id, reason,"
            f" granted_by, expires_at) VALUES (:id, :o, :u, :r, :by, :exp) RETURNING {_GRANT_COLS}"
        ),
        {"id": gid, "o": ctx.organisation_id, "u": body.operator_user_id, "r": body.reason,
         "by": ctx.actor_id, "exp": body.expires_at},
    ).one()  # fmt: skip
    record_audit(
        conn, ctx, action="operator_grant.created", resource_type="operator_grant",
        resource_id=gid, details={"operator_user_id": body.operator_user_id,
                                  "expires_at": body.expires_at.isoformat()},
    )  # fmt: skip
    return GrantOut.model_validate(dict(row._mapping))


def list_grants(conn: Connection, ctx: RequestContext) -> list[GrantOut]:
    rows = conn.execute(
        text(f"SELECT {_GRANT_COLS} FROM operator_access_grants WHERE organisation_id = :o"
             " ORDER BY created_at DESC, id DESC"),
        {"o": ctx.organisation_id},
    )  # fmt: skip
    return [GrantOut.model_validate(dict(r._mapping)) for r in rows]


def revoke_grant(conn: Connection, ctx: RequestContext, gid: str) -> GrantOut:
    row = conn.execute(
        text(
            f"UPDATE operator_access_grants SET revoked_at = now() WHERE id = :id"
            f" AND organisation_id = :o AND revoked_at IS NULL RETURNING {_GRANT_COLS}"
        ),
        {"id": gid, "o": ctx.organisation_id},
    ).first()
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Active grant not found.")
    record_audit(conn, ctx, action="operator_grant.revoked", resource_type="operator_grant",
                 resource_id=gid)  # fmt: skip
    return GrantOut.model_validate(dict(row._mapping))


def audit_login(user_id: str, org_id: str, ctx_kw: dict[str, Any]) -> None:
    with tenant_transaction(org_id) as conn:
        record_audit(
            conn,
            RequestContext(organisation_id=org_id, actor_type="user", actor_id=user_id,
                           scopes=frozenset(), **ctx_kw),
            action="user.logged_in", resource_type="user", resource_id=user_id,
        )  # fmt: skip
