"""API key persistence, lookup/authentication and revocation."""

import ipaddress
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import Connection, text
from sqlalchemy.exc import IntegrityError

from gojeta.common.config import get_settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.control_plane.api_keys.keys import (
    ALL_SCOPES,
    KILLSWITCH_SCOPE,
    generate_api_key,
    is_well_formed,
    verify_api_key,
)
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import system_transaction, tenant_transaction

logger = logging.getLogger("gojeta.auth")

AUTH_MESSAGE = "Authentication required."
LAST_USED_INTERVAL_SECONDS = 60
_PREFIX_RETRIES = 5


class ApiKeyOut(BaseModel):
    id: str
    organisation_id: str
    name: str
    prefix: str
    scopes: list[str]
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


_COLUMNS = (
    "id, organisation_id, name, prefix, scopes, expires_at, last_used_at, revoked_at, created_at"
)


class ApiKeyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    scopes: list[str] = Field(max_length=100)
    expires_at: datetime | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("name must not contain NUL characters")
        return v

    @field_validator("expires_at")
    @classmethod
    def _expiry(cls, v: datetime | None) -> datetime | None:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("expires_at must include a timezone offset")
        if v <= datetime.now(UTC):
            raise ValueError("expires_at must be in the future")
        return v


def _pepper() -> bytes:
    return get_settings().api_key_pepper.get_secret_value().encode()


def _auth_error() -> ApiError:
    return ApiError(ErrorCode.AUTHENTICATION_REQUIRED, AUTH_MESSAGE)


def create_api_key(
    conn: Connection,
    ctx: RequestContext,
    *,
    name: str,
    scopes: list[str],
    expires_at: datetime | None = None,
    grantor_scopes: frozenset[str],
) -> tuple[ApiKeyOut, str]:
    """Create a key in `ctx.organisation_id` (the caller's transaction must be scoped to it).

    `grantor_scopes` (required) are the calling key's scopes: the new key may only receive a
    subset. The bootstrap CLI and test fixtures pass `ALL_SCOPES` explicitly to bypass the limit.

    Returns the stored record and the full key, which is shown to the caller exactly once.
    """
    if not name.strip():
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Key name is required.")
    unknown = sorted(set(scopes) - ALL_SCOPES)
    if unknown:
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Unknown scope.", {"unknown_scopes": unknown})
    missing = sorted(set(scopes) - grantor_scopes)
    if missing:
        raise ApiError(
            ErrorCode.INSUFFICIENT_SCOPE,
            "Cannot grant scopes the calling key does not have.",
            {"missing_scopes": missing},
        )
    if KILLSWITCH_SCOPE in scopes:
        kind = conn.execute(
            text("SELECT kind FROM organisations WHERE id = :o"), {"o": ctx.organisation_id}
        ).scalar_one_or_none()
        if kind != "gojeta":
            raise ApiError(
                ErrorCode.VALIDATION_FAILED,
                "Scope admin:killswitch can only be granted to Gojeta organisation keys.",
            )
    pepper = _pepper()
    key_id = new_id("key")
    for _ in range(_PREFIX_RETRIES):
        generated = generate_api_key(get_settings().env, pepper)
        try:
            with conn.begin_nested():
                row = conn.execute(
                    text(
                        "INSERT INTO api_keys (id, organisation_id, name, prefix, secret_hash,"
                        " scopes, created_by, expires_at)"
                        " VALUES (:id, :org, :name, :prefix, :hash, :scopes, :by, :exp)"
                        f" RETURNING {_COLUMNS}"
                    ),
                    {
                        "id": key_id,
                        "org": ctx.organisation_id,
                        "name": name,
                        "prefix": generated.prefix,
                        "hash": generated.secret_hash,
                        "scopes": sorted(set(scopes)),
                        "by": ctx.actor_id,
                        "exp": expires_at,
                    },
                ).one()
        except IntegrityError:
            continue  # prefix collision: draw a new key
        record_audit(
            conn,
            ctx,
            action="api_key.created",
            resource_type="api_key",
            resource_id=key_id,
            details={"name": name, "scopes": sorted(set(scopes)), "prefix": generated.prefix},
        )
        return ApiKeyOut(**row._mapping), generated.full_key
    raise ApiError(ErrorCode.INTERNAL_ERROR, "Could not allocate a key prefix.")


def list_api_keys(
    conn: Connection, ctx: RequestContext, *, limit: int, cursor: str | None
) -> Page[ApiKeyOut]:
    sql = f"SELECT {_COLUMNS} FROM api_keys WHERE organisation_id = :org"
    params: dict[str, Any] = {"org": ctx.organisation_id, "n": limit + 1}
    if cursor is not None:
        c_at, c_id = decode_cursor(cursor)
        sql += " AND (created_at, id) < (CAST(:c AS timestamptz), :i)"
        params |= {"c": c_at, "i": c_id}
    sql += " ORDER BY created_at DESC, id DESC LIMIT :n"
    rows = [ApiKeyOut(**r._mapping) for r in conn.execute(text(sql), params)]
    items = rows[:limit]
    next_cursor = encode_cursor(items[-1].created_at, items[-1].id) if len(rows) > limit else None
    return Page(items=items, next_cursor=next_cursor)


def revoke_api_key(conn: Connection, ctx: RequestContext, key_id: str) -> ApiKeyOut:
    """Revoke a key of the caller's organisation.

    Checks in order: unknown/other tenant 404, self 409 (lock-out), already revoked 409,
    target scopes not a subset of the caller's 403 (a lesser key cannot lock out a greater one).
    """
    row = conn.execute(
        text(
            f"SELECT {_COLUMNS} FROM api_keys WHERE id = :id AND organisation_id = :org FOR UPDATE"
        ),
        {"id": key_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Resource not found.")
    if key_id == ctx.actor_id:
        raise ApiError(ErrorCode.CONFLICT, "A key cannot revoke itself.")
    if row.revoked_at is not None:
        raise ApiError(ErrorCode.INVALID_STATE_TRANSITION, "API key is already revoked.")
    not_covered = sorted(set(row.scopes) - ctx.scopes)
    if not_covered:
        raise ApiError(
            ErrorCode.INSUFFICIENT_SCOPE,
            "Cannot revoke a key with scopes the calling key does not have.",
            {"missing_scopes": not_covered},
        )
    updated = conn.execute(
        text(
            "UPDATE api_keys SET revoked_at = now() WHERE id = :id AND organisation_id = :org"
            f" RETURNING {_COLUMNS}"
        ),
        {"id": key_id, "org": ctx.organisation_id},
    ).one()
    record_audit(conn, ctx, action="api_key.revoked", resource_type="api_key", resource_id=key_id)
    return ApiKeyOut(**updated._mapping)


def authenticate(
    authorization_header: str | None,
    *,
    request_id: str = "req_unknown",
    ip: str | None = None,
    user_agent: str | None = None,
) -> RequestContext:
    """Resolve `Authorization: Bearer <key>` to a RequestContext.

    Every failure mode raises the identical 401 error. A known prefix with a wrong secret, or the
    right secret on a revoked/expired key, is audited (denied) in that key's organisation, in its own committed transaction.
    """
    if not authorization_header:
        raise _auth_error()
    scheme, _, token = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not is_well_formed(token):
        raise _auth_error()
    pepper = _pepper()
    prefix = token[:16]
    with system_transaction() as conn:
        row = conn.execute(text("SELECT * FROM auth_lookup_api_key(:p)"), {"p": prefix}).first()
    if row is None:
        verify_api_key(token, "0" * 64, pepper)  # dummy comparison: equalise work
        logger.warning("API key authentication failed: unknown prefix (request_id=%s)", request_id)
        raise _auth_error()
    if not verify_api_key(token, row.secret_hash, pepper):
        _audit_failure(row.organisation_id, row.key_id, request_id, ip, user_agent)
        raise _auth_error()
    now = datetime.now(UTC)
    if row.revoked_at is not None:
        _audit_failure(row.organisation_id, row.key_id, request_id, ip, user_agent, "revoked")
        raise _auth_error()
    if row.expires_at is not None and row.expires_at <= now:
        _audit_failure(row.organisation_id, row.key_id, request_id, ip, user_agent, "expired")
        raise _auth_error()
    return RequestContext(
        organisation_id=row.organisation_id,
        actor_type="api_key",
        actor_id=row.key_id,
        scopes=frozenset(row.scopes),
        request_id=request_id,
        ip=ip,
        user_agent=user_agent,
    )


def _audit_failure(
    org_id: str,
    key_id: str,
    request_id: str,
    ip: str | None,
    user_agent: str | None,
    reason: str | None = None,
) -> None:
    ctx = RequestContext(
        organisation_id=org_id,
        actor_type="api_key",
        actor_id=key_id,
        scopes=frozenset(),
        request_id=request_id,
        ip=ip,
        user_agent=user_agent,
    )
    try:
        with tenant_transaction(org_id) as conn:
            record_audit(
                conn,
                ctx,
                action="api_key.auth_failed",
                resource_type="api_key",
                resource_id=key_id,
                outcome="denied",
                details={"reason": reason} if reason else None,
            )
    except Exception:
        logger.exception("Could not write auth_failed audit event (request_id=%s)", request_id)


def audit_scope_denied(ctx: RequestContext, *, resource_id: str, required: list[str]) -> None:
    """Audit a 403 INSUFFICIENT_SCOPE (`authz.denied`) in its own committed transaction.

    Must run while the request transaction is not open. Never raises; details never hold secrets.
    """
    try:
        with tenant_transaction(ctx.organisation_id) as conn:
            record_audit(
                conn,
                ctx,
                action="authz.denied",
                resource_type="api",
                resource_id=resource_id,
                outcome="denied",
                details={"required_scopes": required},
            )
    except Exception:
        logger.exception("Could not write authz.denied audit event (request_id=%s)", ctx.request_id)


def normalise_ip(value: str | None) -> str | None:
    """Return `value` if it is a literal IP address, else None (e.g. a test client host)."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


ROTATION_OVERLAP = timedelta(hours=24)


def rotate_api_key(conn: Connection, ctx: RequestContext, key_id: str) -> tuple[ApiKeyOut, str]:
    """Issue a replacement key with the same name, scopes and expiry; the old key keeps working
    for 24 hours (or until its own expiry, if sooner), then stops (ROADMAP M8)."""
    row = conn.execute(
        text(f"SELECT {_COLUMNS} FROM api_keys WHERE id = :id AND organisation_id = :o FOR UPDATE"),
        {"id": key_id, "o": ctx.organisation_id},
    ).first()
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Resource not found.")
    now = datetime.now(UTC)
    if row.revoked_at is not None or (row.expires_at is not None and row.expires_at <= now):
        raise ApiError(ErrorCode.INVALID_STATE_TRANSITION, "Only a live key can be rotated.")
    new, full = create_api_key(
        conn, ctx, name=row.name, scopes=list(row.scopes), expires_at=row.expires_at,
        grantor_scopes=ctx.scopes,
    )  # fmt: skip
    cutoff = now + ROTATION_OVERLAP
    if row.expires_at is None or row.expires_at > cutoff:
        conn.execute(
            text("UPDATE api_keys SET expires_at = :e WHERE id = :id AND organisation_id = :o"),
            {"e": cutoff, "id": key_id, "o": ctx.organisation_id},
        )
    record_audit(
        conn, ctx, action="api_key.rotated", resource_type="api_key", resource_id=key_id,
        details={"replacement": new.id, "old_key_expires_at": min(
            cutoff, row.expires_at or cutoff).isoformat()},
    )  # fmt: skip
    return new, full


def touch_last_used(org_id: str, key_id: str) -> None:
    """Set last_used_at at most once per 60 s per key, in its own short committed transaction.

    Separate from the request transaction so the row lock is never held across the request.
    Never raises and never blocks (rows locked by another updater are skipped).
    """
    try:
        with tenant_transaction(org_id) as conn:
            conn.execute(
                text(
                    "UPDATE api_keys SET last_used_at = now() WHERE id = ("
                    " SELECT id FROM api_keys WHERE id = :id AND"
                    " (last_used_at IS NULL OR last_used_at < now() - make_interval(secs => :s))"
                    " FOR UPDATE SKIP LOCKED)"
                ),
                {"id": key_id, "s": LAST_USED_INTERVAL_SECONDS},
            )
    except Exception:  # noqa: BLE001 - a bookkeeping failure must never fail the request
        logger.warning("Could not update api key last_used_at")


__all__ = [
    "ALL_SCOPES",
    "ApiKeyCreate",
    "ApiKeyOut",
    "audit_scope_denied",
    "authenticate",
    "create_api_key",
    "list_api_keys",
    "normalise_ip",
    "revoke_api_key",
    "rotate_api_key",
    "touch_last_used",
]
