"""FastAPI dependencies: authentication, scope checks and the per-request transaction."""

import hmac
from collections.abc import Callable, Iterator
from functools import lru_cache
from typing import Annotated

import redis
from fastapi import Depends, Request
from sqlalchemy import Connection

from gojeta.api.envelope import current_request_id
from gojeta.api.hardening import enforce_rate
from gojeta.common.config import get_settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.jobs.queue import RedisStreamsQueue
from gojeta.common.net import TrustedHttpClient
from gojeta.control_plane.api_keys.service import (
    audit_scope_denied,
    authenticate,
    normalise_ip,
    touch_last_used,
)
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction
from gojeta.control_plane.evidence.store import ObjectStore, object_store_from_settings
from gojeta.control_plane.identity.oidc import OidcClient, OidcConfig
from gojeta.control_plane.identity.service import session_context
from gojeta.control_plane.identity.sessions import SessionStore
from gojeta.control_plane.jobs.dispatcher import Dispatcher, JobKeysNotConfigured
from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore
from gojeta.control_plane.secrets.store import SecretStore, SecretStoreConfigError

_MAX_UA = 512


@lru_cache
def _redis_for(url: str) -> redis.Redis:
    return redis.Redis.from_url(
        url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2
    )


@lru_cache(maxsize=8)
def _queue_for(client: redis.Redis) -> RedisStreamsQueue:
    """One queue per Redis client, so its consumer groups are created once per process rather
    than with four XGROUP CREATE calls on every dispatching request."""
    return RedisStreamsQueue(client)


def get_redis() -> redis.Redis:
    """Shared Redis client (decoded strings). Tests override this dependency."""
    return _redis_for(get_settings().redis_url)


@lru_cache
def _secret_store() -> LocalEncryptedSecretStore:
    return LocalEncryptedSecretStore.from_settings(get_settings())


def get_secret_store() -> SecretStore:
    """The configured secret store (G-ADR-023). Tests override this dependency."""
    try:
        return _secret_store()
    except SecretStoreConfigError as e:
        raise ApiError(ErrorCode.SERVICE_UNAVAILABLE, "Secret storage is not configured.") from e


def get_object_store() -> ObjectStore:
    """The configured evidence object store (G-ADR-028 §1). Not cached: cheap to build, and
    tests change its directory through the environment."""
    return object_store_from_settings(get_settings())


def get_dispatcher(
    redis_client: Annotated[redis.Redis, Depends(get_redis)],
) -> Callable[[SecretStore], Dispatcher]:
    """A factory for the job dispatcher (signing key, worker public key, Redis Streams queue),
    called only when a job is actually issued, so lookups (404) are never masked by a missing
    key (503). Raises 503 inside the request, which rolls the transaction back. Tests override.
    """

    def build(store: SecretStore) -> Dispatcher:
        try:
            return Dispatcher.from_settings(
                get_settings(),
                queue=_queue_for(redis_client),
                store=store,
                redis_client=redis_client,
            )
        except JobKeysNotConfigured as e:
            raise ApiError(ErrorCode.SERVICE_UNAVAILABLE, "Job signing is not configured.") from e

    return build


SESSION_COOKIE = "gj_session"
CSRF_COOKIE = "gj_csrf"
CSRF_HEADER = "X-CSRF-Token"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def get_context(
    request: Request, redis_client: Annotated[redis.Redis, Depends(get_redis)]
) -> RequestContext:
    """Authenticate the request: a Bearer API key, or else the browser session cookie.

    Session requests that change state must echo the session's CSRF token in ``X-CSRF-Token``
    (double submit; the same value is in the readable ``gj_csrf`` cookie)."""
    user_agent = request.headers.get("user-agent")
    ua = user_agent[:_MAX_UA] if user_agent else None
    ip = normalise_ip(request.client.host if request.client else None)
    header = request.headers.get("authorization")
    sid = request.cookies.get(SESSION_COOKIE)
    if header or not sid:
        ctx = authenticate(header, request_id=current_request_id(), ip=ip, user_agent=ua)
        enforce_rate(redis_client, f"actor:{ctx.actor_id}", get_settings().rate_limit_per_minute)
        return ctx
    session = SessionStore(redis_client).load(sid)
    if session is None:
        raise ApiError(ErrorCode.AUTHENTICATION_REQUIRED, "Authentication required.")
    if request.method not in _SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not hmac.compare_digest(sent, session.csrf):
            raise ApiError(ErrorCode.FORBIDDEN, "Missing or invalid CSRF token.")
    request.state.session_id = sid
    ctx = session_context(session, request_id=current_request_id(), ip=ip, user_agent=ua)
    enforce_rate(redis_client, f"actor:{ctx.actor_id}", get_settings().rate_limit_per_minute)
    return ctx


def limit_unauthenticated(
    request: Request, redis_client: Annotated[redis.Redis, Depends(get_redis)]
) -> None:
    """Per-IP limit for routes reachable without credentials (sign-in)."""
    ip = normalise_ip(request.client.host if request.client else None) or "unknown"
    enforce_rate(redis_client, f"ip:{ip}", get_settings().auth_rate_limit_per_minute)


def require_scopes(*scopes: str) -> Callable[..., RequestContext]:
    def dependency(
        request: Request, ctx: Annotated[RequestContext, Depends(get_context)]
    ) -> RequestContext:
        if not set(scopes) <= ctx.scopes:
            route = request.scope.get("route")
            audit_scope_denied(
                ctx,
                resource_id=getattr(route, "path", None) or request.url.path,
                required=list(scopes),
            )
            raise ApiError(
                ErrorCode.INSUFFICIENT_SCOPE,
                "Insufficient scope.",
                {"required": list(scopes)},
            )
        return ctx

    dependency.scopes = scopes  # type: ignore[attr-defined]
    return dependency


def require_any_scope(*scopes: str) -> Callable[..., RequestContext]:
    """Passes when the caller holds at least one of ``scopes``; the service narrows further."""

    def dependency(
        request: Request, ctx: Annotated[RequestContext, Depends(get_context)]
    ) -> RequestContext:
        if not set(scopes) & ctx.scopes:
            route = request.scope.get("route")
            audit_scope_denied(
                ctx, resource_id=getattr(route, "path", None) or request.url.path,
                required=list(scopes),
            )  # fmt: skip
            raise ApiError(
                ErrorCode.INSUFFICIENT_SCOPE, "Insufficient scope.", {"any_of": list(scopes)}
            )
        return ctx

    dependency.any_of = scopes  # type: ignore[attr-defined]
    return dependency


def get_tx(ctx: Annotated[RequestContext, Depends(get_context)]) -> Iterator[Connection]:
    """One tenant transaction per request: commit on success, roll back on any exception.

    Must be used through `Tx` (function-scoped) so the commit happens before the response is
    sent; a request-scoped yield dependency would commit after the client already got a 2xx.
    """
    if ctx.actor_type == "api_key":
        touch_last_used(ctx.organisation_id, ctx.actor_id)
    with tenant_transaction(ctx.organisation_id) as conn:
        yield conn


async def raw_body(request: Request) -> bytes:
    """Raw request body (Starlette caches it, so the parsed body model still works)."""
    return await request.body()


Tx = Annotated[Connection, Depends(get_tx, scope="function")]


@lru_cache(maxsize=1)
def _oidc_client(issuer: str, client_id: str, secret: str | None, redirect: str,
                 mfa_acr: str | None) -> OidcClient:  # fmt: skip
    return OidcClient(OidcConfig(issuer, client_id, secret, redirect, mfa_acr), TrustedHttpClient())


def get_oidc_client() -> OidcClient:
    """The configured OIDC client. Tests override this dependency with a fake issuer."""
    s = get_settings()
    if not (s.oidc_issuer and s.oidc_client_id and s.oidc_redirect_uri):
        raise ApiError(ErrorCode.SERVICE_UNAVAILABLE, "Sign-in is not configured.")
    secret = s.oidc_client_secret.get_secret_value() if s.oidc_client_secret else None
    return _oidc_client(
        s.oidc_issuer, s.oidc_client_id, secret, s.oidc_redirect_uri, s.oidc_mfa_acr
    )
