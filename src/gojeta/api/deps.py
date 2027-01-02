"""FastAPI dependencies: authentication, scope checks and the per-request transaction."""

from collections.abc import Callable, Iterator
from functools import lru_cache
from typing import Annotated

import redis
from fastapi import Depends, Request
from sqlalchemy import Connection

from gojeta.api.envelope import current_request_id
from gojeta.common.config import get_settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.jobs.queue import RedisStreamsQueue
from gojeta.control_plane.api_keys.service import (
    audit_scope_denied,
    authenticate,
    normalise_ip,
    touch_last_used,
)
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction
from gojeta.control_plane.evidence.store import ObjectStore, object_store_from_settings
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


def get_context(request: Request) -> RequestContext:
    """Authenticate the request (Bearer API key only)."""
    user_agent = request.headers.get("user-agent")
    return authenticate(
        request.headers.get("authorization"),
        request_id=current_request_id(),
        ip=normalise_ip(request.client.host if request.client else None),
        user_agent=user_agent[:_MAX_UA] if user_agent else None,
    )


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

    return dependency


def get_tx(ctx: Annotated[RequestContext, Depends(get_context)]) -> Iterator[Connection]:
    """One tenant transaction per request: commit on success, roll back on any exception.

    Must be used through `Tx` (function-scoped) so the commit happens before the response is
    sent; a request-scoped yield dependency would commit after the client already got a 2xx.
    """
    touch_last_used(ctx.organisation_id, ctx.actor_id)
    with tenant_transaction(ctx.organisation_id) as conn:
        yield conn


async def raw_body(request: Request) -> bytes:
    """Raw request body (Starlette caches it, so the parsed body model still works)."""
    return await request.body()


Tx = Annotated[Connection, Depends(get_tx, scope="function")]
