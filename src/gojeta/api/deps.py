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
from gojeta.control_plane.api_keys.service import (
    audit_scope_denied,
    authenticate,
    normalise_ip,
    touch_last_used,
)
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction

_MAX_UA = 512


@lru_cache
def _redis_for(url: str) -> redis.Redis:
    return redis.Redis.from_url(
        url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2
    )


def get_redis() -> redis.Redis:
    """Shared Redis client (decoded strings). Tests override this dependency."""
    return _redis_for(get_settings().redis_url)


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
