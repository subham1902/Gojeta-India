"""HTTP hardening (M9): security headers, request body limits and rate limiting.

Pure ASGI middlewares, so they also cover error responses and streamed bodies."""

import logging
import time

import redis
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gojeta.api.envelope import _error_response
from gojeta.common.errors import ApiError, ErrorCode

log = logging.getLogger(__name__)

# API responses are JSON (and PDFs); nothing is meant to be framed, sniffed or cached.
_API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
# The interactive docs page loads Swagger UI from a CDN; it gets a looser policy of its own.
_DOCS_CSP = (
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "connect-src 'self'"
)
_HSTS = b"max-age=31536000; includeSubDomains"


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, *, hsts: bool) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        csp = _DOCS_CSP if scope["path"] == "/v1/docs" else _API_CSP

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}
                extra = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"content-security-policy", csp.encode()),
                    (b"cross-origin-resource-policy", b"same-origin"),
                ]
                if b"cache-control" not in present:
                    extra.append((b"cache-control", b"no-store"))
                if self.hsts:
                    extra.append((b"strict-transport-security", _HSTS))
                message["headers"] = headers + [(k, v) for k, v in extra if k not in present]
            await send(message)

        await self.app(scope, receive, send_wrapper)


class _TooLarge(Exception):
    pass


# Routes that legitimately take larger bodies, with their own caps (checked again in the route).
BODY_LIMIT_OVERRIDES: dict[str, int] = {"/document": 21 * 1024 * 1024, "/traces": 51 * 1024 * 1024}


class BodyLimitMiddleware:
    """Refuses request bodies over the limit with 413, by Content-Length or while streaming."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    def _limit(self, path: str) -> int:
        for suffix, limit in BODY_LIMIT_OVERRIDES.items():
            if path.endswith(suffix):
                return limit
        return self.max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self._limit(scope["path"])
        for k, v in scope["headers"]:
            if k == b"content-length":
                try:
                    declared = int(v)
                except ValueError:
                    declared = 0
                if declared > limit:
                    await _too_large(scope, receive, send, limit)
                    return
        seen = 0
        exceeded = False
        started = False

        async def counting_receive() -> Message:
            nonlocal seen, exceeded
            if exceeded:  # the app keeps reading: end the body
                return {"type": "http.request", "body": b"", "more_body": False}
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    exceeded = True
                    raise _TooLarge
            return message

        async def send_wrapper(message: Message) -> None:
            nonlocal started
            if exceeded and not started:
                return  # the app's reply to a truncated body is replaced by the 413 below
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, counting_receive, send_wrapper)
        except _TooLarge:
            pass  # frameworks may also catch it and answer 400; either way we answer 413
        if exceeded and not started:
            await _too_large(scope, receive, send, limit)


async def _too_large(scope: Scope, receive: Receive, send: Send, limit: int) -> None:
    response = _error_response(
        413, ErrorCode.PAYLOAD_TOO_LARGE, "Request body is too large.", {"max_bytes": limit}
    )
    await response(scope, receive, send)


def enforce_rate(client: redis.Redis, bucket: str, limit: int, *, window: int = 60) -> None:
    """Fixed-window counter in Redis. Raises RATE_LIMITED with ``retry_after`` seconds.

    Fails open if Redis is unavailable: rate limiting protects capacity, and authentication
    does not depend on it."""
    now = int(time.time())
    slot = now // window
    key = f"ratelimit:{bucket}:{slot}"
    try:
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.expire(key, window + 5)
        count = int(pipe.execute()[0])
    except redis.RedisError:
        log.warning("rate limit check skipped: redis unavailable")
        return
    if count > limit:
        retry_after = max(1, (slot + 1) * window - now)
        raise ApiError(ErrorCode.RATE_LIMITED, "Too many requests.", {"retry_after": retry_after})
