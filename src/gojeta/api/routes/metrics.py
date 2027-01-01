"""`GET /metrics` (Prometheus text format) and the request-metrics middleware.

The endpoint needs `Authorization: Bearer <GOJETA_METRICS_TOKEN>` (constant-time compare). With
no token configured it answers 404, so it does not advertise itself. It is not in OpenAPI.
"""

import hmac
import time
from functools import lru_cache

from fastapi import APIRouter, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gojeta.common import metrics
from gojeta.common.config import get_settings
from gojeta.common.jobs.queue import DEAD_STREAM, JOB_TYPES, RESULTS_STREAM, RedisStreamsQueue

router = APIRouter(include_in_schema=False)
STREAMS = [f"jobs:{t}" for t in JOB_TYPES] + [DEAD_STREAM, RESULTS_STREAM]
_collector_registered = False


# Well under Prometheus' default 10 s scrape timeout: a Redis stall drops queue_depth, not the
# whole API target. Only XLEN is sent (no group creation per scrape).
SCRAPE_REDIS_TIMEOUT_S = 2.0


@lru_cache(maxsize=4)
def _queue_for(url: str) -> RedisStreamsQueue:
    return RedisStreamsQueue.from_url(
        url, socket_timeout_s=SCRAPE_REDIS_TIMEOUT_S, connect_timeout_s=SCRAPE_REDIS_TIMEOUT_S
    )


def _queue_depths() -> dict[str, int]:
    return _queue_for(get_settings().redis_url).queue_depths()


def register_queue_depth_collector() -> None:
    """Once per process: `queue_depth{stream}` read from Redis at scrape time."""
    global _collector_registered
    if not _collector_registered:
        metrics.REGISTRY.register(metrics.QueueDepthCollector(_queue_depths, STREAMS))
        _collector_registered = True


def _authorised(request: Request, token: str) -> bool:
    header = request.headers.get("authorization", "")
    scheme, _, presented = header.partition(" ")
    if scheme != "Bearer" or not presented:
        return False
    return hmac.compare_digest(presented.encode(), token.encode())


@router.get("/metrics")
def metrics_endpoint(request: Request) -> Response:
    configured = get_settings().metrics_token
    token = configured.get_secret_value() if configured is not None else ""
    if not token:
        raise StarletteHTTPException(status_code=404)
    if not _authorised(request, token):
        raise StarletteHTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    return Response(generate_latest(metrics.REGISTRY), media_type=CONTENT_TYPE_LATEST)


class MetricsMiddleware:
    """Pure ASGI: records the matched route template (or `unmatched`), method, status class
    and latency. Never records the raw path, so IDs never become label values."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = time.perf_counter()
        status = 500

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            route = scope.get("route")
            template = getattr(route, "path", None)
            metrics.record_http(
                template if isinstance(template, str) else metrics.UNMATCHED,
                str(scope.get("method", "")),
                status,
                time.perf_counter() - started,
            )
