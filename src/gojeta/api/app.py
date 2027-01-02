from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import redis
from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from gojeta.api.envelope import (
    RequestIdMiddleware,
    envelope,
    register_error_handlers,
    request_id_var,
)
from gojeta.api.hardening import BodyLimitMiddleware, SecurityHeadersMiddleware
from gojeta.api.routes.ai_systems import router as ai_systems_router
from gojeta.api.routes.api_keys import router as api_keys_router
from gojeta.api.routes.assessments import router as assessments_router
from gojeta.api.routes.audit_events import router as audit_events_router
from gojeta.api.routes.auth import router as auth_router
from gojeta.api.routes.authorisations import router as authorisations_router
from gojeta.api.routes.connector_types import router as connector_types_router
from gojeta.api.routes.connectors import router as connectors_router
from gojeta.api.routes.evidence import router as evidence_router
from gojeta.api.routes.findings import router as findings_router
from gojeta.api.routes.members import router as members_router
from gojeta.api.routes.metrics import MetricsMiddleware, register_queue_depth_collector
from gojeta.api.routes.metrics import router as metrics_router
from gojeta.api.routes.organisations import router as organisations_router
from gojeta.api.routes.projects import router as projects_router
from gojeta.api.routes.reports import router as reports_router
from gojeta.api.routes.test_sets import router as test_sets_router
from gojeta.api.routes.traces import router as traces_router
from gojeta.common.config import get_settings
from gojeta.observability import configure_logging
from gojeta.observability.tracing import configure_tracing, instrument_fastapi


def live() -> dict[str, Any]:
    return envelope({"status": "ok"})


def ready(response: Response) -> dict[str, Any]:
    s = get_settings()
    checks: dict[str, str] = {}
    try:
        with create_engine(s.database_url, connect_args={"connect_timeout": 2}).connect() as c:
            c.execute(text("SELECT 1"))
        checks["postgres"] = "ok"
    except SQLAlchemyError:
        checks["postgres"] = "unavailable"
    try:
        redis.Redis.from_url(s.redis_url, socket_connect_timeout=2).ping()
        checks["redis"] = "ok"
    except redis.RedisError:
        checks["redis"] = "unavailable"
    ok = all(v == "ok" for v in checks.values())
    if not ok:
        response.status_code = 503
    return envelope({"status": "ok" if ok else "degraded", "checks": checks})


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    # Logging is configured when the server starts, not on import, so importing the app
    # (tests, tooling) never replaces the process's log handlers.
    if get_settings().log_json:
        configure_logging("api", context=lambda: {"request_id": request_id_var.get(None)})
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    is_live = settings.env == "live"  # no interactive docs in production; the spec is in docs/api
    application = FastAPI(
        title="Gojeta API",
        version="0.0.1",
        docs_url=None if is_live else "/v1/docs",
        openapi_url=None if is_live else "/v1/openapi.json",
        lifespan=_lifespan,
    )
    if configure_tracing("api"):
        instrument_fastapi(application)
    # Added inner to outer: security headers wrap everything, including CORS and error replies.
    application.add_middleware(MetricsMiddleware)  # inner: sees the matched route
    application.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)
    application.add_middleware(RequestIdMiddleware)
    if settings.cors_allow_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_allow_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "Idempotency-Key",
                "X-CSRF-Token",
                "X-Request-Id",
            ],
            expose_headers=["X-Request-Id", "Retry-After"],
            max_age=600,
        )
    application.add_middleware(SecurityHeadersMiddleware, hsts=settings.session_cookie_secure)
    register_error_handlers(application)
    application.add_api_route("/v1/health/live", live, methods=["GET"])
    application.add_api_route("/v1/health/ready", ready, methods=["GET"])
    application.include_router(organisations_router)
    application.include_router(projects_router)
    application.include_router(api_keys_router)
    application.include_router(audit_events_router)
    application.include_router(authorisations_router)
    application.include_router(connectors_router)
    application.include_router(connector_types_router)
    application.include_router(ai_systems_router)
    application.include_router(assessments_router)
    application.include_router(evidence_router)
    application.include_router(findings_router)
    application.include_router(reports_router)
    application.include_router(traces_router)
    application.include_router(test_sets_router)
    application.include_router(auth_router)
    application.include_router(members_router)
    application.include_router(metrics_router)
    register_queue_depth_collector()
    return application


app = create_app()
