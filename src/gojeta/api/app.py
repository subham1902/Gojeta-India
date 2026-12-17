from typing import Any
from uuid import uuid4

import redis
from fastapi import FastAPI, Response
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from gojeta.common.config import get_settings

API_VERSION = "v1"

app = FastAPI(title="Gojeta API", version="0.0.1", docs_url="/v1/docs", openapi_url="/v1/openapi.json")


def _envelope(data: dict[str, Any]) -> dict[str, Any]:
    return {"data": data, "meta": {"request_id": f"req_{uuid4().hex[:12]}", "api_version": API_VERSION}}


@app.get("/v1/health/live")
def live() -> dict[str, Any]:
    return _envelope({"status": "ok"})


@app.get("/v1/health/ready")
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
    return _envelope({"status": "ok" if ok else "degraded", "checks": checks})
