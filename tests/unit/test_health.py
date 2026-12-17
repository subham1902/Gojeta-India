from fastapi.testclient import TestClient

from gojeta.api.app import app
from gojeta.common.config import get_settings

client = TestClient(app)


def test_live_returns_envelope() -> None:
    r = client.get("/v1/health/live")
    assert r.status_code == 200
    body = r.json()
    assert body["data"]["status"] == "ok"
    assert body["meta"]["api_version"] == "v1"
    assert body["meta"]["request_id"].startswith("req_")


def test_ready_degraded_without_backends(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:y@127.0.0.1:1/none")
    get_settings.cache_clear()
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    r = client.get("/v1/health/ready")
    assert r.status_code == 503
    assert r.json()["data"]["status"] == "degraded"
    get_settings.cache_clear()
