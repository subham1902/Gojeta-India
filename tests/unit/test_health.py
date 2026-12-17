from fastapi.testclient import TestClient

from gojeta_api.main import app

client = TestClient(app)


def test_live_returns_envelope() -> None:
    r = client.get("/v1/health/live")
    assert r.status_code == 200
    body = r.json()
    assert body["data"]["status"] == "ok"
    assert body["meta"]["api_version"] == "v1"
    assert body["meta"]["request_id"].startswith("req_")


def test_ready_degraded_without_backends(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("POSTGRES_HOST", "127.0.0.1")
    monkeypatch.setenv("POSTGRES_PORT", "1")
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    r = client.get("/v1/health/ready")
    assert r.status_code == 503
    assert r.json()["data"]["status"] == "degraded"
