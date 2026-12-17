from collections.abc import Iterator

import pytest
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


@pytest.fixture
def clean_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Settings fully defined by this test, independent of .env/ambient env; cache always reset."""
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:y@127.0.0.1:1/none")
    monkeypatch.setenv("MIGRATION_DATABASE_URL", "postgresql+psycopg://x:y@127.0.0.1:1/none")
    monkeypatch.setenv("GOJETA_API_KEY_PEPPER", "test-pepper-not-a-secret")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_ready_degraded_without_backends(monkeypatch, clean_settings) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    r = client.get("/v1/health/ready")
    assert r.status_code == 503
    assert r.json()["data"]["status"] == "degraded"
