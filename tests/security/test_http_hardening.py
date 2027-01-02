"""M9: security headers, CORS allowlist, global body-size limit, per-principal rate limiting."""

from typing import Any

import pytest
import redis
from fastapi.testclient import TestClient
from helpers import MintOrg, auth

from gojeta.api.app import create_app
from gojeta.common.config import get_settings

URL = "/v1/organisations/current"


def _client(monkeypatch: pytest.MonkeyPatch, **env: str) -> TestClient:
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    return TestClient(create_app(), raise_server_exceptions=False)


def test_security_headers_on_every_response(
    settings_for_db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _client(monkeypatch)
    for r in (c.get("/v1/health/live"), c.get(URL)):  # success and 401
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert r.headers["cache-control"] == "no-store"


def test_hsts_only_when_cookies_are_secure(
    settings_for_db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    secure = _client(monkeypatch, GOJETA_SESSION_COOKIE_SECURE="true").get("/v1/health/live")
    assert "max-age=" in secure.headers["strict-transport-security"]
    plain = _client(monkeypatch, GOJETA_SESSION_COOKIE_SECURE="false").get("/v1/health/live")
    assert "strict-transport-security" not in plain.headers


def test_cors_allows_only_listed_origins(
    settings_for_db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _client(monkeypatch, GOJETA_CORS_ALLOW_ORIGINS="https://app.gojeta.test")
    pre = {"Access-Control-Request-Method": "POST"}
    ok = c.options(URL, headers={"Origin": "https://app.gojeta.test", **pre})
    assert ok.headers.get("access-control-allow-origin") == "https://app.gojeta.test"
    assert ok.headers.get("access-control-allow-credentials") == "true"
    bad = c.options(URL, headers={"Origin": "https://evil.test", **pre})
    assert "access-control-allow-origin" not in bad.headers


def test_no_cors_by_default(settings_for_db: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    c = _client(monkeypatch)
    r = c.get("/v1/health/live", headers={"Origin": "https://app.gojeta.test"})
    assert "access-control-allow-origin" not in r.headers


def test_oversized_body_is_refused(
    settings_for_db: Any, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _client(monkeypatch, GOJETA_MAX_BODY_BYTES="1024")
    org = mint_org()
    r = c.post("/v1/projects", headers={**auth(org.key), "Content-Type": "application/json"},
               content=b'{"name":"' + b"x" * 2000 + b'"}')  # fmt: skip
    assert r.status_code == 413 and r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_chunked_oversized_body_is_refused(
    settings_for_db: Any, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _client(monkeypatch, GOJETA_MAX_BODY_BYTES="1024")
    org = mint_org()

    def gen() -> Any:
        for _ in range(5):
            yield b"x" * 500

    r = c.post(
        "/v1/projects", headers={**auth(org.key), "Content-Type": "application/json"}, content=gen()
    )
    assert r.status_code == 413


def test_document_route_has_its_own_larger_limit(
    settings_for_db: Any, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _client(monkeypatch, GOJETA_MAX_BODY_BYTES="1024")
    org = mint_org()
    r = c.post("/v1/authorisations/aut_01ARZ3NDEKTSV4RRFFQ69G5FAV/document",
               headers={**auth(org.key), "Content-Type": "application/pdf"}, content=b"%PDF-" + b"0" * 4000)  # fmt: skip
    assert r.status_code != 413  # reaches the route (404 or 403), not the global limit


def test_rate_limit_returns_429_with_retry_after(
    settings_for_db: Any, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _client(monkeypatch, GOJETA_RATE_LIMIT_PER_MINUTE="3")
    org, other = mint_org(), mint_org()
    codes = [c.get(URL, headers=auth(org.key)).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    r = c.get(URL, headers=auth(org.key))
    assert r.json()["error"]["code"] == "RATE_LIMITED"
    assert 1 <= int(r.headers["retry-after"]) <= 60
    assert c.get(URL, headers=auth(other.key)).status_code == 200  # per principal, not global


def test_unauthenticated_sign_in_is_limited_per_ip(
    settings_for_db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _client(monkeypatch, GOJETA_AUTH_RATE_LIMIT_PER_MINUTE="2")
    r = redis.Redis.from_url(get_settings().redis_url)
    for key in r.scan_iter("ratelimit:ip:*"):  # earlier runs in the same minute share the bucket
        r.delete(key)
    codes = [c.get("/v1/auth/login").status_code for _ in range(3)]
    assert codes[-1] == 429 and 429 not in codes[:2]


def test_interactive_docs_are_off_in_live(
    settings_for_db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _client(monkeypatch, GOJETA_ENV="dev").get("/v1/docs").status_code == 200
    live = _client(monkeypatch, GOJETA_ENV="live")
    assert live.get("/v1/docs").status_code == 404
    assert live.get("/v1/openapi.json").status_code == 404
