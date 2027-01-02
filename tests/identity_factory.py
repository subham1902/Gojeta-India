"""Sign people in through the fake OIDC issuer and drive the API with session cookies."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
import redis
from fastapi.testclient import TestClient
from fixtures.fake_oidc import CLIENT_ID, ISSUER, FakeIssuer
from helpers import OrgWithKey, auth

from gojeta.api.app import create_app
from gojeta.api.deps import get_oidc_client, get_redis
from gojeta.common.config import get_settings
from gojeta.common.net import TrustedHttpClient
from gojeta.control_plane.api_keys.keys import ALL_SCOPES
from gojeta.control_plane.identity.oidc import OidcClient, OidcConfig

_n = iter(range(1_000_000))


@dataclass
class IWorld:
    issuer: FakeIssuer
    redis: redis.Redis
    org: OrgWithKey  # customer org with an all-scopes key (members:admin included)

    def client(self) -> TestClient:
        app = create_app()
        oidc = OidcClient(
            OidcConfig(ISSUER, CLIENT_ID, "s3cret-test-only", "http://testserver/v1/auth/callback"),
            TrustedHttpClient(transport=self.issuer.transport),
        )
        app.dependency_overrides[get_oidc_client] = lambda: oidc
        app.dependency_overrides[get_redis] = lambda: self.redis
        return TestClient(app, follow_redirects=False)

    def invite(self, email: str, role: str, org: OrgWithKey | None = None) -> dict[str, Any]:
        c = self.client()
        o = org or self.org
        r = c.post("/v1/memberships", json={"email": email, "role": role},
                   headers={**auth(o.key), "Idempotency-Key": f"inv{next(_n)}"})  # fmt: skip
        assert r.status_code == 201, r.text
        return r.json()["data"]  # type: ignore[no-any-return]

    def login(self, email: str, *, sub: str | None = None, mfa: bool = True,
              **claims: Any) -> TestClient:  # fmt: skip
        c = self.client()
        r = c.get("/v1/auth/login")
        assert r.status_code == 302, r.text
        q = self.issuer.remember(r.headers["location"])
        self.issuer.issue_next(sub=sub or f"sub-{email}", email=email, email_verified=True,
                               name=email.split("@")[0], amr=["pwd", "otp", "mfa"] if mfa else ["pwd"],
                               **claims)  # fmt: skip
        r = c.get(f"/v1/auth/callback?code={self.issuer.code_for(q)}&state={q['state']}")
        assert r.status_code == 302, r.text
        return c


def csrf(c: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": c.cookies.get("gj_csrf") or "", "Idempotency-Key": f"s{next(_n)}"}


@pytest.fixture
def iworld(
    settings_for_db: Any, redis_client: redis.Redis, mint_org: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[IWorld]:  # fmt: skip
    monkeypatch.setenv("GOJETA_SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("GOJETA_WEB_BASE_URL", "http://web.test")
    get_settings.cache_clear()
    yield IWorld(
        FakeIssuer(), redis_client, mint_org(scopes=sorted(ALL_SCOPES - {"admin:killswitch"}))
    )
    get_settings.cache_clear()


__all__ = ["IWorld", "csrf", "iworld"]
