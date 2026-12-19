"""Another tenant's connector is indistinguishable from a missing one (404) on every route."""

from collections.abc import Iterator
from typing import Any

import pytest
import redis
from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql

from gojeta.api.deps import get_redis, get_secret_store
from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore

SCOPES = ["projects:read", "projects:write", "connectors:read", "connectors:write"]


@pytest.fixture
def api_c(api: TestClient, redis_client: redis.Redis, kek: bytes) -> Iterator[TestClient]:
    store = LocalEncryptedSecretStore({1: kek}, 1)
    overrides = api.app.dependency_overrides  # type: ignore[attr-defined]
    overrides[get_redis] = lambda: redis_client
    overrides[get_secret_store] = lambda: store
    yield api
    overrides.clear()


def _mk(api: TestClient, key: str) -> tuple[str, str]:
    pid = api.post(
        "/v1/projects", json={"name": "p", "engagement_type": "red_team"}, headers=auth(key)
    ).json()["data"]["id"]
    r = api.post(
        "/v1/connectors",
        json={
            "project_id": pid,
            "name": "c",
            "connector_type": "llm.openai_compatible",
            "config": {"base_url": "https://api.example.com/v1", "model": "m"},
            "credential": "sk-other-tenant",
        },
        headers=auth(key),
    )
    assert r.status_code == 201, r.text
    return pid, r.json()["data"]["id"]


def test_cross_tenant_connector_is_404(
    api_c: TestClient, mint_org: MintOrg, redis_client: redis.Redis, settings_for_db: Any
) -> None:
    a, b = mint_org(scopes=SCOPES), mint_org(scopes=SCOPES)
    b_pid, b_cid = _mk(api_c, b.key)
    missing = "con_01ZZZZZZZZZZZZZZZZZZZZZZZZ"
    ha = auth(a.key)

    def err(r: Any) -> dict[str, Any]:
        assert r.status_code == 404, r.text
        return r.json()["error"]  # type: ignore[no-any-return]

    seen = []
    for cid in (b_cid, missing):
        seen += [
            err(api_c.get(f"/v1/connectors/{cid}", headers=ha)),
            err(api_c.get(f"/v1/connectors/{cid}/health", headers=ha)),
            err(api_c.patch(f"/v1/connectors/{cid}", json={"name": "x"}, headers=ha)),
            err(api_c.post(f"/v1/connectors/{cid}/validate", headers=ha)),
            err(api_c.post(f"/v1/connectors/{cid}/suspend", headers=ha)),
            err(api_c.post(f"/v1/connectors/{cid}/revoke", headers=ha)),
        ]
    assert all(e == seen[0] for e in seen) and b_cid not in str(seen[0])
    assert api_c.get("/v1/connectors", headers=ha).json()["data"] == []
    listed = api_c.get("/v1/connectors", params={"project_id": b_pid}, headers=ha)
    assert listed.json()["data"] == []
    got = api_c.get(f"/v1/connectors/{b_cid}", headers=auth(b.key)).json()["data"]
    assert got["status"] == "draft" and got["name"] == "c"
    assert redis_client.get(f"killswitch:connector:{b_cid}") is None
    rows = owner_sql(settings_for_db.owner_url, b.org_id,
                     "SELECT action FROM audit_events WHERE resource_id = :r", r=b_cid)  # fmt: skip
    assert [r[0] for r in rows] == ["connector.created"]
