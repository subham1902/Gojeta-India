from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import redis
from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql

from gojeta.api.deps import get_redis

SCOPES = ["projects:read", "projects:write", "authorisations:read", "authorisations:write"]


@pytest.fixture
def api_r(api: TestClient, redis_client: redis.Redis) -> Iterator[TestClient]:
    api.app.dependency_overrides[get_redis] = lambda: redis_client  # type: ignore[attr-defined]
    yield api
    api.app.dependency_overrides.pop(get_redis, None)  # type: ignore[attr-defined]


def _body(project_id: str) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "project_id": project_id,
        "customer_signatory_name": "N",
        "customer_signatory_email": "n@example.com",
        "customer_signatory_title": "T",
        "signed_at": (now - timedelta(days=1)).isoformat(),
        "document_sha256": "b" * 64,
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(days=1)).isoformat(),
        "environment": "production",
        "target_allowlist": [{"scheme": "https", "host": "a.example.com", "path_prefix": "/"}],
        "max_requests_total": 10,
    }


def _mk(api: TestClient, key: str) -> tuple[str, str]:
    pid = api.post(
        "/v1/projects", json={"name": "p", "engagement_type": "red_team"}, headers=auth(key)
    ).json()["data"]["id"]
    r = api.post("/v1/authorisations", json=_body(pid), headers=auth(key))
    assert r.status_code == 201, r.text
    return pid, r.json()["data"]["id"]


def test_cross_tenant_authorisation_is_404(
    api_r: TestClient, mint_org: MintOrg, redis_client: redis.Redis, settings_for_db: Any
) -> None:
    a, b = mint_org(scopes=SCOPES), mint_org(scopes=SCOPES)
    _, b_aid = _mk(api_r, b.key)
    missing = "ath_01ZZZZZZZZZZZZZZZZZZZZZZZZ"
    ha = auth(a.key)

    def err(r: Any) -> dict[str, Any]:
        assert r.status_code == 404, r.text
        return r.json()["error"]  # type: ignore[no-any-return]

    g_x = err(api_r.get(f"/v1/authorisations/{b_aid}", headers=ha))
    g_n = err(api_r.get(f"/v1/authorisations/{missing}", headers=ha))
    r_x = err(api_r.post(f"/v1/authorisations/{b_aid}/revoke", json={"reason": "x"}, headers=ha))
    r_n = err(api_r.post(f"/v1/authorisations/{missing}/revoke", json={"reason": "x"}, headers=ha))
    assert g_x == g_n == r_x == r_n and b_aid not in str(g_x)
    got = api_r.get(f"/v1/authorisations/{b_aid}", headers=auth(b.key)).json()["data"]
    assert got["status"] == "active"
    assert redis_client.get(f"revoked:ath:{b_aid}") is None
    rows = owner_sql(settings_for_db.owner_url, b.org_id,
                     "SELECT action FROM audit_events WHERE resource_id = :r", r=b_aid)  # fmt: skip
    assert [r[0] for r in rows] == ["authorisation.created"]


def test_list_only_returns_own_authorisations(api_r: TestClient, mint_org: MintOrg) -> None:
    a, b = mint_org(scopes=SCOPES), mint_org(scopes=SCOPES)
    _, a_id = _mk(api_r, a.key)
    b_pid, _ = _mk(api_r, b.key)
    got_a = api_r.get("/v1/authorisations", headers=auth(a.key)).json()["data"]
    assert [x["id"] for x in got_a] == [a_id]
    cross = api_r.get("/v1/authorisations", params={"project_id": b_pid}, headers=auth(a.key))
    assert cross.json()["data"] == []


def test_authorisation_with_other_tenants_project_is_404(
    api_r: TestClient, mint_org: MintOrg
) -> None:
    a, b = mint_org(scopes=SCOPES), mint_org(scopes=SCOPES)
    b_pid = api_r.post(
        "/v1/projects", json={"name": "p", "engagement_type": "red_team"}, headers=auth(b.key)
    ).json()["data"]["id"]
    r = api_r.post("/v1/authorisations", json=_body(b_pid), headers=auth(a.key))
    assert r.status_code == 404 and r.json()["error"]["message"] == "Project not found."
    assert api_r.get("/v1/authorisations", headers=auth(b.key)).json()["data"] == []


def test_composite_fk_rejects_cross_org_project_at_db_level(
    mint_org: MintOrg, api_r: TestClient, settings_for_db: Any
) -> None:
    a, b = mint_org(scopes=SCOPES), mint_org(scopes=SCOPES)
    b_pid = api_r.post(
        "/v1/projects", json={"name": "p", "engagement_type": "red_team"}, headers=auth(b.key)
    ).json()["data"]["id"]
    with pytest.raises(Exception, match="(?i)foreign key|violates"):
        owner_sql(
            settings_for_db.owner_url,
            a.org_id,
            "INSERT INTO connectors (id, organisation_id, project_id, name, connector_type,"
            " connector_version, family, status, config) VALUES ('con_x', :o, :p, 'n', 't', '1',"
            " 'llm', 'draft', '{}')",
            o=a.org_id,
            p=b_pid,
        )
