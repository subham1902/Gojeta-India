import re
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from helpers import MintOrg, auth

SCOPES = ["api_keys:admin", "audit:read", "projects:read", "projects:write"]


def _events(api: TestClient, key: str, **params: Any) -> Any:
    return api.get("/v1/audit-events", params=params, headers=auth(key))


def test_lists_project_and_api_key_events_with_filters(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SCOPES)
    h = auth(o.key)
    before = datetime.now(UTC)
    prj = api.post(
        "/v1/projects", json={"name": "p", "engagement_type": "red_team"}, headers=h
    ).json()["data"]["id"]
    k = api.post("/v1/api-keys", json={"name": "k", "scopes": ["projects:read"]}, headers=h).json()[
        "data"
    ]["id"]
    api.post(f"/v1/api-keys/{k}/revoke", headers=h)

    r = _events(api, o.key)
    assert r.status_code == 200
    items = r.json()["data"]
    assert {i["action"] for i in items} >= {"project.created", "api_key.created", "api_key.revoked"}
    assert set(items[0]) == {
        "id", "occurred_at", "actor_type", "actor_id", "action", "resource_type",
        "resource_id", "outcome", "request_id", "details",
    }  # fmt: skip
    assert items[0]["id"].startswith("aud_")
    assert not re.search(r"gjk_[a-z]+_[A-Za-z0-9_-]{43}", r.text)  # no full key, prefixes only
    assert r.json()["meta"]["next_cursor"] is None

    only = _events(api, o.key, action="project.created").json()["data"]
    assert [e["resource_id"] for e in only] == [prj]
    by_type = _events(api, o.key, resource_type="project").json()["data"]
    assert {e["resource_type"] for e in by_type} == {"project"}
    by_id = _events(api, o.key, resource_id=k).json()["data"]
    assert {e["action"] for e in by_id} == {"api_key.created", "api_key.revoked"}
    assert all(e["resource_id"] == k for e in by_id)

    since = _events(api, o.key, since=before.isoformat()).json()["data"]
    assert len(since) == 3
    later = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    assert _events(api, o.key, since=later).json()["data"] == []


def test_since_must_be_timezone_aware(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SCOPES)
    r = _events(api, o.key, since="2026-01-01T00:00:00")
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_FAILED"
    assert _events(api, o.key, since="not-a-date").status_code == 422


def test_pagination_over_limit(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SCOPES)
    h = auth(o.key)
    for _ in range(7):
        api.post("/v1/projects", json={"name": "p", "engagement_type": "red_team"}, headers=h)
    seen: list[str] = []
    cursor: str | None = None
    sizes: list[int] = []
    while True:
        params: dict[str, Any] = {"limit": 3, "action": "project.created"}
        if cursor:
            params["cursor"] = cursor
        body = _events(api, o.key, **params).json()
        sizes.append(len(body["data"]))
        seen += [e["id"] for e in body["data"]]
        cursor = body["meta"]["next_cursor"]
        if cursor is None:
            break
    assert sizes == [3, 3, 1] and len(set(seen)) == 7
    assert _events(api, o.key, cursor="garbage").status_code == 400


def test_audit_list_is_tenant_isolated(api: TestClient, mint_org: MintOrg) -> None:
    a, b = mint_org(scopes=SCOPES), mint_org(scopes=SCOPES)
    pa = api.post(
        "/v1/projects", json={"name": "a", "engagement_type": "red_team"}, headers=auth(a.key)
    ).json()["data"]["id"]
    ev_b = _events(api, b.key).json()["data"]
    assert all(e["resource_id"] != pa for e in ev_b)
    assert not any(e["action"] == "project.created" for e in ev_b)
    assert _events(api, b.key, resource_id=pa).json()["data"] == []
    ev_a = _events(api, a.key).json()["data"]
    assert any(e["resource_id"] == pa for e in ev_a)
