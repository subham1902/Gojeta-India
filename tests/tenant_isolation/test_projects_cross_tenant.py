from typing import Any

from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql

RW = ["projects:read", "projects:write"]
BODY = {"name": "Mine", "engagement_type": "continuous"}


def test_cross_tenant_get_patch_is_404(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    a, b = mint_org(scopes=RW), mint_org(scopes=RW)
    b_pid = api.post("/v1/projects", json=BODY, headers=auth(b.key)).json()["data"]["id"]
    ha = auth(a.key)
    missing = "prj_01ZZZZZZZZZZZZZZZZZZZZZZZZ"

    def err(r: Any) -> dict[str, Any]:
        body = r.json()
        assert r.status_code == 404
        return body["error"]  # type: ignore[no-any-return]

    g_x = err(api.get(f"/v1/projects/{b_pid}", headers=ha))
    g_n = err(api.get(f"/v1/projects/{missing}", headers=ha))
    p_x = err(api.patch(f"/v1/projects/{b_pid}", json={"name": "hijack"}, headers=ha))
    p_n = err(api.patch(f"/v1/projects/{missing}", json={"name": "hijack"}, headers=ha))
    assert g_x == g_n == p_x == p_n
    assert g_x["code"] == "NOT_FOUND" and g_x["message"] == "Project not found."
    assert b_pid not in str(g_x)
    # org B's project is untouched, and no audit row was written in either org for it
    assert api.get(f"/v1/projects/{b_pid}", headers=auth(b.key)).json()["data"]["name"] == "Mine"
    rows = owner_sql(settings_for_db.owner_url, b.org_id,
                     "SELECT action FROM audit_events WHERE resource_id = :r", r=b_pid)  # fmt: skip
    assert [r[0] for r in rows] == ["project.created"]


def test_list_only_returns_own_projects(api: TestClient, mint_org: MintOrg) -> None:
    a, b = mint_org(scopes=RW), mint_org(scopes=RW)
    a_ids = {
        api.post("/v1/projects", json=BODY, headers=auth(a.key)).json()["data"]["id"]
        for _ in range(3)
    }
    b_ids = {
        api.post("/v1/projects", json=BODY, headers=auth(b.key)).json()["data"]["id"]
        for _ in range(2)
    }
    got_a = {p["id"] for p in api.get("/v1/projects", headers=auth(a.key)).json()["data"]}
    got_b = {p["id"] for p in api.get("/v1/projects", headers=auth(b.key)).json()["data"]}
    assert got_a == a_ids and got_b == b_ids


def test_cursor_from_other_org_leaks_nothing(api: TestClient, mint_org: MintOrg) -> None:
    a, b = mint_org(scopes=RW), mint_org(scopes=RW)
    for _ in range(3):
        api.post("/v1/projects", json=BODY, headers=auth(b.key))
    api.post("/v1/projects", json=BODY, headers=auth(a.key))
    cur = api.get("/v1/projects", params={"limit": 1}, headers=auth(b.key)).json()["meta"][
        "next_cursor"
    ]
    r = api.get("/v1/projects", params={"cursor": cur}, headers=auth(a.key))
    assert r.status_code == 200 and all(p["organisation_id"] == a.org_id for p in r.json()["data"])
