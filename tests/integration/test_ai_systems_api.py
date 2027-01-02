"""M5 Task 3: AI systems, configuration versioning and the version endpoints."""

from typing import Any

from fastapi.testclient import TestClient
from helpers import MintOrg, auth
from systems_helpers import (
    SYS_SCOPES,
    audit_actions,
    mk_project,
    mk_system,
    version_numbers,
)


def test_create_system_writes_version_1_and_audit(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    pid = mk_project(api, o.key)
    r = api.post(
        "/v1/ai-systems",
        json={
            "project_id": pid,
            "name": "Support bot",
            "description": "Answers tickets",
            "environment": "production",
            "owner_contact": "ml-team@example.com",
        },
        headers=h,
    )
    assert r.status_code == 201, r.text
    s = r.json()["data"]
    assert s["id"].startswith("sys_") and s["organisation_id"] == o.org_id
    assert s["status"] == "active" and s["current_config_version"] == 1
    assert set(s) == {
        "id", "organisation_id", "project_id", "name", "description", "environment",
        "owner_contact", "status", "current_config_version", "created_at", "updated_at",
    }  # fmt: skip
    assert api.get(f"/v1/ai-systems/{s['id']}", headers=h).json()["data"] == s

    vs = api.get(f"/v1/ai-systems/{s['id']}/versions", headers=h).json()
    assert len(vs["data"]) == 1 and vs["meta"]["next_cursor"] is None
    v = vs["data"][0]
    assert v["version"] == 1 and v["change_summary"] == "system created"
    assert v["created_by"] == o.key_id and v["id"].startswith("scv_")

    v1 = api.get(f"/v1/ai-systems/{s['id']}/versions/1", headers=h).json()["data"]
    assert v1["snapshot"] == {
        "schema": 1,
        "system": {
            "id": s["id"],
            "project_id": pid,
            "name": "Support bot",
            "description": "Answers tickets",
            "environment": "production",
            "owner_contact": "ml-team@example.com",
            "status": "active",
        },
        "components": [],
    }
    assert audit_actions(settings_for_db, o.org_id, s["id"]) == ["ai_system.created"]


def test_create_requires_idempotency_key(
    bare_api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    r0 = bare_api.post(
        "/v1/projects",
        json={"name": "p", "engagement_type": "red_team"},
        headers={**auth(o.key), "Idempotency-Key": "k-proj-0001"},
    )
    pid = r0.json()["data"]["id"]
    r = bare_api.post(
        "/v1/ai-systems",
        json={"project_id": pid, "name": "s", "environment": "staging"},
        headers=auth(o.key),
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "BAD_REQUEST"
    assert bare_api.get("/v1/ai-systems", headers=auth(o.key)).json()["data"] == []


def test_idempotent_replay_creates_one_system(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    pid = mk_project(api, o.key)
    h = {**auth(o.key), "Idempotency-Key": "k-sys-replay-1"}
    body = {"project_id": pid, "name": "s", "environment": "staging"}
    a = api.post("/v1/ai-systems", json=body, headers=h)
    b = api.post("/v1/ai-systems", json=body, headers=h)
    assert a.status_code == b.status_code == 201
    assert a.json()["data"]["id"] == b.json()["data"]["id"]
    assert len(api.get("/v1/ai-systems", headers=auth(o.key)).json()["data"]) == 1


def test_other_tenants_project_is_404_on_create(api: TestClient, mint_org: MintOrg) -> None:
    a, b = mint_org(scopes=SYS_SCOPES), mint_org(scopes=SYS_SCOPES)
    b_pid = mk_project(api, b.key)

    def err(pid: str) -> dict[str, Any]:
        r = api.post(
            "/v1/ai-systems",
            json={"project_id": pid, "name": "s", "environment": "staging"},
            headers=auth(a.key),
        )
        assert r.status_code == 404, r.text
        e: dict[str, Any] = r.json()["error"]
        e.pop("request_id", None)
        return e

    assert err(b_pid) == err("prj_01ZZZZZZZZZZZZZZZZZZZZZZZZ")
    assert err(b_pid)["message"] == "Project not found."


def test_body_organisation_id_is_rejected(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    pid = mk_project(api, o.key)
    r = api.post(
        "/v1/ai-systems",
        json={"project_id": pid, "name": "s", "environment": "staging", "organisation_id": "x"},
        headers=auth(o.key),
    )
    assert r.status_code == 422


def test_patch_bumps_version_and_audits(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    s = mk_system(api, o.key, mk_project(api, o.key))
    r = api.patch(f"/v1/ai-systems/{s['id']}", json={"description": "d"}, headers=h)
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert d["current_config_version"] == 2 and d["description"] == "d"
    assert d["updated_at"] >= s["updated_at"]
    v2 = api.get(f"/v1/ai-systems/{s['id']}/versions/2", headers=h).json()["data"]
    assert v2["change_summary"] == "system updated: description"
    assert v2["snapshot"]["system"]["description"] == "d"
    r = api.patch(
        f"/v1/ai-systems/{s['id']}",
        json={"owner_contact": "o@example.com", "environment": "production"},
        headers=h,
    )
    v3 = api.get(f"/v1/ai-systems/{s['id']}/versions/3", headers=h).json()["data"]
    assert v3["change_summary"] == "system updated: environment, owner_contact"
    assert audit_actions(settings_for_db, o.org_id, s["id"]) == [
        "ai_system.created",
        "ai_system.updated",
        "ai_system.updated",
    ]


def test_noop_patch_does_not_bump_version(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    s = mk_system(api, o.key, mk_project(api, o.key))
    for patch in ({"name": s["name"]}, {"description": None}, {"environment": "staging"}):
        r = api.patch(f"/v1/ai-systems/{s['id']}", json=patch, headers=h)
        assert r.status_code == 200
        assert r.json()["data"] == s
    assert version_numbers(settings_for_db, o.org_id, s["id"]) == [1]
    assert audit_actions(settings_for_db, o.org_id, s["id"]) == ["ai_system.created"]


def test_retire_and_reactivate(api: TestClient, mint_org: MintOrg, settings_for_db: Any) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    s = mk_system(api, o.key, mk_project(api, o.key))
    url = f"/v1/ai-systems/{s['id']}"
    r = api.patch(url, json={"status": "retired"}, headers=h)
    assert r.status_code == 200 and r.json()["data"]["current_config_version"] == 2
    # A no-op on a retired system is still 200 (A5).
    assert api.patch(url, json={"status": "retired"}, headers=h).status_code == 200
    for bad in ({"name": "x"}, {"status": "active", "name": "x"}):
        r = api.patch(url, json=bad, headers=h)
        assert r.status_code == 409 and r.json()["error"]["code"] == "INVALID_STATE_TRANSITION"
    r = api.patch(url, json={"status": "active"}, headers=h)
    assert r.status_code == 200 and r.json()["data"]["current_config_version"] == 3
    assert audit_actions(settings_for_db, o.org_id, s["id"]) == [
        "ai_system.created",
        "ai_system.retired",
        "ai_system.reactivated",
    ]
    assert version_numbers(settings_for_db, o.org_id, s["id"]) == [1, 2, 3]


def test_duplicate_active_name_is_409_and_retired_name_is_reusable(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    pid = mk_project(api, o.key)
    s1 = mk_system(api, o.key, pid, name="dup")
    body = {"project_id": pid, "name": "dup", "environment": "staging"}
    r = api.post("/v1/ai-systems", json=body, headers=h)
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    # Same name in another project is fine.
    mk_system(api, o.key, mk_project(api, o.key), name="dup")
    # Rename collision is 409 and leaves version and audit untouched (A7).
    s2 = mk_system(api, o.key, pid, name="other")
    r = api.patch(f"/v1/ai-systems/{s2['id']}", json={"name": "dup"}, headers=h)
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    assert version_numbers(settings_for_db, o.org_id, s2["id"]) == [1]
    assert audit_actions(settings_for_db, o.org_id, s2["id"]) == ["ai_system.created"]
    # Retire s1; its name is free again.
    api.patch(f"/v1/ai-systems/{s1['id']}", json={"status": "retired"}, headers=h)
    s3 = mk_system(api, o.key, pid, name="dup")
    assert s3["id"] != s1["id"]
    # Re-activating s1 into the taken name is 409; nothing changes (A7).
    r = api.patch(f"/v1/ai-systems/{s1['id']}", json={"status": "active"}, headers=h)
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    assert version_numbers(settings_for_db, o.org_id, s1["id"]) == [1, 2]
    got = api.get(f"/v1/ai-systems/{s1['id']}", headers=h).json()["data"]
    assert got["status"] == "retired" and got["current_config_version"] == 2


def test_no_delete_route_on_ai_system(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    s = mk_system(api, o.key, mk_project(api, o.key))
    assert api.delete(f"/v1/ai-systems/{s['id']}", headers=auth(o.key)).status_code == 405


def test_list_filters_and_paginates(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    p1, p2 = mk_project(api, o.key), mk_project(api, o.key)
    a = mk_system(api, o.key, p1, name="a")
    b = mk_system(api, o.key, p1, name="b")
    c = mk_system(api, o.key, p2, name="c")
    api.patch(f"/v1/ai-systems/{b['id']}", json={"status": "retired"}, headers=h)

    def ids(**params: Any) -> list[str]:
        r = api.get("/v1/ai-systems", params=params, headers=h)
        assert r.status_code == 200, r.text
        return [x["id"] for x in r.json()["data"]]

    assert ids() == [c["id"], b["id"], a["id"]]
    assert ids(project_id=p1) == [b["id"], a["id"]]
    assert ids(status="active") == [c["id"], a["id"]]
    assert ids(project_id=p1, status="retired") == [b["id"]]
    r1 = api.get("/v1/ai-systems", params={"limit": 2}, headers=h).json()
    assert [x["id"] for x in r1["data"]] == [c["id"], b["id"]] and r1["meta"]["next_cursor"]
    r2 = api.get(
        "/v1/ai-systems", params={"limit": 2, "cursor": r1["meta"]["next_cursor"]}, headers=h
    ).json()
    assert [x["id"] for x in r2["data"]] == [a["id"]] and r2["meta"]["next_cursor"] is None
    assert api.get("/v1/ai-systems", params={"status": "gone"}, headers=h).status_code == 422
    assert api.get("/v1/ai-systems", params={"limit": 201}, headers=h).status_code == 422


def test_version_list_paginates(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    s = mk_system(api, o.key, mk_project(api, o.key))
    for i in range(4):
        api.patch(f"/v1/ai-systems/{s['id']}", json={"description": f"d{i}"}, headers=h)
    url = f"/v1/ai-systems/{s['id']}/versions"
    r1 = api.get(url, params={"limit": 3}, headers=h).json()
    assert [v["version"] for v in r1["data"]] == [5, 4, 3]
    r2 = api.get(url, params={"limit": 3, "cursor": r1["meta"]["next_cursor"]}, headers=h).json()
    assert [v["version"] for v in r2["data"]] == [2, 1] and r2["meta"]["next_cursor"] is None
    assert "snapshot" not in r1["data"][0]


def test_version_not_found_is_404_and_bad_version_is_422(
    api: TestClient, mint_org: MintOrg
) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    s = mk_system(api, o.key, mk_project(api, o.key))
    r = api.get(f"/v1/ai-systems/{s['id']}/versions/99", headers=h)
    assert r.status_code == 404 and r.json()["error"]["message"] == "Version not found."
    for bad in ("0", "-1", "abc", "99999999999"):
        assert api.get(f"/v1/ai-systems/{s['id']}/versions/{bad}", headers=h).status_code == 422


def test_malformed_ids_never_500(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    pid = mk_project(api, o.key)
    for sid in ("sys_%00", "%00", "not-an-id", "sys_" + "Z" * 300):
        for path in ("", "/versions", "/versions/1"):
            r = api.get(f"/v1/ai-systems/{sid}{path}", headers=h)
            assert r.status_code == 404, (sid, path, r.status_code)
        r = api.patch(f"/v1/ai-systems/{sid}", json={"name": "x"}, headers=h)
        assert r.status_code == 404
    assert api.get("/v1/ai-systems?project_id=prj_%00", headers=h).status_code == 422
    r = api.post(
        "/v1/ai-systems",
        json={"project_id": "prj\x00", "name": "s", "environment": "staging"},
        headers=h,
    )
    assert r.status_code == 422
    r = api.post(  # a lone surrogate, as the JSON escape a client can send
        "/v1/ai-systems",
        content=f'{{"project_id": "{pid}", "name": "s\\ud800", "environment": "staging"}}',
        headers={**h, "Content-Type": "application/json"},
    )
    assert r.status_code == 422


def test_scopes(api: TestClient, mint_org: MintOrg) -> None:
    rw = mint_org(scopes=SYS_SCOPES)
    ro = mint_org(scopes=["projects:write", "systems:read"])
    wo = mint_org(scopes=["projects:write", "systems:write"])
    s = mk_system(api, rw.key, mk_project(api, rw.key))
    pid = mk_project(api, ro.key)
    body = {"project_id": pid, "name": "s", "environment": "staging"}
    assert api.post("/v1/ai-systems", json=body, headers=auth(ro.key)).status_code == 403
    assert api.patch(f"/v1/ai-systems/{s['id']}", json={"name": "x"}, headers=auth(ro.key)).status_code == 403  # fmt: skip
    for path in ("", f"/{s['id']}", f"/{s['id']}/versions", f"/{s['id']}/versions/1"):
        assert api.get(f"/v1/ai-systems{path}", headers=auth(wo.key)).status_code == 403
        assert api.get(f"/v1/ai-systems{path}").status_code == 401
