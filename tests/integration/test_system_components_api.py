"""M5 Task 4: system components, each change versioned and audited."""

from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi.testclient import TestClient
from helpers import MintOrg, auth
from systems_helpers import (
    MISSING_CMP,
    MISSING_CON,
    SYS_SCOPES,
    mk_component,
    mk_connector,
    mk_project,
    mk_system,
    system_audit_actions,
    version_numbers,
)


def _setup(api: TestClient, mint_org: MintOrg) -> tuple[Any, dict[str, str], str, str]:
    o = mint_org(scopes=SYS_SCOPES)
    pid = mk_project(api, o.key)
    sid = mk_system(api, o.key, pid)["id"]
    return o, auth(o.key), pid, sid


def _version(api: TestClient, h: dict[str, str], sid: str) -> int:
    return int(api.get(f"/v1/ai-systems/{sid}", headers=h).json()["data"]["current_config_version"])


def _422(r: Any, loc: list[Any], msg: str | None = None) -> None:
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["code"] == "VALIDATION_FAILED"
    errors = err["details"]["errors"]
    assert errors[0]["loc"] == loc, errors
    if msg is not None:
        assert errors[0]["msg"] == msg


def test_component_crud_bumps_version_and_audits(
    api_sys: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    api = api_sys
    o, h, pid, sid = _setup(api, mint_org)
    con = mk_connector(api, o.key, pid)
    c = mk_component(
        api,
        o.key,
        sid,
        component_type="llm",
        name="main model",
        connector_id=con,
        model_provider="openai",
        model_name="gpt-x",
        model_version="2026-10",
        config={"temperature": 0.2, "system_prompt_marker": "m"},
    )
    assert c["id"].startswith("cmp_") and c["system_id"] == sid
    assert c["in_scope"] is True and c["execution_location"] == "cloud" and c["runner_id"] is None
    assert _version(api, h, sid) == 2
    url = f"/v1/ai-systems/{sid}/components/{c['id']}"
    r = api.patch(url, json={"config": {"temperature": 0.5}}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["data"]["config"] == {"temperature": 0.5}
    v3 = api.get(f"/v1/ai-systems/{sid}/versions/3", headers=h).json()["data"]
    assert v3["change_summary"] == f"component {c['id']} updated: config"
    snap_c = v3["snapshot"]["components"][0]
    assert snap_c["connector_id"] == con and snap_c["config"] == {"temperature": 0.5}
    assert "base_url" not in str(v3["snapshot"]) and "credential" not in str(v3["snapshot"])
    listed = api.get(f"/v1/ai-systems/{sid}/components", headers=h).json()
    assert [x["id"] for x in listed["data"]] == [c["id"]]
    d = api.delete(url, headers=h)
    assert d.status_code == 204 and d.content == b""
    v4 = api.get(f"/v1/ai-systems/{sid}/versions/4", headers=h).json()["data"]
    assert v4["change_summary"] == f"component {c['id']} removed"
    assert v4["snapshot"]["components"] == []
    assert (
        api.get(f"/v1/ai-systems/{sid}/versions/2", headers=h).json()["data"]["snapshot"][
            "components"
        ][0]["id"]
        == c["id"]
    )  # history keeps the removed component
    assert system_audit_actions(settings_for_db, o.org_id, sid) == [
        "ai_system.created",
        "system_component.created",
        "system_component.updated",
        "system_component.deleted",
    ]
    assert version_numbers(settings_for_db, o.org_id, sid) == [1, 2, 3, 4]


def test_noop_component_patch_does_not_bump(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o, h, _, sid = _setup(api, mint_org)
    c = mk_component(api, o.key, sid, component_type="llm", name="m", config={"a": 1, "b": [1.5]})
    url = f"/v1/ai-systems/{sid}/components/{c['id']}"
    for patch in (
        {"name": "m"},
        {"config": {"b": [1.5], "a": 1}},
        {"in_scope": True, "model_name": None},
    ):
        r = api.patch(url, json=patch, headers=h)
        assert r.status_code == 200 and r.json()["data"] == c
    assert _version(api, h, sid) == 2
    # 1 -> 1.0 and 1 -> true are real changes (A4).
    assert api.patch(url, json={"config": {"a": 1.0, "b": [1.5]}}, headers=h).status_code == 200
    assert _version(api, h, sid) == 3
    assert api.patch(url, json={"config": {"a": True, "b": [1.5]}}, headers=h).status_code == 200
    assert _version(api, h, sid) == 4
    # Numbers PostgreSQL rewrites (-0.0, exponents) are not changes once stored.
    api.patch(url, json={"config": {"a": -0.0, "big": 1e300}}, headers=h)
    v = _version(api, h, sid)
    api.patch(url, json={"config": {"a": -0.0, "big": 1e300}}, headers=h)
    assert _version(api, h, sid) == v


def test_tool_requires_agent_parent(api: TestClient, mint_org: MintOrg) -> None:
    o, h, _, sid = _setup(api, mint_org)
    comps = f"/v1/ai-systems/{sid}/components"
    _422(api.post(comps, json={"component_type": "tool", "name": "t"}, headers=h), ["body", "parent_component_id"])  # fmt: skip
    llm = mk_component(api, o.key, sid, component_type="llm", name="l")
    r = api.post(
        comps,
        json={"component_type": "tool", "name": "t", "parent_component_id": llm["id"]},
        headers=h,
    )
    _422(r, ["body", "parent_component_id"])
    agent = mk_component(api, o.key, sid, component_type="agent", name="a")
    tool = mk_component(
        api, o.key, sid, component_type="tool", name="t", parent_component_id=agent["id"]
    )
    assert tool["parent_component_id"] == agent["id"]


def test_parent_patch_cannot_create_cycle_or_orphan_tool(
    api: TestClient, mint_org: MintOrg
) -> None:
    o, h, _, sid = _setup(api, mint_org)
    a = mk_component(api, o.key, sid, component_type="agent", name="A")
    b = mk_component(api, o.key, sid, component_type="agent", name="B", parent_component_id=a["id"])
    t = mk_component(api, o.key, sid, component_type="tool", name="T", parent_component_id=b["id"])
    base = _version(api, h, sid)
    url = f"/v1/ai-systems/{sid}/components"

    r = api.patch(f"{url}/{a['id']}", json={"parent_component_id": b["id"]}, headers=h)
    _422(r, ["body", "parent_component_id"], "would create a cycle")
    r = api.patch(f"{url}/{a['id']}", json={"parent_component_id": a["id"]}, headers=h)
    _422(r, ["body", "parent_component_id"], "would create a cycle")
    r = api.patch(f"{url}/{t['id']}", json={"parent_component_id": None}, headers=h)
    _422(r, ["body", "parent_component_id"])
    assert _version(api, h, sid) == base

    # A > B > C > D > E is depth 5; one more level is too deep.
    c = mk_component(api, o.key, sid, component_type="agent", name="C", parent_component_id=b["id"])
    d = mk_component(api, o.key, sid, component_type="agent", name="D", parent_component_id=c["id"])
    e = mk_component(api, o.key, sid, component_type="agent", name="E", parent_component_id=d["id"])
    base = _version(api, h, sid)
    r = api.post(
        url,
        json={"component_type": "tool", "name": "deep", "parent_component_id": e["id"]},
        headers=h,
    )
    _422(r, ["body", "parent_component_id"], "component tree too deep")
    # Moving B's subtree (B > C > D > E, height 4, plus T) under E is a cycle; under a new root
    # agent R at depth 2 would make depth 6.
    r = api.patch(f"{url}/{b['id']}", json={"parent_component_id": e["id"]}, headers=h)
    _422(r, ["body", "parent_component_id"], "would create a cycle")
    root = mk_component(api, o.key, sid, component_type="agent", name="R")
    r2 = mk_component(
        api, o.key, sid, component_type="agent", name="R2", parent_component_id=root["id"]
    )
    base = _version(api, h, sid)
    r = api.patch(f"{url}/{b['id']}", json={"parent_component_id": r2["id"]}, headers=h)
    _422(r, ["body", "parent_component_id"], "component tree too deep")
    assert _version(api, h, sid) == base
    # Moving B directly under R (depth 1) gives 1 + 4 = 5: allowed.
    r = api.patch(f"{url}/{b['id']}", json={"parent_component_id": root["id"]}, headers=h)
    assert r.status_code == 200, r.text
    assert _version(api, h, sid) == base + 1


def test_delete_component_with_children_is_409(api: TestClient, mint_org: MintOrg) -> None:
    o, h, _, sid = _setup(api, mint_org)
    a = mk_component(api, o.key, sid, component_type="agent", name="A")
    t = mk_component(api, o.key, sid, component_type="tool", name="T", parent_component_id=a["id"])
    base = _version(api, h, sid)
    r = api.delete(f"/v1/ai-systems/{sid}/components/{a['id']}", headers=h)
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    assert _version(api, h, sid) == base
    assert api.delete(f"/v1/ai-systems/{sid}/components/{t['id']}", headers=h).status_code == 204
    assert api.delete(f"/v1/ai-systems/{sid}/components/{a['id']}", headers=h).status_code == 204
    assert _version(api, h, sid) == base + 2


def test_parent_from_other_system_is_422(api: TestClient, mint_org: MintOrg) -> None:
    o, h, pid, sid = _setup(api, mint_org)
    other = mk_system(api, o.key, pid, name="other")["id"]
    foreign_agent = mk_component(api, o.key, other, component_type="agent", name="A")
    b = mint_org(scopes=SYS_SCOPES)
    b_sid = mk_system(api, b.key, mk_project(api, b.key))["id"]
    b_agent = mk_component(api, b.key, b_sid, component_type="agent", name="A")

    def err(parent: str) -> dict[str, Any]:
        r = api.post(
            f"/v1/ai-systems/{sid}/components",
            json={"component_type": "tool", "name": "t", "parent_component_id": parent},
            headers=h,
        )
        assert r.status_code == 422, r.text
        e: dict[str, Any] = r.json()["error"]
        e.pop("request_id", None)
        return e

    first = err(foreign_agent["id"])
    assert first == err(MISSING_CMP) == err(b_agent["id"]) == err("garbage")
    assert first["details"]["errors"] == [
        {
            "loc": ["body", "parent_component_id"],
            "msg": "parent_component_id must reference a component of this system",
        }
    ]


def test_connector_from_other_project_is_422(api_sys: TestClient, mint_org: MintOrg) -> None:
    api = api_sys
    o, h, _, sid = _setup(api, mint_org)
    con = mk_connector(api, o.key, mk_project(api, o.key, name="elsewhere"))
    r = api.post(
        f"/v1/ai-systems/{sid}/components",
        json={"component_type": "llm", "name": "m", "connector_id": con},
        headers=h,
    )
    _422(r, ["body", "connector_id"], "connector_id must reference a usable connector in this system's project")  # fmt: skip


def test_unusable_connector_ids_are_indistinguishable(
    api_sys: TestClient, mint_org: MintOrg
) -> None:
    api = api_sys
    o, h, pid, sid = _setup(api, mint_org)
    b = mint_org(scopes=SYS_SCOPES)
    other_tenant = mk_connector(api, b.key, mk_project(api, b.key))
    other_project = mk_connector(api, o.key, mk_project(api, o.key, name="x"))
    revoked = mk_connector(api, o.key, pid, name="revoked")
    rv = api.post(f"/v1/connectors/{revoked}/revoke", headers=h)
    assert rv.status_code == 200, rv.text
    base = _version(api, h, sid)

    def err(cid: str) -> dict[str, Any]:
        r = api.post(
            f"/v1/ai-systems/{sid}/components",
            json={"component_type": "llm", "name": "m", "connector_id": cid},
            headers=h,
        )
        assert r.status_code == 422, r.text
        e: dict[str, Any] = r.json()["error"]
        e.pop("request_id", None)
        return e

    bodies = [err(c) for c in (other_tenant, other_project, revoked, MISSING_CON, "con_\x01")]
    assert all(x == bodies[0] for x in bodies)
    for c in (other_tenant, other_project, revoked):
        assert c not in str(bodies[0])
    assert _version(api, h, sid) == base
    # PATCH takes the same path.
    ok = mk_component(api, o.key, sid, component_type="llm", name="ok")
    r = api.patch(
        f"/v1/ai-systems/{sid}/components/{ok['id']}",
        json={"connector_id": other_tenant},
        headers=h,
    )
    e = r.json()["error"]
    e.pop("request_id", None)
    assert r.status_code == 422 and e == bodies[0]


def test_connector_family_mismatch_is_422(api_sys: TestClient, mint_org: MintOrg) -> None:
    api = api_sys
    o, h, pid, sid = _setup(api, mint_org)
    con = mk_connector(api, o.key, pid)  # an llm-family connector
    r = api.post(
        f"/v1/ai-systems/{sid}/components",
        json={"component_type": "retriever", "name": "r", "connector_id": con},
        headers=h,
    )
    _422(r, ["body", "connector_id"], "connector family does not fit component_type")


def test_runner_execution_is_rejected_until_m13(api: TestClient, mint_org: MintOrg) -> None:
    o, h, _, sid = _setup(api, mint_org)
    url = f"/v1/ai-systems/{sid}/components"
    msg = "runner execution is not available yet"
    r = api.post(url, json={"component_type": "llm", "name": "m", "execution_location": "runner"}, headers=h)  # fmt: skip
    _422(r, ["body", "execution_location"], msg)
    runner = "run_01ZZZZZZZZZZZZZZZZZZZZZZZZ"
    r = api.post(url, json={"component_type": "llm", "name": "m", "runner_id": runner}, headers=h)
    _422(r, ["body", "runner_id"], msg)
    c = mk_component(api, o.key, sid, component_type="llm", name="m")
    r = api.patch(f"{url}/{c['id']}", json={"execution_location": "runner"}, headers=h)
    _422(r, ["body", "execution_location"], msg)


def test_component_type_is_immutable(api: TestClient, mint_org: MintOrg) -> None:
    o, h, _, sid = _setup(api, mint_org)
    c = mk_component(api, o.key, sid, component_type="llm", name="m")
    r = api.patch(
        f"/v1/ai-systems/{sid}/components/{c['id']}", json={"component_type": "agent"}, headers=h
    )
    assert r.status_code == 422


def test_config_with_nul_is_422(api: TestClient, mint_org: MintOrg) -> None:
    o, h, _, sid = _setup(api, mint_org)
    url = f"/v1/ai-systems/{sid}/components"
    r = api.post(url, json={"component_type": "llm", "name": "m", "config": {"a": {"b": "x\x00"}}}, headers=h)  # fmt: skip
    _422(r, ["body", "config", "a", "b"])
    r = api.post(url, json={"component_type": "llm", "name": "m", "config": {"k\x00": 1}}, headers=h)  # fmt: skip
    _422(r, ["body", "config", "k\x00"])
    # NaN is accepted by the JSON parser, so the rule must catch it (not a 500).
    r = api.post(
        url,
        content='{"component_type": "llm", "name": "m", "config": {"n": NaN}}',
        headers={**h, "Content-Type": "application/json", "Idempotency-Key": "k-nan-00001"},
    )
    _422(r, ["body", "config", "n"])
    c = mk_component(api, o.key, sid, component_type="llm", name="m")
    r = api.patch(f"{url}/{c['id']}", json={"config": {"a": ["\x00"]}}, headers=h)
    _422(r, ["body", "config", "a", 0])


def test_sensitive_config_key_is_422_without_echo(api: TestClient, mint_org: MintOrg) -> None:
    _o, h, _, sid = _setup(api, mint_org)
    planted = "sk-PLANTED-config-value-m5"
    r = api.post(
        f"/v1/ai-systems/{sid}/components",
        json={"component_type": "llm", "name": "m", "config": {"headers": {"X-Api-Key": planted}}},
        headers=h,
    )
    _422(r, ["body", "config", "headers", "X-Api-Key"])
    assert planted not in r.text


def test_component_limit_is_50(api: TestClient, mint_org: MintOrg) -> None:
    o, h, _, sid = _setup(api, mint_org)
    for i in range(50):
        mk_component(api, o.key, sid, component_type="llm", name=f"m{i}")
    r = api.post(
        f"/v1/ai-systems/{sid}/components",
        json={"component_type": "llm", "name": "m50"},
        headers=h,
    )
    _422(r, ["body"], "too many components")
    page = api.get(f"/v1/ai-systems/{sid}/components", params={"limit": 20}, headers=h).json()
    assert len(page["data"]) == 20 and page["meta"]["next_cursor"]


def test_failed_component_write_leaves_no_version_or_audit(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o, h, _, sid = _setup(api, mint_org)
    c = mk_component(api, o.key, sid, component_type="llm", name="dup")
    other = mk_component(api, o.key, sid, component_type="llm", name="other")
    before = (
        _version(api, h, sid),
        version_numbers(settings_for_db, o.org_id, sid),
        system_audit_actions(settings_for_db, o.org_id, sid),
    )
    r = api.post(
        f"/v1/ai-systems/{sid}/components", json={"component_type": "llm", "name": "dup"}, headers=h
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    r = api.patch(f"/v1/ai-systems/{sid}/components/{other['id']}", json={"name": "dup"}, headers=h)
    assert r.status_code == 409
    after = (
        _version(api, h, sid),
        version_numbers(settings_for_db, o.org_id, sid),
        system_audit_actions(settings_for_db, o.org_id, sid),
    )
    assert before == after
    assert c["name"] == "dup"


def test_retired_system_rejects_component_writes(api: TestClient, mint_org: MintOrg) -> None:
    o, h, _, sid = _setup(api, mint_org)
    c = mk_component(api, o.key, sid, component_type="llm", name="m")
    api.patch(f"/v1/ai-systems/{sid}", json={"status": "retired"}, headers=h)
    url = f"/v1/ai-systems/{sid}/components"
    for r in (
        api.post(url, json={"component_type": "tool", "name": "bad"}, headers=h),  # invalid too
        api.patch(f"{url}/{c['id']}", json={"name": "x"}, headers=h),
        api.patch(f"{url}/{MISSING_CMP}", json={"name": "x"}, headers=h),
        api.delete(f"{url}/{c['id']}", headers=h),
    ):
        assert r.status_code == 409 and r.json()["error"]["code"] == "INVALID_STATE_TRANSITION"
    assert api.get(url, headers=h).status_code == 200  # reads still work


def test_component_of_other_system_in_path_is_404(api: TestClient, mint_org: MintOrg) -> None:
    o, h, pid, sid = _setup(api, mint_org)
    other = mk_system(api, o.key, pid, name="other")["id"]
    foreign = mk_component(api, o.key, other, component_type="llm", name="m")
    url = f"/v1/ai-systems/{sid}/components"

    def err(r: Any) -> dict[str, Any]:
        assert r.status_code == 404, r.text
        e: dict[str, Any] = r.json()["error"]
        e.pop("request_id", None)
        return e

    for cid in (foreign["id"], MISSING_CMP, "cmp_%00", "nope"):
        a = err(api.patch(f"{url}/{cid}", json={"name": "x"}, headers=h))
        b = err(api.delete(f"{url}/{cid}", headers=h))
        assert a == b and a["message"] == "Component not found."


def test_concurrent_component_writes_get_consecutive_versions(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o, h, _, sid = _setup(api, mint_org)

    def post(i: int) -> int:
        r = api.post(
            f"/v1/ai-systems/{sid}/components",
            json={"component_type": "llm", "name": f"m{i}"},
            headers=h,
        )
        return r.status_code

    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(post, range(8)))
    assert codes == [201] * 8
    vs = api.get(f"/v1/ai-systems/{sid}/versions", headers=h).json()["data"]
    assert [v["version"] for v in vs] == list(range(9, 0, -1))
    assert _version(api, h, sid) == 9
    assert version_numbers(settings_for_db, o.org_id, sid) == list(range(1, 10))
    snap9 = api.get(f"/v1/ai-systems/{sid}/versions/9", headers=h).json()["data"]["snapshot"]
    assert len(snap9["components"]) == 8


def test_component_scopes(api: TestClient, mint_org: MintOrg) -> None:
    o, _, _, sid = _setup(api, mint_org)
    c = mk_component(api, o.key, sid, component_type="llm", name="m")
    ro = mint_org(scopes=["systems:read"])
    url = f"/v1/ai-systems/{sid}/components"
    hr = auth(ro.key)
    assert api.post(url, json={"component_type": "llm", "name": "x"}, headers=hr).status_code == 403
    assert api.patch(f"{url}/{c['id']}", json={"name": "x"}, headers=hr).status_code == 403
    assert api.delete(f"{url}/{c['id']}", headers=hr).status_code == 403
    assert api.get(url).status_code == 401
