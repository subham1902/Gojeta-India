"""Another tenant's AI system is indistinguishable from a missing one (404) on every route."""

from typing import Any

from fastapi.testclient import TestClient
from helpers import MintOrg, auth
from systems_helpers import (
    MISSING_SYS,
    SYS_SCOPES,
    audit_actions,
    mk_project,
    mk_system,
    version_numbers,
)


def _err(r: Any) -> dict[str, Any]:
    assert r.status_code == 404, r.text
    e: dict[str, Any] = r.json()["error"]
    e.pop("request_id", None)
    return e


def test_cross_tenant_system_is_404(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    a, b = mint_org(scopes=SYS_SCOPES), mint_org(scopes=SYS_SCOPES)
    b_pid = mk_project(api, b.key)
    b_sys = mk_system(api, b.key, b_pid)
    b_sid = b_sys["id"]
    ha = auth(a.key)

    bodies: dict[str, list[dict[str, Any]]] = {}
    for sid in (b_sid, MISSING_SYS):
        got = [
            _err(api.get(f"/v1/ai-systems/{sid}", headers=ha)),
            _err(api.patch(f"/v1/ai-systems/{sid}", json={"name": "x"}, headers=ha)),
            _err(api.patch(f"/v1/ai-systems/{sid}", json={"status": "retired"}, headers=ha)),
            _err(api.get(f"/v1/ai-systems/{sid}/versions", headers=ha)),
            _err(api.get(f"/v1/ai-systems/{sid}/versions/1", headers=ha)),
        ]
        bodies[sid] = got
        for body in got:
            assert b_sid not in str(body)
    assert bodies[b_sid] == bodies[MISSING_SYS]

    assert api.get("/v1/ai-systems", headers=ha).json()["data"] == []
    assert api.get("/v1/ai-systems", params={"project_id": b_pid}, headers=ha).json()["data"] == []

    after = api.get(f"/v1/ai-systems/{b_sid}", headers=auth(b.key)).json()["data"]
    assert after == b_sys
    assert version_numbers(settings_for_db, b.org_id, b_sid) == [1]
    assert audit_actions(settings_for_db, b.org_id, b_sid) == ["ai_system.created"]


def test_cross_tenant_component_routes_are_404(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    from systems_helpers import MISSING_CMP, mk_component

    a, b = mint_org(scopes=SYS_SCOPES), mint_org(scopes=SYS_SCOPES)
    b_sid = mk_system(api, b.key, mk_project(api, b.key))["id"]
    b_cmp = mk_component(api, b.key, b_sid, component_type="agent", name="A")
    a_sid = mk_system(api, a.key, mk_project(api, a.key))["id"]
    ha = auth(a.key)
    system_404 = _err(api.get(f"/v1/ai-systems/{MISSING_SYS}", headers=ha))

    for sid in (b_sid, MISSING_SYS):
        got = [
            _err(api.get(f"/v1/ai-systems/{sid}/components", headers=ha)),
            _err(
                api.post(
                    f"/v1/ai-systems/{sid}/components",
                    json={"component_type": "llm", "name": "x"},
                    headers=ha,
                )
            ),
            _err(
                api.patch(
                    f"/v1/ai-systems/{sid}/components/{b_cmp['id']}",
                    json={"name": "x"},
                    headers=ha,
                )
            ),
            _err(api.delete(f"/v1/ai-systems/{sid}/components/{b_cmp['id']}", headers=ha)),
        ]
        assert all(g == system_404 for g in got), got

    # A's own system with B's component ID in the path: component 404, same as a missing one.
    own = [
        _err(api.patch(f"/v1/ai-systems/{a_sid}/components/{c}", json={"name": "x"}, headers=ha))
        for c in (b_cmp["id"], MISSING_CMP)
    ]
    own += [
        _err(api.delete(f"/v1/ai-systems/{a_sid}/components/{c}", headers=ha))
        for c in (b_cmp["id"], MISSING_CMP)
    ]
    assert all(x == own[0] for x in own) and b_cmp["id"] not in str(own)

    comps = api.get(f"/v1/ai-systems/{b_sid}/components", headers=auth(b.key)).json()["data"]
    assert comps == [b_cmp]
    assert version_numbers(settings_for_db, b.org_id, b_sid) == [1, 2]
