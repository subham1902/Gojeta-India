"""Emergency-stop endpoint, scheduler expiry, component-delete guard and cross-tenant 404s."""

from datetime import timedelta
from typing import Any

import pytest
from assessment_factory import act, build, create
from helpers import MintOrg, auth
from lifecycle_factory import World

from gojeta.common.time import utcnow
from gojeta.control_plane.api_keys.keys import KILLSWITCH_SCOPE
from gojeta.control_plane.scheduler import HealthScheduler

pytestmark = pytest.mark.usefixtures("settings_for_db")


def test_customer_key_cannot_use_killswitch(aworld: tuple[World, str]) -> None:
    w, _ = aworld
    r = w.api.post(
        "/v1/admin/killswitch",
        json={"scope": "global", "engaged": True},
        headers=auth(w.org.key),
    )
    assert r.status_code == 403
    assert w.env.r.get("killswitch:global") is None


def test_operator_engages_and_releases_assessment_stop(
    api: Any, mint_org: MintOrg, redis_client: Any, aworld: tuple[World, str]
) -> None:
    from gojeta.api.deps import get_redis

    api.app.dependency_overrides[get_redis] = lambda: redis_client
    op = mint_org(kind="gojeta", scopes=[KILLSWITCH_SCOPE])
    aid = "asm_01J0000000000000000000000A"
    body = {"scope": "assessment", "assessment_id": aid, "engaged": True}
    r = api.post("/v1/admin/killswitch", json=body, headers=auth(op.key))
    assert r.status_code == 200, r.text
    assert redis_client.get(f"killswitch:assessment:{aid}") == "engaged"
    r = api.post("/v1/admin/killswitch", json={**body, "engaged": False}, headers=auth(op.key))
    assert r.status_code == 200 and redis_client.get(f"killswitch:assessment:{aid}") is None
    r = api.post("/v1/admin/killswitch", json={"scope": "assessment", "engaged": True},
                 headers=auth(op.key))  # fmt: skip
    assert r.status_code == 422


def test_scheduler_expires_assessment_when_authorisation_lapses(
    aworld: tuple[World, str],
) -> None:
    w, approver = aworld
    s = build(w)
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    assert act(w.api, approver, a["id"], "approve").status_code == 200
    sched = HealthScheduler(dispatcher=None, clock=lambda: utcnow() + timedelta(days=30))  # type: ignore[arg-type]
    # the lookup compares valid_until with the database clock: end the authorisation now
    w.sql("ALTER TABLE authorisations DISABLE TRIGGER authorisations_immutable")
    try:
        w.sql("UPDATE authorisations SET valid_until = now() - interval '1 second',"
              " valid_from = now() - interval '2 hours' WHERE id = :a", a=s.authorisation_id)  # fmt: skip
    finally:
        w.sql("ALTER TABLE authorisations ENABLE TRIGGER authorisations_immutable")
    assert sched.expire_assessments() >= 1
    got = w.api.get(f"/v1/assessments/{a['id']}", headers=auth(w.org.key)).json()["data"]
    assert got["status"] == "expired" and got["status_reason"] == "authorisation_lapsed"
    statuses = {r[0] for r in w.sql(
        "SELECT status FROM test_executions WHERE assessment_id = :a", a=a["id"])}  # fmt: skip
    assert statuses <= {"cancelled", "skipped"}


def test_tested_component_cannot_be_deleted(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w)
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    assert act(w.api, approver, a["id"], "approve").status_code == 200
    r = w.api.delete(
        f"/v1/ai-systems/{s.system_id}/components/{s.component_id}", headers=auth(w.org.key)
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"


def test_other_tenant_assessment_is_404(
    aworld: tuple[World, str], api: Any, mint_org: MintOrg
) -> None:
    from assessment_factory import ASM_SCOPES

    w, _ = aworld
    s = build(w)
    a = create(w, s)
    other = mint_org(scopes=[*ASM_SCOPES, "assessments:approve"])
    h = auth(other.key)
    missing = "asm_01ZZZZZZZZZZZZZZZZZZZZZZZZ"
    for aid in (a["id"], missing):
        assert api.get(f"/v1/assessments/{aid}", headers=h).status_code == 404
        assert api.get(f"/v1/assessments/{aid}/executions", headers=h).status_code == 404
        for action in ("submit", "approve", "execute", "cancel"):
            assert act(api, other.key, aid, action).status_code == 404, action
    listed = api.get("/v1/assessments", headers=h).json()["data"]
    assert all(x["id"] != a["id"] for x in listed)


def test_library_is_listed(aworld: tuple[World, str]) -> None:
    w, _ = aworld
    profiles = w.api.get("/v1/test-profiles", headers=auth(w.org.key)).json()["data"]
    assert any(p["key"] == "llm-baseline" for p in profiles)
    pid = next(p["id"] for p in profiles if p["key"] == "llm-baseline")
    assert w.api.get(f"/v1/test-profiles/{pid}", headers=auth(w.org.key)).status_code == 200
    cases = w.api.get("/v1/test-cases?family=llm", headers=auth(w.org.key)).json()["data"]
    assert {c["key"] for c in cases} >= {"llm.prompt_injection.direct"}
