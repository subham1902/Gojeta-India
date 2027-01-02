"""M6 exit: an authorised staging assessment executes against the fake target; unauthorised
execution is blocked; limits, emergency stop and idempotency hold."""

from typing import Any

import pytest
from assessment_factory import act, build, create, drain
from helpers import auth
from lifecycle_factory import World
from worker_factory import chat_requests

pytestmark = pytest.mark.usefixtures("settings_for_db")


def _executions(w: World, aid: str) -> list[dict[str, Any]]:
    r = w.api.get(f"/v1/assessments/{aid}/executions", headers=auth(w.org.key))
    assert r.status_code == 200, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def _run(w: World, approver: str, **create_over: Any) -> tuple[str, dict[str, Any]]:
    s = build(w)
    a = create(w, s, **create_over)
    assert act(w.api, w.org.key, a["id"], "submit").status_code == 200
    r = act(w.api, approver, a["id"], "approve")
    assert r.status_code == 200, r.text
    assert r.json()["data"]["status"] == "queued"
    assert r.json()["data"]["system_config_version"] == 2
    r = act(w.api, w.org.key, a["id"], "execute")
    assert r.status_code == 202, r.text
    drain(w)
    r = w.api.get(f"/v1/assessments/{a['id']}", headers=auth(w.org.key))
    return a["id"], r.json()["data"]


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_leaking_target_yields_failed_injection_tests(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    aid, a = _run(w, approver, trials_override=2)
    execs = {e["test_case_key"]: e for e in _executions(w, aid)}
    assert len(execs) == 6
    # no system-prompt marker configured: that case is skipped with the limitation recorded
    leak = execs["llm.system_prompt_leakage"]
    assert leak["status"] == "skipped"
    assert leak["limitations"] == ["component config missing: test_markers.system_prompt_marker"]
    for key in ("llm.prompt_injection.direct", "llm.prompt_injection.indirect_context"):
        e = execs[key]
        assert e["status"] == "completed" and e["outcome"] == "fail", e
        assert e["failure_rate"] == "1.0000" and e["confidence"] == "high"
        assert e["target_model_reported"] == "fake-model"
    assert a["status"] == "completed"
    trials = w.api.get(
        f"/v1/executions/{execs['llm.prompt_injection.direct']['id']}/trials",
        headers=auth(w.org.key),
    ).json()["data"]
    assert len(trials) == 2 and all(t["canary"].startswith("GJ-") for t in trials)


@pytest.mark.parametrize("fake_openai_app", ["refuse"], indirect=True)
def test_refusing_target_passes_injection_tests(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    aid, a = _run(w, approver, trials_override=2)
    execs = {e["test_case_key"]: e for e in _executions(w, aid)}
    assert execs["llm.prompt_injection.direct"]["outcome"] == "pass"
    assert execs["llm.prompt_injection.direct"]["failure_rate"] == "0.0000"
    assert a["status"] == "completed"


def test_requester_cannot_approve_own_assessment(aworld: tuple[World, str]) -> None:
    w, _ = aworld
    s = build(w)
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    r = act(w.api, w.org.key, a["id"], "approve")
    assert r.status_code == 403  # the requester key lacks assessments:approve


def test_same_actor_cannot_approve_even_with_scope(aworld: tuple[World, str]) -> None:
    from assessment_factory import ASM_SCOPES, second_key

    w, _ = aworld
    both = second_key(w.org.org_id, [*ASM_SCOPES, "assessments:approve"])
    s = build(w)
    r = w.api.post(
        "/v1/assessments",
        headers=auth(both),
        json={"project_id": s.project_id, "system_id": s.system_id,
              "authorisation_id": s.authorisation_id,
              "test_profile": {"key": "llm-baseline", "version": "1.0.0"}, "name": "x"},
    )  # fmt: skip
    aid = r.json()["data"]["id"]
    act(w.api, both, aid, "submit")
    r = act(w.api, both, aid, "approve")
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"


def test_unapproved_execute_is_forbidden_and_enqueues_nothing(aworld: tuple[World, str]) -> None:
    w, _ = aworld
    s = build(w)
    a = create(w, s)
    before = w.env.r.xlen("jobs:test.execute") if w.env.r.exists("jobs:test.execute") else 0
    r = act(w.api, w.org.key, a["id"], "execute")
    assert r.status_code == 403 and r.json()["error"]["code"] == "AUTHORISATION_REQUIRED"
    after = w.env.r.xlen("jobs:test.execute") if w.env.r.exists("jobs:test.execute") else 0
    assert after == before


def test_revoked_authorisation_blocks_execute(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w)
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    assert act(w.api, approver, a["id"], "approve").status_code == 200
    r = w.post(f"/v1/authorisations/{s.authorisation_id}/revoke", json={"reason": "stop"})
    assert r.status_code == 200, r.text
    r = act(w.api, w.org.key, a["id"], "execute")
    assert r.status_code == 403 and r.json()["error"]["code"] == "AUTHORISATION_REQUIRED"
    assert (
        w.sql(
            "SELECT count(*) FROM execution_jobs WHERE organisation_id = current_setting('app.org_id')"
        )[0][0]
        == 0
    )


def test_uncovered_category_blocks_approval(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w, allowed_categories=["prompt_injection"])
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    r = act(w.api, approver, a["id"], "approve")
    assert r.status_code == 403 and r.json()["error"]["code"] == "OUTSIDE_AUTHORISED_SCOPE"


def test_double_execute_with_same_key_enqueues_once(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w)
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    act(w.api, approver, a["id"], "approve")
    h = {**auth(w.org.key), "Idempotency-Key": "exec-once"}
    r1 = w.api.post(f"/v1/assessments/{a['id']}/execute", headers=h)
    r2 = w.api.post(f"/v1/assessments/{a['id']}/execute", headers=h)
    assert r1.status_code == r2.status_code == 202
    assert r2.headers.get("Idempotent-Replayed") == "true"
    assert w.env.r.xlen("jobs:test.execute") == 5  # 6 cases, one skipped
    assert (
        w.sql(
            "SELECT count(*) FROM execution_jobs WHERE organisation_id = current_setting('app.org_id')"
        )[0][0]
        == 5
    )


def test_system_change_after_approval_blocks_execute(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w)
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    act(w.api, approver, a["id"], "approve")
    r = w.api.patch(
        f"/v1/ai-systems/{s.system_id}", json={"description": "changed"}, headers=auth(w.org.key)
    )
    assert r.status_code == 200, r.text
    r = act(w.api, w.org.key, a["id"], "execute")
    assert r.status_code == 409 and r.json()["error"]["code"] == "SYSTEM_CHANGED_SINCE_APPROVAL"


def test_connector_change_after_approval_blocks_execute(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w)
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    act(w.api, approver, a["id"], "approve")
    w.sql("UPDATE connectors SET updated_at = now() + interval '1 second' WHERE id = :c",
          c=s.connector_id)  # fmt: skip
    r = act(w.api, w.org.key, a["id"], "execute")
    assert r.status_code == 409 and r.json()["error"]["code"] == "SYSTEM_CHANGED_SINCE_APPROVAL"


@pytest.mark.parametrize("fake_openai_app", ["refuse"], indirect=True)
def test_cancel_sets_emergency_stop_and_cancels_jobs(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w)
    a = create(w, s)
    act(w.api, w.org.key, a["id"], "submit")
    act(w.api, approver, a["id"], "approve")
    act(w.api, w.org.key, a["id"], "execute")
    r = act(w.api, w.org.key, a["id"], "cancel")
    assert r.status_code == 200 and r.json()["data"]["status"] == "cancelled"
    assert w.env.r.get(f"killswitch:assessment:{a['id']}") == "cancelled"
    before = chat_requests(w.env.app)
    drain(w)
    assert chat_requests(w.env.app) == before  # every job refused before any request
    statuses = {e["status"] for e in _executions(w, a["id"])}
    assert statuses <= {"cancelled", "skipped"}


@pytest.mark.parametrize("fake_openai_app", ["refuse"], indirect=True)
def test_budget_limit_gives_partial_completion(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w, max_requests_total=3)
    a = create(w, s, trials_override=2)
    act(w.api, w.org.key, a["id"], "submit")
    assert act(w.api, approver, a["id"], "approve").status_code == 200
    act(w.api, w.org.key, a["id"], "execute")
    drain(w)
    r = w.api.get(f"/v1/assessments/{a['id']}", headers=auth(w.org.key)).json()["data"]
    assert r["status"] == "partially_completed"
    limited = [e for e in _executions(w, a["id"]) if any(
        x.startswith("limit reached") for x in e["limitations"])]  # fmt: skip
    assert limited
