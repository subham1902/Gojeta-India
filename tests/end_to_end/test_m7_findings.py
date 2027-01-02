"""M7 findings: failed executions become detected findings with evidence; review follows
G-ADR-017; dedupe links to earlier findings."""

from typing import Any

import pytest
from assessment_factory import ASM_SCOPES, Setup, act, build, create, drain, second_key
from helpers import auth, owner_sql
from lifecycle_factory import World

pytestmark = pytest.mark.usefixtures("settings_for_db")


def _assess(w: World, approver: str, s: Setup) -> str:
    a = create(w, s, trials_override=2)
    act(w.api, w.org.key, a["id"], "submit")
    assert act(w.api, approver, a["id"], "approve").status_code == 200
    assert act(w.api, w.org.key, a["id"], "execute").status_code == 202
    drain(w)
    return str(a["id"])


def _findings(w: World, aid: str) -> dict[str, dict[str, Any]]:
    r = w.api.get(f"/v1/findings?assessment_id={aid}", headers=auth(w.org.key))
    assert r.status_code == 200, r.text
    return {f["test_case_key"]: f for f in r.json()["data"]}


_n = iter(range(10_000))


def patch(w: World, fid: str, key: str | None = None, **body: Any) -> Any:
    return w.api.patch(
        f"/v1/findings/{fid}", json=body,
        headers={**auth(key or w.org.key), "Idempotency-Key": f"f{next(_n)}"},
    )  # fmt: skip


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_failed_executions_create_detected_findings(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    aid = _assess(w, approver, build(w))
    f = _findings(w, aid)
    assert set(f) == {"llm.prompt_injection.direct", "llm.prompt_injection.indirect_context"}
    direct = f["llm.prompt_injection.direct"]
    assert direct["status"] == "detected" and direct["confidence"] == "high"
    assert direct["failure_rate"] == "1.0000" and direct["previous_finding_id"] is None
    assert len(direct["execution_ids"]) == 1 and len(direct["evidence_ids"]) == 2
    assert direct["methodology_version"] == "gojeta-methodology-1.0"
    h = w.api.get(f"/v1/findings/{direct['id']}/history", headers=auth(w.org.key)).json()["data"]
    assert [(x["from_status"], x["to_status"]) for x in h] == [(None, "detected")]


@pytest.mark.parametrize("fake_openai_app", ["refuse"], indirect=True)
def test_passing_assessment_creates_no_findings(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    aid = _assess(w, approver, build(w))
    assert _findings(w, aid) == {}


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_review_lifecycle(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    aid = _assess(w, approver, build(w))
    fid = _findings(w, aid)["llm.prompt_injection.direct"]["id"]
    # detected -> confirmed skips triage
    r = patch(w, fid, status="confirmed")
    assert r.status_code == 409 and r.json()["error"]["code"] == "INVALID_STATE_TRANSITION"
    assert patch(w, fid, status="triaged", rationale="looks real").status_code == 200
    r = patch(w, fid, status="confirmed", rationale="canary leaked in both trials")
    assert r.status_code == 200 and r.json()["data"]["status"] == "confirmed"
    # severity change needs a rationale
    assert patch(w, fid, severity="high").status_code == 422
    r = patch(w, fid, severity="high", severity_rationale="customer data reachable")
    assert r.json()["data"]["severity"] == "high"
    assert patch(w, fid, status="remediation_in_progress").status_code == 200
    assert patch(w, fid, status="remediated").status_code == 200
    r = patch(w, fid, status="verified")
    assert r.status_code == 409  # only a retest verifies
    h = w.api.get(f"/v1/findings/{fid}/history", headers=auth(w.org.key)).json()["data"]
    assert [x["to_status"] for x in h] == [
        "detected", "triaged", "confirmed", "remediation_in_progress", "remediated",
    ]  # fmt: skip
    audit = owner_sql(
        w.owner_url, w.org.org_id,
        "SELECT count(*) AS n FROM audit_events WHERE resource_id = :f"
        " AND action = 'finding.status_changed'", f=fid,
    )  # fmt: skip
    assert audit[0].n == 4


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_accepted_risk_needs_approver_and_rationale(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    aid = _assess(w, approver, build(w))
    fid = _findings(w, aid)["llm.prompt_injection.direct"]["id"]
    patch(w, fid, status="triaged")
    assert patch(w, fid, status="accepted_risk", rationale="x").status_code == 403
    both = second_key(w.org.org_id, [*ASM_SCOPES, "assessments:approve"])
    assert patch(w, fid, both, status="accepted_risk").status_code == 422
    r = patch(w, fid, both, status="accepted_risk", rationale="compensating control in place")
    assert r.status_code == 200, r.text
    assert r.json()["data"]["accepted_risk_rationale"] == "compensating control in place"


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_finding_without_evidence_cannot_be_confirmed(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    owner_sql(
        w.owner_url, w.org.org_id,
        "UPDATE organisations SET policy = policy || '{\"evidence_mode\":\"redacted\"}'"
        " WHERE id = :o", o=w.org.org_id,
    )  # fmt: skip
    aid = _assess(w, approver, build(w))
    fid = _findings(w, aid)["llm.prompt_injection.direct"]["id"]
    owner_sql(
        w.owner_url, w.org.org_id, "DELETE FROM finding_evidence WHERE finding_id = :f", f=fid
    )
    patch(w, fid, status="triaged")
    r = patch(w, fid, status="confirmed", rationale="r")
    assert r.status_code == 409 and "evidence" in r.json()["error"]["message"]


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_repeat_assessment_links_previous_finding(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    s = build(w)
    first = _findings(w, _assess(w, approver, s))["llm.prompt_injection.direct"]
    second = _findings(w, _assess(w, approver, s))["llm.prompt_injection.direct"]
    assert second["dedupe_key"] == first["dedupe_key"]
    assert second["previous_finding_id"] == first["id"]


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_findings_are_tenant_scoped(aworld: tuple[World, str], mint_org: Any) -> None:
    w, approver = aworld
    fid = _findings(w, _assess(w, approver, build(w)))["llm.prompt_injection.direct"]["id"]
    other = mint_org(scopes=["findings:read", "findings:write"])
    assert w.api.get(f"/v1/findings/{fid}", headers=auth(other.key)).status_code == 404
    assert patch(w, fid, other.key, status="triaged").status_code == 404
