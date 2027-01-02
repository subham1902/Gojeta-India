"""M7 reports: drafts preview content, publishing signs a manifest and stores the PDF as
evidence, verification catches tampering, revisions supersede."""

from pathlib import Path
from typing import Any

import pytest
from assessment_factory import act, build, create, drain
from helpers import auth, owner_sql
from lifecycle_factory import World

pytestmark = pytest.mark.usefixtures("settings_for_db")
_n = iter(range(100_000))


def _h(w: World) -> dict[str, str]:
    return {**auth(w.org.key), "Idempotency-Key": f"r{next(_n)}"}


def _assessed(w: World, approver: str) -> tuple[str, str]:
    s = build(w)
    a = create(w, s, trials_override=1)
    act(w.api, w.org.key, a["id"], "submit")
    act(w.api, approver, a["id"], "approve")
    act(w.api, w.org.key, a["id"], "execute")
    drain(w)
    return s.project_id, str(a["id"])


def _confirm_all(w: World, aid: str) -> list[str]:
    fs = w.api.get(f"/v1/findings?assessment_id={aid}", headers=auth(w.org.key)).json()["data"]
    for f in fs:
        w.api.patch(f"/v1/findings/{f['id']}", json={"status": "triaged"}, headers=_h(w))
        r = w.api.patch(
            f"/v1/findings/{f['id']}",
            json={"status": "confirmed", "rationale": "ok"},
            headers=_h(w),
        )
        assert r.status_code == 200, r.text
    return [f["id"] for f in fs]


def _report(w: World, pid: str, aid: str, **over: Any) -> dict[str, Any]:
    r = w.api.post(
        "/v1/reports", json={"project_id": pid, "assessment_ids": [aid], **over}, headers=_h(w)
    )
    assert r.status_code == 201, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_publish_signs_and_verifies(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    pid, aid = _assessed(w, approver)
    draft = _report(w, pid, aid, narrative={"executive_summary": "Two injection issues."})
    assert draft["status"] == "draft" and draft["version"] == 1
    # undetected/untriaged findings never reach a report
    g = w.api.get(f"/v1/reports/{draft['id']}", headers=auth(w.org.key)).json()["data"]
    assert g["content"]["findings_by_severity"] == {}
    confirmed = _confirm_all(w, aid)
    assert confirmed
    r = w.api.post(f"/v1/reports/{draft['id']}/publish", headers=_h(w))
    assert r.status_code == 200, r.text
    rep = r.json()["data"]
    assert rep["status"] == "published" and rep["signature"] and rep["pdf_evidence_id"]
    c = rep["content"]
    ids = {f["id"] for fs in c["findings_by_severity"].values() for f in fs}
    assert ids == set(confirmed)
    assert c["disclaimer"].startswith("This report records")
    assert c["authorisations"][0]["signatory_name"] == "Asha Rao"
    assert c["scope"][0]["config_version"] == 2
    assert any(x["reason"].startswith("component config missing") for x in c["exclusions"])
    assert all(m["review_status"] == "mapping pending review" for m in c["framework_mapping"])
    assert c["data_handling"]["evidence_mode"] == "redacted"
    assert rep["manifest"]["evidence"]  # cites the findings' evidence
    pdf = w.api.get(f"/v1/reports/{draft['id']}/pdf", headers=auth(w.org.key))
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    v = w.api.post(f"/v1/reports/{draft['id']}/verify", headers=_h(w)).json()["data"]
    assert v["valid"] is True and v["signature_valid"] and v["pdf_match"]
    assert v["evidence_checked"] == len(rep["manifest"]["evidence"])
    key = w.api.get("/v1/report-signing-key", headers=auth(w.org.key)).json()["data"]
    from gojeta.control_plane.reporting.signing import verify_manifest

    assert verify_manifest(rep["manifest"], rep["signature"], key["public_key"])


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_tampered_evidence_breaks_report_verification(aworld: tuple[World, str]) -> None:
    import os

    w, approver = aworld
    pid, aid = _assessed(w, approver)
    _confirm_all(w, aid)
    rep = _report(w, pid, aid)
    pub = w.api.post(f"/v1/reports/{rep['id']}/publish", headers=_h(w)).json()["data"]
    eid = pub["manifest"]["evidence"][0]["id"]
    [row] = owner_sql(
        w.owner_url, w.org.org_id, "SELECT storage_key FROM evidence_artifacts WHERE id = :e",
        e=eid,
    )  # fmt: skip
    p = Path(os.environ["GOJETA_OBJECT_STORE_PATH"]) / row.storage_key
    p.write_bytes(p.read_bytes().replace(b"GJ-", b"XX-"))
    v = w.api.post(f"/v1/reports/{rep['id']}/verify", headers=_h(w)).json()["data"]
    assert v["valid"] is False and v["evidence_mismatches"] == [eid]
    assert v["signature_valid"] is True


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_published_report_is_frozen_and_revisions_supersede(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    pid, aid = _assessed(w, approver)
    _confirm_all(w, aid)
    rep = _report(w, pid, aid)
    w.api.post(f"/v1/reports/{rep['id']}/publish", headers=_h(w))
    r = w.api.patch(f"/v1/reports/{rep['id']}", json={"narrative": {"notes": "x"}}, headers=_h(w))
    assert r.status_code == 409
    # the database refuses edits to a published report even from the owner role
    with pytest.raises(Exception, match="immutable"):
        owner_sql(
            w.owner_url, w.org.org_id, "UPDATE reports SET narrative = '{}' WHERE id = :r",
            r=rep["id"],
        )  # fmt: skip
    rev = w.api.post(f"/v1/reports/{rep['id']}/revise", headers=_h(w))
    assert rev.status_code == 201, rev.text
    new = rev.json()["data"]
    assert new["version"] == 2 and new["lineage_id"] == rep["lineage_id"]
    assert w.api.post(f"/v1/reports/{rep['id']}/revise", headers=_h(w)).status_code == 409
    assert w.api.post(f"/v1/reports/{new['id']}/publish", headers=_h(w)).status_code == 200
    old = w.api.get(f"/v1/reports/{rep['id']}", headers=auth(w.org.key)).json()["data"]
    assert old["status"] == "superseded" and old["superseded_by"] == new["id"]


def test_report_needs_finished_assessments(aworld: tuple[World, str]) -> None:
    w, _ = aworld
    s = build(w)
    a = create(w, s)
    r = w.api.post(
        "/v1/reports", json={"project_id": s.project_id, "assessment_ids": [a["id"]]},
        headers=_h(w),
    )  # fmt: skip
    assert r.status_code == 409


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_reports_are_tenant_scoped(aworld: tuple[World, str], mint_org: Any) -> None:
    w, approver = aworld
    pid, aid = _assessed(w, approver)
    rep = _report(w, pid, aid)
    other = mint_org(scopes=["reports:read", "reports:write"])
    assert w.api.get(f"/v1/reports/{rep['id']}", headers=auth(other.key)).status_code == 404
    r = w.api.post(
        "/v1/reports", json={"project_id": pid, "assessment_ids": [aid]},
        headers={**auth(other.key), "Idempotency-Key": "x"},
    )  # fmt: skip
    assert r.status_code == 404


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_reports_signed_before_a_key_rotation_still_verify(
    aworld: tuple[World, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """M9 key-rotation runbook: old public keys stay listed in GOJETA_REPORT_VERIFY_KEYS."""
    import base64

    from gojeta.common.config import get_settings

    w, approver = aworld
    pid, aid = _assessed(w, approver)
    _confirm_all(w, aid)
    rep = _report(w, pid, aid)
    w.api.post(f"/v1/reports/{rep['id']}/publish", headers=_h(w))
    old = w.api.get("/v1/report-signing-key", headers=auth(w.org.key)).json()["data"]
    old_kid, old_pub = old["key_id"], old["public_key"]
    new_seed = base64.urlsafe_b64encode(b"\x07" * 32).decode().rstrip("=")
    monkeypatch.setenv("GOJETA_REPORT_SIGNING_KEY", new_seed)
    monkeypatch.setenv("GOJETA_REPORT_SIGNING_KEY_ID", "report-2")
    get_settings.cache_clear()
    v = w.api.post(f"/v1/reports/{rep['id']}/verify", headers=_h(w)).json()["data"]
    assert v["signature_valid"] is False  # the old key is no longer known
    monkeypatch.setenv("GOJETA_REPORT_VERIFY_KEYS", f"{old_kid}={old_pub}")
    get_settings.cache_clear()
    v = w.api.post(f"/v1/reports/{rep['id']}/verify", headers=_h(w)).json()["data"]
    assert v["signature_valid"] is True and v["valid"] is True
    # a forged entry under the old id does not verify
    other = w.api.get("/v1/report-signing-key", headers=auth(w.org.key)).json()["data"][
        "public_key"
    ]
    monkeypatch.setenv("GOJETA_REPORT_VERIFY_KEYS", f"{old_kid}={other}")
    get_settings.cache_clear()
    assert (
        w.api.post(f"/v1/reports/{rep['id']}/verify", headers=_h(w)).json()["data"][
            "signature_valid"
        ]
        is False
    )
