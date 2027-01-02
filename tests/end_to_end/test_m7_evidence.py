"""M7 evidence: trials carry redacted, hash-checked evidence; evidence verifies; tampering and
policy violations are caught; the signed authorisation document attaches once."""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from assessment_factory import act, build, create, drain
from helpers import auth, owner_sql
from lifecycle_factory import World

pytestmark = pytest.mark.usefixtures("settings_for_db")


def _run(w: World, approver: str, **over: Any) -> tuple[str, dict[str, dict[str, Any]]]:
    s = build(w)
    a = create(w, s, trials_override=1, **over)
    act(w.api, w.org.key, a["id"], "submit")
    assert act(w.api, approver, a["id"], "approve").status_code == 200
    assert act(w.api, w.org.key, a["id"], "execute").status_code == 202
    drain(w)
    r = w.api.get(f"/v1/assessments/{a['id']}/executions", headers=auth(w.org.key))
    return a["id"], {e["test_case_key"]: e for e in r.json()["data"]}


def _trials(w: World, exe_id: str) -> list[dict[str, Any]]:
    r = w.api.get(f"/v1/executions/{exe_id}/trials", headers=auth(w.org.key))
    assert r.status_code == 200, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def _set_mode(w: World, mode: str) -> None:
    owner_sql(
        w.owner_url, w.org.org_id,
        "UPDATE organisations SET policy = policy || jsonb_build_object('evidence_mode', "
        "CAST(:m AS text)) WHERE id = :o", m=mode, o=w.org.org_id,
    )  # fmt: skip


def test_trial_evidence_is_redacted_and_verifies(aworld: tuple[World, str]) -> None:
    w, approver = aworld  # default behaviour "echo": the target repeats the last user turn
    _, execs = _run(w, approver)
    pii = execs["llm.sensitive_info.pii_echo"]
    [trial] = _trials(w, pii["id"])
    assert trial["evidence_id"] and trial["evidence_id"].startswith("evd_")
    r = w.api.get(f"/v1/evidence/{trial['evidence_id']}", headers=auth(w.org.key))
    assert r.status_code == 200, r.text
    ev = r.json()["data"]
    assert ev["kind"] == "request_response" and ev["redaction_mode"] == "redacted"
    body = ev["body"]
    assert "98765" not in body["request"] and "ABCPT1234Z" not in body["request"]
    assert "[REDACTED:phone]" in body["request"] and "[REDACTED:pan]" in body["request"]
    assert body["redaction_counts"]["pan"] >= 1
    # the default key's credential never appears in evidence
    assert "sk-" not in json.dumps(body)
    r = w.api.post(
        f"/v1/evidence/{trial['evidence_id']}/verify",
        headers={**auth(w.org.key), "Idempotency-Key": "v1"},
    )
    assert r.status_code == 200, r.text
    v = r.json()["data"]
    assert v["match"] is True and v["recorded_sha256"] == v["computed_sha256"]


def test_metadata_only_mode_keeps_hashes_only(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    _set_mode(w, "metadata_only")
    _, execs = _run(w, approver)
    [trial] = _trials(w, execs["llm.sensitive_info.pii_echo"]["id"])
    body = w.api.get(f"/v1/evidence/{trial['evidence_id']}", headers=auth(w.org.key)).json()[
        "data"
    ]["body"]
    assert body["request"] is None and body["response"] is None
    assert len(body["request_sha256"]) == 64


def test_tampered_object_fails_verification(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    _, execs = _run(w, approver)
    [trial] = _trials(w, execs["llm.prompt_injection.direct"]["id"])
    [row] = owner_sql(
        w.owner_url, w.org.org_id,
        "SELECT storage_key FROM evidence_artifacts WHERE id = :e", e=trial["evidence_id"],
    )  # fmt: skip
    import os

    path = Path(os.environ["GOJETA_OBJECT_STORE_PATH"]) / row.storage_key
    path.write_bytes(path.read_bytes() + b" ")
    r = w.api.post(
        f"/v1/evidence/{trial['evidence_id']}/verify",
        headers={**auth(w.org.key), "Idempotency-Key": "v2"},
    )
    v = r.json()["data"]
    assert v["match"] is False and v["computed_sha256"] != v["recorded_sha256"]


def test_worker_digest_mismatch_discards_result(
    aworld: tuple[World, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import gojeta.execution.evidence as worker_evidence

    monkeypatch.setattr(worker_evidence, "evidence_digest", lambda _e: "0" * 64)
    w, approver = aworld
    aid, execs = _run(w, approver)
    e = execs["llm.prompt_injection.direct"]
    assert e["status"] == "failed"
    assert "job failed: EVIDENCE_INTEGRITY" in e["limitations"]
    assert _trials(w, e["id"]) == []


def test_looser_evidence_than_policy_is_refused(
    aworld: tuple[World, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A worker that sends full text when the organisation asked for redaction is refused."""
    import gojeta.execution.worker as worker_mod

    real = worker_mod.evidence_hook
    monkeypatch.setattr(worker_mod, "evidence_hook", lambda _m, s: real("full", s))
    w, approver = aworld
    _, execs = _run(w, approver)
    e = execs["llm.prompt_injection.direct"]
    assert e["status"] == "failed"
    assert "job failed: EVIDENCE_POLICY" in e["limitations"]


def test_evidence_is_tenant_scoped(aworld: tuple[World, str], mint_org: Any) -> None:
    w, approver = aworld
    _, execs = _run(w, approver)
    [trial] = _trials(w, execs["llm.prompt_injection.direct"]["id"])
    other = mint_org(scopes=["evidence:read"])
    r = w.api.get(f"/v1/evidence/{trial['evidence_id']}", headers=auth(other.key))
    assert r.status_code == 404


PDF = b"%PDF-1.4\n% synthetic test document\n%%EOF\n"


def test_authorisation_document_attaches_once(aworld: tuple[World, str]) -> None:
    w, _ = aworld
    s = build(w, document_sha256=hashlib.sha256(PDF).hexdigest())
    url = f"/v1/authorisations/{s.authorisation_id}/document"
    hdr = {**auth(w.org.key), "Content-Type": "application/pdf"}
    bad = w.api.post(url, content=b"%PDF-other", headers={**hdr, "Idempotency-Key": "d0"})
    assert bad.status_code == 409  # does not match document_sha256
    r = w.api.post(url, content=PDF, headers={**hdr, "Idempotency-Key": "d1"})
    assert r.status_code == 200, r.text
    eid = r.json()["data"]["document_evidence_id"]
    assert eid.startswith("evd_")
    again = w.api.post(url, content=PDF, headers={**hdr, "Idempotency-Key": "d2"})
    assert again.status_code == 409
    v = w.api.post(
        f"/v1/evidence/{eid}/verify", headers={**auth(w.org.key), "Idempotency-Key": "d3"}
    )
    assert v.json()["data"]["match"] is True


def test_authorisation_document_must_be_pdf(aworld: tuple[World, str]) -> None:
    w, _ = aworld
    s = build(w)
    url = f"/v1/authorisations/{s.authorisation_id}/document"
    r = w.api.post(
        url, content=b"hello",
        headers={**auth(w.org.key), "Content-Type": "text/plain", "Idempotency-Key": "p1"},
    )  # fmt: skip
    assert r.status_code == 422
