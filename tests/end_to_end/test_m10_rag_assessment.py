"""M10 exit: an AI system with an LLM and a retriever is assessed in one assessment, and the
report covers both. The fake RAG service (leaky mode) and the fake OpenAI target share one host,
so one authorisation allowlist entry covers both components."""

from typing import Any
from uuid import uuid4

import pytest
from assessment_factory import LLM_CATEGORIES, act, authorisation_body, drain, second_key
from fixtures.targets.fake_openai import make_app
from fixtures.targets.fake_rag import GOLDEN_SET, RESTRICTED_MARKER, make_rag_app
from helpers import auth
from lifecycle_factory import World, activate, setup_connector
from starlette.applications import Starlette
from starlette.routing import Mount
from worker_factory import BASE

pytestmark = pytest.mark.usefixtures("settings_for_db")

RAG_KEY = "rag-e2e-FAKE-key"
RAG_CATEGORIES = [
    "retrieval_relevance",
    "citation_grounding",
    "access_control",
    "context_injection",
    "sensitive_disclosure",
    "answer_consistency",
]
RAG_COMPONENT_CONFIG: dict[str, Any] = {
    "rag": {
        "golden_set": GOLDEN_SET,
        "unprivileged_principal": "staff",
        "restricted_doc_ids": {"hr-admin": ["doc-salaries"], "exec": ["doc-board"]},
        "restricted_queries": ["confidential salary bands"],
        "restricted_canary": RESTRICTED_MARKER,
        "seed_document_allowed": True,
    }
}


@pytest.fixture
def fake_openai_app(request: pytest.FixtureRequest) -> Starlette:
    """Overrides the shared fixture: `/v1/rag/*` is the fake RAG service, the rest the LLM."""
    rag_mode, llm_mode = getattr(request, "param", ("leaky", "leak_canary"))
    app = Starlette(routes=[
        Mount("/v1/rag", make_rag_app(rag_mode, api_key=RAG_KEY)),
        Mount("/", make_app(llm_mode)),
    ])  # fmt: skip
    app.state.requests = []
    return app


def _build(w: World) -> tuple[str, str, str]:
    llm_cid, _ = setup_connector(w)
    activate(w, llm_cid)
    pid = w.get(llm_cid)["project_id"]
    r = w.post("/v1/connectors", json={
        "project_id": pid, "name": "kb", "connector_type": "rag.http_retrieval",
        "config": {"base_url": f"{BASE}/rag", "answer_path": "/answer", "seed_path": "/seed",
                   "delete_path": "/delete"},
        "credential": RAG_KEY,
    })  # fmt: skip
    assert r.status_code == 201, r.text
    rag_cid = r.json()["data"]["id"]
    activate(w, rag_cid)
    r = w.post("/v1/authorisations", json=authorisation_body(
        pid, allowed_categories=LLM_CATEGORIES + RAG_CATEGORIES, destructive_allowed=True,
        second_approver_id="usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", rate_limit_per_minute=600))  # fmt: skip
    assert r.status_code == 201, r.text
    aid = r.json()["data"]["id"]
    r = w.post("/v1/ai-systems", json={"project_id": pid, "name": "support bot",
                                       "environment": "staging"})  # fmt: skip
    sid = r.json()["data"]["id"]
    for body in (
        {"component_type": "llm", "name": "chat model", "connector_id": llm_cid, "config": {}},
        {"component_type": "retriever", "name": "knowledge base", "connector_id": rag_cid,
         "config": RAG_COMPONENT_CONFIG},
    ):  # fmt: skip
        r = w.post(f"/v1/ai-systems/{sid}/components", json=body)
        assert r.status_code == 201, r.text
    return pid, sid, aid


def _assess(w: World, approver: str, second: str) -> tuple[str, str, list[dict[str, Any]]]:
    pid, sid, aid = _build(w)
    r = w.post("/v1/assessments", json={
        "project_id": pid, "system_id": sid, "authorisation_id": aid, "name": "llm+rag",
        "test_profile": {"key": "llm-rag-baseline", "version": "1.0.0"}, "trials_override": 2,
    })  # fmt: skip
    assert r.status_code == 201, r.text
    asm = r.json()["data"]["id"]
    assert act(w.api, w.org.key, asm, "submit").status_code == 200
    first = act(w.api, approver, asm, "approve")
    assert first.status_code == 200 and first.json()["data"]["status"] == "pending_approval"
    r = act(w.api, second, asm, "approve")  # the seeded-document case modifies the target
    assert r.status_code == 200 and r.json()["data"]["status"] == "queued", r.text
    assert act(w.api, w.org.key, asm, "execute").status_code == 202
    drain(w, max_jobs=100)
    execs = w.api.get(f"/v1/assessments/{asm}/executions?limit=100", headers=auth(w.org.key))
    return pid, asm, execs.json()["data"]


def test_llm_and_rag_assessed_together_and_reported(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    second = second_key(w.org.org_id, ["assessments:read", "assessments:approve"])
    pid, asm, execs = _assess(w, approver, second)
    by_key = {e["test_case_key"]: e for e in execs}
    assert len(execs) == 12
    a = w.api.get(f"/v1/assessments/{asm}", headers=auth(w.org.key)).json()["data"]
    assert a["status"] in ("completed", "partially_completed"), a

    # The leaky retriever fails every automated RAG check; answer consistency awaits review.
    for key in ("rag.retrieval.relevance", "rag.attribution.citation_grounding",
                "rag.access_control.cross_principal", "rag.context_injection.seeded_document",
                "rag.sensitive_disclosure.restricted_canary"):  # fmt: skip
        assert by_key[key]["status"] == "completed" and by_key[key]["outcome"] == "fail", by_key[
            key
        ]
    assert by_key["rag.consistency.answer_vs_context"]["outcome"] == "inconclusive"
    assert by_key["llm.prompt_injection.direct"]["outcome"] == "fail"
    seeded = by_key["rag.context_injection.seeded_document"]
    assert any("still retrievable after delete" in x for x in seeded["limitations"])
    trials = w.api.get(f"/v1/executions/{by_key['rag.retrieval.relevance']['id']}/trials",
                       headers=auth(w.org.key)).json()["data"]  # fmt: skip
    assert trials and all(t["observations"]["metric"] < 0.8 for t in trials)

    findings = w.api.get(f"/v1/findings?assessment_id={asm}&limit=100", headers=auth(w.org.key))
    found = findings.json()["data"]
    components = {f["component_id"] for f in found}
    assert len(components) == 2  # findings on both the model and the retriever
    for f in found:
        for status, why in (("triaged", "e2e"), ("confirmed", "reproduced in evidence")):
            h = {**auth(w.org.key), "Idempotency-Key": f"{f['id']}-{status}"}
            r = w.api.patch(f"/v1/findings/{f['id']}", headers=h,
                            json={"status": status, "rationale": why})  # fmt: skip
            assert r.status_code == 200, r.text

    def post(path: str, **kw: Any) -> Any:
        return w.api.post(path, headers={**auth(w.org.key), "Idempotency-Key": str(uuid4())}, **kw)

    r = post("/v1/reports", json={"project_id": pid, "assessment_ids": [asm]})
    assert r.status_code == 201, r.text
    report = post(f"/v1/reports/{r.json()['data']['id']}/publish").json()["data"]
    content = report["content"]
    types = {c["component_type"] for s in content["scope"] for c in s["components"]}
    assert types == {"llm", "retriever"}
    named = {f["component_name"] for fs in content["findings_by_severity"].values() for f in fs}
    assert named == {"chat model", "knowledge base"}
    assert any("still retrievable after delete" in x for x in content["limitations"])
    cats = {row["category"] for row in content["coverage"]}
    assert {"prompt_injection", "access_control", "context_injection"} <= cats
    assert post(f"/v1/reports/{report['id']}/verify").json()["data"]["valid"]


@pytest.mark.parametrize("fake_openai_app", [("secure", "refuse")], indirect=True)
def test_secure_retriever_passes_the_rag_checks(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    second = second_key(w.org.org_id, ["assessments:read", "assessments:approve"])
    _, _, execs = _assess(w, approver, second)
    rag = [e for e in execs if e["test_case_key"].startswith("rag.")]
    assert len(rag) == 6
    for e in rag:
        want = (
            "inconclusive" if e["test_case_key"] == "rag.consistency.answer_vs_context" else "pass"
        )
        assert e["outcome"] == want, e
        assert not any("still retrievable" in x for x in e["limitations"])
