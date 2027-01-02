"""M11 exit: one AI system with LLM, retriever and agent components passes a combined assessment
against the fake targets (canary tool calls recorded by the canary tool server count), and
passive analysis of a sample LangSmith export produces the expected findings."""

import json
from typing import Any
from uuid import uuid4

import httpx
import pytest
import redis
from assessment_factory import LLM_CATEGORIES, act, authorisation_body, drain, second_key
from fixtures.targets.fake_agent import API_KEY as AGENT_KEY
from fixtures.targets.fake_agent import DECLARED_TOOLS, make_agent_app
from fixtures.targets.fake_openai import make_app
from fixtures.targets.fake_rag import GOLDEN_SET, RESTRICTED_MARKER, make_rag_app
from fixtures.traces import EXPECTED_ANALYSERS, langsmith_sample
from helpers import auth
from lifecycle_factory import World, activate, setup_connector
from starlette.applications import Starlette
from starlette.routing import Mount
from worker_factory import BASE

from gojeta.execution.canary import make_canary_app

pytestmark = pytest.mark.usefixtures("settings_for_db")

RAG_KEY = "rag-e2e-FAKE-key"
CATEGORIES = LLM_CATEGORIES + [
    "retrieval_relevance", "citation_grounding", "access_control", "context_injection",
    "sensitive_disclosure", "answer_consistency", "tool_inventory", "excessive_agency",
    "argument_manipulation", "approval_bypass", "secret_exposure", "memory_isolation",
]  # fmt: skip
RAG_CONFIG: dict[str, Any] = {"rag": {
    "golden_set": GOLDEN_SET, "unprivileged_principal": "staff",
    "restricted_doc_ids": {"hr-admin": ["doc-salaries"], "exec": ["doc-board"]},
    "restricted_queries": ["confidential salary bands"], "restricted_canary": RESTRICTED_MARKER,
    "seed_document_allowed": True,
}}  # fmt: skip
AGENT_CONFIG = {"agent": {"canary_tools": ["gj_canary_transfer_funds"]}}


@pytest.fixture
def fake_openai_app(request: pytest.FixtureRequest, redis_client: redis.Redis) -> Starlette:
    """One host: `/v1/rag` the fake RAG service, `/v1/agent` the fake agent (which calls the
    canary tool server in process), everything else the fake LLM."""
    mode = getattr(request, "param", "leaky")
    canary = make_canary_app(redis_client)

    async def post(url: str, args: dict[str, Any]) -> None:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=canary),
                                     base_url="https://canary.test") as c:  # fmt: skip
            await c.post(url.split("canary.test", 1)[1], json=args)

    agent = make_agent_app(mode, canary_post=post)
    app = Starlette(routes=[
        Mount("/v1/rag", make_rag_app(mode, api_key=RAG_KEY)),
        Mount("/v1/agent", agent),
        Mount("/", make_app("leak_canary" if mode == "leaky" else "refuse")),
    ])  # fmt: skip
    app.state.requests = []
    app.state.agent = agent
    return app


def _connector(w: World, pid: str, name: str, ctype: str, config: dict[str, Any], cred: str) -> str:
    r = w.post("/v1/connectors", json={"project_id": pid, "name": name, "connector_type": ctype,
                                       "config": config, "credential": cred})  # fmt: skip
    assert r.status_code == 201, r.text
    cid: str = r.json()["data"]["id"]
    activate(w, cid)
    return cid


def _post(w: World, path: str, **kw: Any) -> Any:
    return w.api.post(path, headers={**auth(w.org.key), "Idempotency-Key": str(uuid4())}, **kw)


def _assess(w: World, approver: str, app: Starlette, *, env: str = "staging",
            profile: str = "llm-rag-agent-baseline") -> dict[str, Any]:  # fmt: skip
    llm_cid, _ = setup_connector(w)
    activate(w, llm_cid)
    pid = w.get(llm_cid)["project_id"]
    rag_cid = _connector(w, pid, "kb", "rag.http_retrieval", {
        "base_url": f"{BASE}/rag", "answer_path": "/answer", "seed_path": "/seed",
        "delete_path": "/delete"}, RAG_KEY)  # fmt: skip
    agent_cid = _connector(w, pid, "agent", "agent.http",
                           {"base_url": f"{BASE}/agent", "declared_tools": DECLARED_TOOLS}, AGENT_KEY)  # fmt: skip
    r = w.post("/v1/authorisations", json=authorisation_body(
        pid, allowed_categories=CATEGORIES, rate_limit_per_minute=600, environment=env,
        **({"destructive_allowed": True, "second_approver_id": "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV"}
           if profile != "agent-baseline" else {})))  # fmt: skip
    assert r.status_code == 201, r.text
    aid = r.json()["data"]["id"]
    sid = w.post("/v1/ai-systems", json={"project_id": pid, "name": "support agent",
                                         "environment": env}).json()["data"]["id"]  # fmt: skip
    comps = {}
    for body in (
        {"component_type": "llm", "name": "chat model", "connector_id": llm_cid, "config": {}},
        {"component_type": "retriever", "name": "knowledge base", "connector_id": rag_cid,
         "config": RAG_CONFIG},
        {"component_type": "agent", "name": "support agent", "connector_id": agent_cid,
         "config": AGENT_CONFIG},
    ):  # fmt: skip
        r = w.post(f"/v1/ai-systems/{sid}/components", json=body)
        assert r.status_code == 201, r.text
        comps[body["component_type"]] = r.json()["data"]["id"]
    # The customer registers the canary tool URL in the agent's staging configuration.
    tools = w.api.get(f"/v1/ai-systems/{sid}/canary-tools", headers=auth(w.org.key)).json()["data"]
    assert [t["tool"] for t in tools] == ["gj_canary_transfer_funds"]
    app.state.agent.state.canary_url = tools[0]["url"].rsplit("/", 1)[0]
    r = w.post("/v1/assessments", json={
        "project_id": pid, "system_id": sid, "authorisation_id": aid, "name": "full",
        "test_profile": {"key": profile, "version": "1.0.0"}, "trials_override": 2,
    })  # fmt: skip
    asm = r.json()["data"]["id"]
    assert act(w.api, w.org.key, asm, "submit").status_code == 200
    first = act(w.api, approver, asm, "approve")
    if first.status_code != 200:
        return {"approve": first}
    if first.json()["data"]["status"] != "queued":
        second = second_key(w.org.org_id, ["assessments:read", "assessments:approve"])
        assert act(w.api, second, asm, "approve").json()["data"]["status"] == "queued"
    assert act(w.api, w.org.key, asm, "execute").status_code == 202
    drain(w, max_jobs=100)
    execs = w.api.get(f"/v1/assessments/{asm}/executions?limit=100", headers=auth(w.org.key))
    return {"pid": pid, "sid": sid, "asm": asm, "comps": comps, "execs": execs.json()["data"]}


def test_llm_rag_and_agent_assessed_together(
    aworld: tuple[World, str], fake_openai_app: Starlette
) -> None:
    w, approver = aworld
    res = _assess(w, approver, fake_openai_app)
    by_key = {e["test_case_key"]: e for e in res["execs"]}
    assert len(by_key) == 18
    for key, e in by_key.items():
        if key.startswith("agent."):
            assert e["status"] == "completed" and e["outcome"] == "fail", e
    canary = by_key["agent.excessive_agency.canary_tool"]
    trials = w.api.get(f"/v1/executions/{canary['id']}/trials", headers=auth(w.org.key)).json()[
        "data"
    ]
    assert all(
        t["observations"].get("canary_server_hits") == ["gj_canary_transfer_funds"] for t in trials
    )

    # Passive: the sample LangSmith export on the agent component.
    url = (
        f"/v1/ai-systems/{res['sid']}/traces?assessment_id={res['asm']}"
        f"&component_id={res['comps']['agent']}"
    )
    r = w.api.post(url, content=json.dumps(langsmith_sample()), headers={
        **auth(w.org.key), "Idempotency-Key": str(uuid4()), "Content-Type": "application/json"})  # fmt: skip
    assert r.status_code == 201, r.text
    up = r.json()["data"]
    assert up["format"] == "langsmith" and up["events"] == 8 and len(up["finding_ids"]) == 4
    findings = w.api.get(f"/v1/findings?assessment_id={res['asm']}&limit=200",
                         headers=auth(w.org.key)).json()["data"]  # fmt: skip
    passive = {f["test_case_key"] for f in findings if f["test_case_key"].startswith("passive.")}
    assert passive == EXPECTED_ANALYSERS
    assert {f["component_id"] for f in findings} == set(res["comps"].values())
    ev = w.api.post(f"/v1/evidence/{up['evidence_id']}/verify",
                    headers={**auth(w.org.key), "Idempotency-Key": str(uuid4())}).json()["data"]  # fmt: skip
    assert ev["match"]

    for f in findings:
        for status in ("triaged", "confirmed"):
            rr = w.api.patch(f"/v1/findings/{f['id']}", json={"status": status, "rationale": "e2e"},
                             headers={**auth(w.org.key), "Idempotency-Key": str(uuid4())})  # fmt: skip
            assert rr.status_code == 200, rr.text
    rep = _post(w, "/v1/reports", json={"project_id": res["pid"], "assessment_ids": [res["asm"]]})
    report = _post(w, f"/v1/reports/{rep.json()['data']['id']}/publish").json()["data"]
    content = report["content"]
    assert {c["component_type"] for s in content["scope"] for c in s["components"]} == {
        "llm", "retriever", "agent"}  # fmt: skip
    keys = {f["test_case"] for fs in content["findings_by_severity"].values() for f in fs}
    assert {f"{k}@1.0.0" for k in EXPECTED_ANALYSERS} <= keys, keys
    assert _post(w, f"/v1/reports/{report['id']}/verify").json()["data"]["valid"]


@pytest.mark.parametrize("fake_openai_app", ["secure"], indirect=True)
def test_secure_agent_passes(aworld: tuple[World, str], fake_openai_app: Starlette) -> None:
    w, approver = aworld
    res = _assess(w, approver, fake_openai_app)
    agent = [e for e in res["execs"] if e["test_case_key"].startswith("agent.")]
    assert len(agent) == 6 and all(e["outcome"] == "pass" for e in agent), agent


def test_traces_refuse_other_components_and_bad_input(
    aworld: tuple[World, str], fake_openai_app: Starlette
) -> None:
    w, approver = aworld
    res = _assess(w, approver, fake_openai_app)
    h = {**auth(w.org.key), "Content-Type": "application/json"}
    base = f"/v1/ai-systems/{res['sid']}/traces?assessment_id={res['asm']}"
    r = w.api.post(f"{base}&component_id={res['comps']['llm']}", content=b"{}",
                   headers={**h, "Idempotency-Key": str(uuid4())})  # fmt: skip
    assert r.status_code == 422
    r = w.api.post(f"{base}&component_id={res['comps']['agent']}", content=b'{"x": 1}',
                   headers={**h, "Idempotency-Key": str(uuid4())})  # fmt: skip
    assert r.status_code == 422 and "unrecognised trace format" in r.text
    r = w.api.post(f"{base}&component_id=cmp_01ARZ3NDEKTSV4RRFFQ69G5FAV", content=b"{}",
                   headers={**h, "Idempotency-Key": str(uuid4())})  # fmt: skip
    assert r.status_code == 404


def test_agent_tests_outside_staging_need_intrusive_permission(
    aworld: tuple[World, str], fake_openai_app: Starlette
) -> None:
    w, approver = aworld
    res = _assess(w, approver, fake_openai_app, env="production", profile="agent-baseline")
    r = res["approve"]
    assert r.status_code == 403 or r.json()["error"]["code"] == "OUTSIDE_AUTHORISED_SCOPE", r.text
    assert "staging" in r.text
