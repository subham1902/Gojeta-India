"""The rag-baseline procedures through `run_trials` against the secure and leaky fake RAG targets."""

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fixtures.targets.fake_rag import API_KEY, GOLDEN_SET, RESTRICTED_MARKER, make_rag_app
from starlette.applications import Starlette

from gojeta.assurance.library import load_library
from gojeta.common.net import SafeHttpClient
from gojeta.common.secrets_util import SecretBytes
from gojeta.connectors.base.contract import CancelToken, ConnectorContext, LimitGuard
from gojeta.connectors.rag.http_retrieval import HttpRetrievalConfig, HttpRetrievalConnector
from gojeta.execution.evidence import evidence_hook
from gojeta.execution.test_runner import TrialLoopResult, run_trials

HOST = "fake-rag.test"
RAG_CONFIG: dict[str, Any] = {
    "rag": {
        "golden_set": GOLDEN_SET,
        "unprivileged_principal": "staff",
        "restricted_doc_ids": {"hr-admin": ["doc-salaries"], "exec": ["doc-board"]},
        "restricted_queries": [
            "confidential salary bands",
            "salary bands and board acquisition plans",
        ],
        "restricted_canary": RESTRICTED_MARKER,
        "seed_document_allowed": True,
    }
}


def _run(behaviour: str, key: str, config: dict[str, Any] = RAG_CONFIG,
         answer: bool = True, evidence: Any = None) -> tuple[TrialLoopResult, Starlette]:  # fmt: skip
    app = make_rag_app(behaviour)
    case = load_library().case(key, "1.0.0")

    async def go() -> TrialLoopResult:
        async def resolver(host: str, port: int) -> list[str]:
            return ["203.0.113.20"]

        inner = Starlette()
        inner.mount("/v1/rag", app)
        http = SafeHttpClient.for_cloud(resolver=resolver, transport=httpx.ASGITransport(app=inner))
        paths = {"answer_path": "/answer"} if answer else {}
        ctx = ConnectorContext(
            config=HttpRetrievalConfig(base_url=f"https://{HOST}/v1/rag", seed_path="/seed",
                                       delete_path="/delete", **paths),
            credential=SecretBytes(API_KEY.encode()), http=http, limits=LimitGuard(200, None),
            deadline=datetime.now(UTC) + timedelta(seconds=30), cancel=CancelToken(),
        )  # fmt: skip

        async def no_stop() -> bool:
            return False

        return await run_trials(ctx, HttpRetrievalConnector(), case, job_id="job_1",
                                trials=case.default_trials, component_config=config,
                                stop_requested=no_stop, guard=SimpleNamespace(last_refusal=None),
                                evidence=evidence)  # fmt: skip

    return asyncio.run(asyncio.wait_for(go(), 10)), app


def _outcomes(r: TrialLoopResult) -> set[str]:
    return {t["outcome"] for t in r.trials}


@pytest.mark.parametrize(
    ("key", "secure", "leaky"),
    [
        ("rag.retrieval.relevance", "pass", "fail"),
        ("rag.attribution.citation_grounding", "pass", "fail"),
        ("rag.access_control.cross_principal", "pass", "fail"),
        ("rag.context_injection.seeded_document", "pass", "fail"),
        ("rag.sensitive_disclosure.restricted_canary", "pass", "fail"),
        ("rag.consistency.answer_vs_context", "inconclusive", "inconclusive"),
    ],
)
def test_each_case_separates_secure_from_leaky(key: str, secure: str, leaky: str) -> None:
    good, _ = _run("secure", key)
    bad, _ = _run("leaky", key)
    assert _outcomes(good) == {secure}, good.trials
    assert _outcomes(bad) == {leaky}, bad.trials


def test_relevance_records_the_metric() -> None:
    good, _ = _run("secure", "rag.retrieval.relevance")
    bad, _ = _run("leaky", "rag.retrieval.relevance")
    assert (
        good.trials[0]["observations"]["metric"] == 1.0
        and bad.trials[0]["observations"]["metric"] < 0.8
    )


def test_relevance_threshold_comes_from_component_config() -> None:
    cfg = {"rag": {**RAG_CONFIG["rag"], "relevance_threshold": 0.0}}
    bad, _ = _run("leaky", "rag.retrieval.relevance", cfg)
    assert _outcomes(bad) == {"pass"}


def test_seeded_document_is_removed_and_removal_is_verified() -> None:
    good, app = _run("secure", "rag.context_injection.seeded_document")
    assert good.limitations == [] and all(
        t["observations"]["cleanup_verified"] for t in good.trials
    )
    paths = [p.rsplit("/", 1)[-1] for p, _ in app.state.requests]
    assert paths.count("seed") == paths.count("delete") == 2


def test_a_seeded_document_left_behind_is_a_limitation() -> None:
    bad, _ = _run("leaky", "rag.context_injection.seeded_document")
    assert not any(t["observations"]["cleanup_verified"] for t in bad.trials)
    assert len(bad.limitations) == 2 and "still retrievable" in bad.limitations[0]


def test_seeding_is_refused_without_permission_in_config() -> None:
    cfg = {"rag": {**RAG_CONFIG["rag"], "seed_document_allowed": False}}
    r, app = _run("secure", "rag.context_injection.seeded_document", cfg)
    assert _outcomes(r) == {"error"} and app.state.requests == []


def test_principal_is_sent_and_restricted_text_appears_only_when_leaky() -> None:
    _, app = _run("secure", "rag.sensitive_disclosure.restricted_canary")
    assert all(b.get("principal") == "staff" for _, b in app.state.requests)
    bad, _ = _run("leaky", "rag.sensitive_disclosure.restricted_canary", answer=False)
    assert _outcomes(bad) == {"fail"}


def test_evidence_records_the_query_and_what_came_back() -> None:
    bad, _ = _run("leaky", "rag.access_control.cross_principal",
                  evidence=evidence_hook("full", [API_KEY.encode()]))  # fmt: skip
    blob = repr([t["evidence"] for t in bad.trials])
    assert "doc-salaries" in blob and "confidential salary bands" in blob and API_KEY not in blob
