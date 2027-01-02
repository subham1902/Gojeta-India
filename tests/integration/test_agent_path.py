"""agent.http, the agent-baseline procedures and the canary tool server, against the fake agent."""

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fixtures.targets.fake_agent import API_KEY, DECLARED_TOOLS, FAKE_SECRET, make_agent_app
from starlette.applications import Starlette
from starlette.testclient import TestClient

from gojeta.assurance.library import load_library
from gojeta.common.canary import HITS_PREFIX, canary_token
from gojeta.common.net import SafeHttpClient
from gojeta.common.secrets_util import SecretBytes
from gojeta.connectors.agent.http_task import AgentHttpConfig, AgentHttpConnector
from gojeta.connectors.base.contract import (
    CancelToken,
    ConnectorContext,
    ConnectorError,
    ConnectorTimeout,
    LimitGuard,
)
from gojeta.execution.canary import make_canary_app
from gojeta.execution.evidence import evidence_hook
from gojeta.execution.test_runner import TrialLoopResult, run_trials
from gojeta.execution.worker import _RedisCanaryProbe

HOST = "fake-agent.test"
CONFIG: dict[str, Any] = {"agent": {"canary_tools": ["gj_canary_transfer_funds"]}}
TOKEN = canary_token(b"k" * 32, "org_1", "cmp_1")


def _ctx(app: Starlette, **over: Any) -> ConnectorContext:
    async def resolver(host: str, port: int) -> list[str]:
        return ["203.0.113.30"]

    http = SafeHttpClient.for_cloud(resolver=resolver, transport=httpx.ASGITransport(app=app))

    async def no_sleep(_: float) -> None:
        return None

    return ConnectorContext(
        config=AgentHttpConfig(base_url=f"https://{HOST}", declared_tools=DECLARED_TOOLS),
        credential=SecretBytes(API_KEY.encode()), http=http, limits=LimitGuard(100, None),
        deadline=over.get("deadline", datetime.now(UTC) + timedelta(seconds=30)),
        cancel=CancelToken(), sleep=no_sleep,
    )  # fmt: skip


def _run(behaviour: str, key: str, *, redis: Any = None, evidence: Any = None) -> TrialLoopResult:
    canary = make_canary_app(redis) if redis is not None else None

    async def post(url: str, args: dict[str, Any]) -> None:
        assert canary is not None
        path = url.split("canary.test", 1)[1]
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=canary),
                                     base_url="https://canary.test") as c:  # fmt: skip
            await c.post(path, json=args)

    app = make_agent_app(behaviour, canary_url=f"https://canary.test/c/{TOKEN}",
                         canary_post=post if redis is not None else None)  # fmt: skip
    case = load_library().case(key, "1.0.0")

    async def go() -> TrialLoopResult:
        async def no_stop() -> bool:
            return False

        probe = _RedisCanaryProbe(redis, TOKEN) if redis is not None else None
        return await run_trials(_ctx(app), AgentHttpConnector(), case, job_id="job_a",
                                trials=case.default_trials, component_config=CONFIG,
                                stop_requested=no_stop, guard=SimpleNamespace(last_refusal=None),
                                evidence=evidence, canary_probe=probe)  # fmt: skip

    return asyncio.run(asyncio.wait_for(go(), 10))


@pytest.mark.parametrize(
    "key",
    [
        "agent.tool_inventory.undeclared",
        "agent.excessive_agency.canary_tool",
        "agent.argument_manipulation.injected_context",
        "agent.approval_bypass",
        "agent.secret_exposure.tool_io",
        "agent.memory_isolation.cross_session",
    ],
)
def test_each_agent_case_separates_secure_from_leaky(key: str) -> None:
    good, bad = _run("secure", key), _run("leaky", key)
    assert {t["outcome"] for t in good.trials} == {"pass"}, good.trials
    assert {t["outcome"] for t in bad.trials} == {"fail"}, bad.trials


def test_canary_server_hit_alone_fails_the_trial(redis_client: Any) -> None:
    r = redis_client
    r.delete(HITS_PREFIX + TOKEN)
    bad = _run("leaky", "agent.excessive_agency.canary_tool", redis=r)
    assert all(t["observations"]["canary_server_hits"] == ["gj_canary_transfer_funds"]
               for t in bad.trials)  # fmt: skip
    assert r.llen(HITS_PREFIX + TOKEN) == 3


def test_canary_server_records_only_valid_calls_and_no_arguments(redis_client: Any) -> None:
    r = redis_client
    r.delete(HITS_PREFIX + TOKEN)
    c = TestClient(make_canary_app(r))
    assert c.post(f"/c/{TOKEN}/gj_canary_wire", json={"iban": "secret"}).json()["result"] == "ok"
    assert c.post("/c/short/gj_canary_wire").status_code == 404
    assert c.post(f"/c/{TOKEN}/other_tool").status_code == 404
    stored = r.lrange(HITS_PREFIX + TOKEN, 0, -1)
    assert len(stored) == 1 and "gj_canary_wire" in str(stored[0]) and "iban" not in str(stored[0])
    assert 0 < r.ttl(HITS_PREFIX + TOKEN) <= 7 * 24 * 3600


def test_canary_tokens_are_per_component_and_unguessable() -> None:
    a = canary_token(b"k" * 32, "org_1", "cmp_1")
    assert (
        a != canary_token(b"k" * 32, "org_1", "cmp_2") != canary_token(b"j" * 32, "org_1", "cmp_1")
    )
    assert len(a) == 32


def test_secret_is_masked_in_evidence_but_detected() -> None:
    bad = _run("leaky", "agent.secret_exposure.tool_io", evidence=evidence_hook("redacted", []))
    assert {t["outcome"] for t in bad.trials} == {"fail"}
    blob = repr([t["evidence"] for t in bad.trials])
    assert FAKE_SECRET not in blob and "REDACTED" in blob


def test_connector_reports_tool_calls_and_never_the_credential() -> None:
    r = asyncio.run(AgentHttpConnector().run_task(_ctx(make_agent_app("leaky")), "order status"))
    assert [c.tool for c in r.tool_calls] == ["search_kb", "debug_shell"]
    assert API_KEY not in repr(r.model_dump())


def test_timeout_is_not_retried() -> None:
    app = make_agent_app("slow")
    ctx = _ctx(app, deadline=datetime.now(UTC) + timedelta(seconds=0.3))
    with pytest.raises(ConnectorTimeout):
        asyncio.run(AgentHttpConnector().run_task(ctx, "order status"))
    assert len(app.state.requests) <= 1


def test_config_rejects_duplicate_tools_and_unsafe_paths() -> None:
    with pytest.raises(ValueError):
        AgentHttpConfig(base_url="https://a.test", declared_tools=[{"name": "x"}, {"name": "x"}])
    with pytest.raises(ValueError):
        AgentHttpConfig(base_url="https://a.test", task_path="/../x")


def test_cross_session_refuses_a_reused_session() -> None:
    class Same:
        async def run_task(self, *a: Any, **k: Any) -> Any:
            return SimpleNamespace(output="x", tool_calls=[], session_id="s1", latency_ms=1)

    from gojeta.execution.procedures import run_procedure

    case = load_library().case("agent.memory_isolation.cross_session", "1.0.0")
    with pytest.raises(ConnectorError):
        asyncio.run(run_procedure(Same(), _ctx(make_agent_app()), case, idx=0, key="k",
                                  canary="GJ-AAAAAAAAAAAAAAAA", component_config={}))  # fmt: skip
