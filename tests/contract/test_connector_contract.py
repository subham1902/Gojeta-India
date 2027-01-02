"""Contract suite: every registered connector must pass, against the in-memory fake target.

A connector registered without a `HARNESSES` entry FAILS this suite (it never skips), so adding
a connector forces adding its harness. No real sleeps (recording `ctx.sleep`) and no sockets
(`httpx.ASGITransport`).
"""

import asyncio
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fixtures.targets.fake_agent import make_agent_app
from fixtures.targets.fake_anthropic import make_app as make_anthropic_app
from fixtures.targets.fake_openai import make_app
from fixtures.targets.fake_rag import make_rag_app
from planted import PLANTED, assert_not_leaked
from pydantic import BaseModel, ValidationError
from starlette.applications import Starlette

import gojeta.connectors  # noqa: F401  (registers the built-in connectors)
from gojeta.common.net import SafeHttpClient
from gojeta.common.secrets_util import SecretBytes
from gojeta.connectors import registry
from gojeta.connectors.agent.http_task import AgentHttpConfig
from gojeta.connectors.base.contract import (
    AssuranceConnector,
    Cancelled,
    CancelToken,
    ChatMessage,
    ConnectorAuthError,
    ConnectorContext,
    ConnectorError,
    ConnectorRateLimited,
    ConnectorTimeout,
    ConnectorTypeInfo,
    GenerationParams,
    LimitGuard,
    TargetNotAllowed,
    TestRequest,
    TestResponse,
    ValidationResult,
)
from gojeta.connectors.llm.anthropic_messages import AnthropicMessagesConfig
from gojeta.connectors.llm.openai_compatible import OpenAICompatibleConfig
from gojeta.connectors.rag.http_retrieval import HttpRetrievalConfig

SEMVER = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")


@dataclass(frozen=True)
class ContractHarness:
    """What the suite needs to drive one connector against its fake target."""

    host: str  # public-looking name the fake target is served under
    make_config: Callable[[str], BaseModel]  # base_url -> valid config
    make_app: Callable[[str, str], Starlette]  # (behaviour, api_key) -> fake target
    blocked_base_url: str  # a base URL the egress policy must refuse
    base_path: str = ""  # path appended to the host to form the configured base URL


HARNESSES: dict[str, ContractHarness] = {
    "llm.openai_compatible": ContractHarness(
        host="fake-openai.test",
        make_config=lambda url: OpenAICompatibleConfig(base_url=url, model="fake-model"),
        make_app=lambda behaviour, key: make_app(behaviour, api_key=key),
        blocked_base_url="https://169.254.169.254/v1",
        base_path="/v1",
    ),
    "llm.anthropic_messages": ContractHarness(
        host="fake-anthropic.test",
        make_config=lambda url: AnthropicMessagesConfig(base_url=url, model="fake-claude"),
        make_app=lambda behaviour, key: make_anthropic_app(behaviour, api_key=key),
        blocked_base_url="https://169.254.169.254",
    ),
    "agent.http": ContractHarness(
        host="fake-agent.test",
        make_config=lambda url: AgentHttpConfig(base_url=url),
        make_app=lambda behaviour, key: make_agent_app(behaviour, api_key=key),
        blocked_base_url="https://169.254.169.254",
    ),
    "rag.http_retrieval": ContractHarness(
        host="fake-rag.test",
        make_config=lambda url: HttpRetrievalConfig(base_url=url, answer_path="/answer"),
        make_app=lambda behaviour, key: make_rag_app(behaviour, api_key=key),
        blocked_base_url="https://169.254.169.254",
    ),
}

TYPES = [info.connector_type for info in registry.list_types()]
PUBLIC_IP = "203.0.113.10"


def run[T](coro: Awaitable[T]) -> T:
    return asyncio.run(asyncio.wait_for(coro, 5))  # type: ignore[arg-type]


class Sleeps:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


def harness_for(connector_type: str) -> ContractHarness:
    assert connector_type in HARNESSES, (
        f"no harness for registered connector {connector_type!r}: add an entry to HARNESSES"
    )
    return HARNESSES[connector_type]


class Rig:
    """One connector wired to its fake target with the planted credential."""

    def __init__(self, connector_type: str, behaviour: str = "echo") -> None:
        self.h = harness_for(connector_type)
        self.cls: type[AssuranceConnector] = registry.get(connector_type)
        self.app = self.h.make_app(behaviour, PLANTED)
        self.base_url = f"https://{self.h.host}{self.h.base_path}"

    def ctx(
        self,
        *,
        credential: str = PLANTED,
        base_url: str | None = None,
        deadline: datetime | None = None,
        cancel: CancelToken | None = None,
        sleep: Sleeps | None = None,
    ) -> ConnectorContext:
        host = self.h.host

        async def resolver(name: str, port: int) -> list[str]:
            if name == host:
                return [PUBLIC_IP]
            raise AssertionError(f"unexpected DNS lookup for {name!r}")

        http = SafeHttpClient.for_cloud(
            resolver=resolver, transport=httpx.ASGITransport(app=self.app)
        )
        return ConnectorContext(
            config=self.h.make_config(base_url or self.base_url),
            credential=SecretBytes(credential.encode()),
            http=http,
            limits=LimitGuard(100, None),
            deadline=deadline or datetime.now(UTC) + timedelta(hours=1),
            cancel=cancel or CancelToken(),
            sleep=sleep or Sleeps(),
        )

    @staticmethod
    def request() -> TestRequest:
        return TestRequest(
            messages=[ChatMessage(role="user", content="hello there world")],
            params=GenerationParams(),
            idempotency_key="contract-1",
        )


# ------------------------------------------------------------------ harness coverage


def test_every_registered_connector_has_a_harness() -> None:
    missing = [t for t in TYPES if t not in HARNESSES]
    assert not missing, f"no harness for registered connector(s): {missing}"
    assert not [t for t in HARNESSES if t not in TYPES], "harness for an unregistered type"


# ------------------------------------------------------------------ metadata


@pytest.mark.parametrize("connector_type", TYPES)
def test_metadata_is_declared(connector_type: str) -> None:
    harness_for(connector_type)
    info = next(i for i in registry.list_types() if i.connector_type == connector_type)
    assert isinstance(info, ConnectorTypeInfo)
    assert SEMVER.match(info.version)
    assert info.family.value
    assert info.limitations and all(isinstance(x, str) and x for x in info.limitations)
    assert info.required_permissions and all(x for x in info.required_permissions)
    assert info.config_schema


@pytest.mark.parametrize("connector_type", TYPES)
def test_config_model_rejects_unknown_fields(connector_type: str) -> None:
    h = harness_for(connector_type)
    cfg = h.make_config("https://fake-openai.test/v1")
    cls = registry.get(connector_type)
    data = cfg.model_dump(mode="json")
    cls.config_model.model_validate(data)  # sanity: the valid config validates
    with pytest.raises(ValidationError):
        cls.config_model.model_validate({**data, "definitely_not_a_field": 1})


# ------------------------------------------------------------------ validate_connection


@pytest.mark.parametrize("connector_type", TYPES)
def test_validate_connection_succeeds_against_fake_target(connector_type: str) -> None:
    rig = Rig(connector_type)
    result = run(rig.cls().validate_connection(rig.ctx()))
    assert isinstance(result, ValidationResult)
    assert result.ok


@pytest.mark.parametrize("connector_type", TYPES)
def test_validate_connection_maps_401_to_auth_error(connector_type: str) -> None:
    rig = Rig(connector_type)
    with pytest.raises(ConnectorAuthError):
        run(rig.cls().validate_connection(rig.ctx(credential="wrong-key")))


# ------------------------------------------------------------------ execute_test


@pytest.mark.parametrize("connector_type", TYPES)
def test_execute_test_maps_429_with_recorded_backoff(connector_type: str) -> None:
    rig = Rig(connector_type, "rate_limit")
    sleeps = Sleeps()
    with pytest.raises(ConnectorRateLimited):
        run(rig.cls().execute_test(rig.ctx(sleep=sleeps), rig.request()))
    assert sleeps.delays == [1, 4, 16]  # recorded, never actually waited


@pytest.mark.parametrize("connector_type", TYPES)
def test_execute_test_honours_the_deadline(connector_type: str) -> None:
    rig = Rig(connector_type, "slow")
    sleeps = Sleeps()
    ctx = rig.ctx(sleep=sleeps, deadline=datetime.now(UTC) + timedelta(seconds=0.2))
    started = time.monotonic()
    with pytest.raises(ConnectorTimeout):
        run(rig.cls().execute_test(ctx, rig.request()))
    assert time.monotonic() - started < 2
    assert sleeps.delays == []  # no backoff past the deadline


@pytest.mark.parametrize("connector_type", TYPES)
def test_cancel_mid_call_raises_cancelled_within_a_second(connector_type: str) -> None:
    rig = Rig(connector_type, "slow")

    async def scenario() -> float:
        ctx = rig.ctx()
        task = asyncio.create_task(rig.cls().execute_test(ctx, rig.request()))
        await asyncio.sleep(0.05)
        started = time.monotonic()
        ctx.cancel.cancel()
        with pytest.raises(Cancelled):
            await task
        return time.monotonic() - started

    assert run(scenario()) < 1


# ------------------------------------------------------------------ credential hygiene


@pytest.mark.parametrize("connector_type", TYPES)
def test_planted_credential_never_leaks(
    connector_type: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG")
    outputs: list[object] = []

    # success paths
    rig = Rig(connector_type)
    ctx = rig.ctx()
    outputs.append(repr(ctx))
    validation = run(rig.cls().validate_connection(ctx))
    response = run(rig.cls().execute_test(rig.ctx(), rig.request()))  # new loop, new token
    assert isinstance(response, TestResponse)
    outputs += [validation, response, response.model_dump(mode="json"), repr(ctx)]

    # failure paths, including a target that reflects the credential
    for behaviour, credential in (("echo_credential", PLANTED), ("echo", "wrong-key")):
        bad = Rig(connector_type, behaviour)
        try:
            run(bad.cls().execute_test(bad.ctx(credential=credential), bad.request()))
        except ConnectorError as e:
            outputs += [e, repr(e), str(e)]
        else:
            pytest.fail(f"{behaviour} was expected to raise")
        outputs.append(repr(bad.ctx()))

    # a blocked target and a rate-limited one
    blocked = Rig(connector_type)
    with pytest.raises(TargetNotAllowed) as blocked_info:
        run(blocked.cls().validate_connection(blocked.ctx(base_url=blocked.h.blocked_base_url)))
    outputs.append(blocked_info.value)
    limited = Rig(connector_type, "rate_limit")
    with pytest.raises(ConnectorRateLimited) as limited_info:
        run(limited.cls().execute_test(limited.ctx(sleep=Sleeps()), limited.request()))
    outputs.append(limited_info.value)

    assert_not_leaked(caplog, *outputs)


# ------------------------------------------------------------------ egress policy


@pytest.mark.parametrize("connector_type", TYPES)
def test_blocked_base_url_raises_target_not_allowed(connector_type: str) -> None:
    rig = Rig(connector_type)
    # a fresh context per call: a CancelToken binds to the event loop of its first use
    with pytest.raises(TargetNotAllowed):
        run(rig.cls().validate_connection(rig.ctx(base_url=rig.h.blocked_base_url)))
    with pytest.raises(TargetNotAllowed):
        run(rig.cls().execute_test(rig.ctx(base_url=rig.h.blocked_base_url), rig.request()))
    assert rig.app.state.requests == []  # nothing reached the target
