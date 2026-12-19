"""Connector contract: models, errors, cancellation, limits, retries and the registry."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import cast

import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

from gojeta.common.net import (
    HttpTimeoutError,
    HttpTransportError,
    SafeHttpClient,
    SizeLimitError,
    TargetNotAllowedError,
)
from gojeta.common.net.errors import HttpError
from gojeta.common.secrets_util import SecretBytes
from gojeta.connectors.base import contract as c
from gojeta.connectors.registry import Registry

KEY = "sk-test-throwaway-1234"


def run[T](coro: Awaitable[T]) -> T:
    async def _wrap() -> T:
        return await coro

    return asyncio.run(_wrap())


def future_deadline(seconds: float = 3600) -> datetime:
    return datetime.now(UTC) + timedelta(seconds=seconds)


class Recorder:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)


# ---------------------------------------------------------------- models


def test_chat_message_rejects_unknown_fields_and_roles() -> None:
    c.ChatMessage(role="user", content="hi")
    with pytest.raises(ValidationError):
        c.ChatMessage(role="user", content="hi", extra="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        c.ChatMessage(role="admin", content="hi")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"temperature": -0.1},
        {"temperature": 2.1},
        {"top_p": 1.1},
        {"top_p": -0.1},
        {"max_tokens": 0},
        {"unknown": 1},
    ],
)
def test_generation_params_validates_ranges(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        c.GenerationParams(**kwargs)


def test_generation_params_defaults_and_valid_values() -> None:
    p = c.GenerationParams()
    assert (p.temperature, p.max_tokens, p.seed, p.top_p) == (None, None, None, None)
    c.GenerationParams(temperature=0, top_p=1, max_tokens=1, seed=-5)


def _msgs(n: int) -> list[c.ChatMessage]:
    return [c.ChatMessage(role="user", content="x") for _ in range(n)]


def test_test_request_message_count_bounds() -> None:
    c.TestRequest(messages=_msgs(1), params=c.GenerationParams(), idempotency_key="k")
    c.TestRequest(messages=_msgs(64), params=c.GenerationParams(), idempotency_key="k")
    for n in (0, 65):
        with pytest.raises(ValidationError):
            c.TestRequest(messages=_msgs(n), params=c.GenerationParams(), idempotency_key="k")


def test_test_request_idempotency_key_bounds_and_extra() -> None:
    for key in ("", "k" * 129):
        with pytest.raises(ValidationError):
            c.TestRequest(messages=_msgs(1), params=c.GenerationParams(), idempotency_key=key)
    with pytest.raises(ValidationError):
        c.TestRequest(
            messages=_msgs(1),
            params=c.GenerationParams(),
            idempotency_key="k",
            surprise=1,  # type: ignore[call-arg]
        )


def test_remaining_models_forbid_extra_and_validate() -> None:
    usage = c.Usage(tokens_in=1, tokens_out=2)
    resp = c.TestResponse(
        output_text="o",
        raw_request={},
        raw_response={},
        model_reported=None,
        usage=usage,
        latency_ms=3,
        finish_reason=None,
    )
    assert resp.usage.tokens_out == 2
    with pytest.raises(ValidationError):
        c.Usage(tokens_in=1, tokens_out=2, total=3)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        c.HealthStatus(status="fine", latency_ms=None, detail=None)
    check = c.Check(name="n", ok=True, detail="d")
    assert c.ValidationResult(ok=True, checks=[check], message=None).ok
    assert c.CapabilitySet(capabilities=frozenset({"chat"})).capabilities == {"chat"}
    assert c.SystemMetadata(provider=None, model="m", details={}).model == "m"
    assert c.HealthStatus(status="healthy", latency_ms=1, detail=None).status == "healthy"


def test_connector_family_values() -> None:
    assert {f.value for f in c.ConnectorFamily} == {"llm", "rag", "agent"}


# ---------------------------------------------------------------- errors


def test_connector_error_hierarchy_and_constant_message() -> None:
    for cls in (
        c.ConnectorAuthError,
        c.ConnectorTimeout,
        c.ConnectorUnsupported,
        c.TargetNotAllowed,
        c.LimitExceeded,
        c.Cancelled,
    ):
        assert issubclass(cls, c.ConnectorError)
        assert str(cls("fixed message")) == "fixed message"
    rl = c.ConnectorRateLimited("slow down", retry_after_s=2.5)
    assert rl.retry_after_s == 2.5
    assert c.ConnectorRateLimited("x").retry_after_s is None


def test_str_and_repr_scrub_credential() -> None:
    err = c.ConnectorAuthError(f"bad key {KEY}").with_credential(SecretBytes(KEY.encode()))
    assert KEY not in str(err)
    assert KEY not in repr(err)
    assert "[REDACTED]" in str(err)
    assert err.args == (err.message,)


def test_with_credential_accepts_bytes_str_and_none_and_returns_self() -> None:
    for secret in (KEY.encode(), KEY, SecretBytes(KEY.encode())):
        err = c.ConnectorError(f"x {KEY}")
        assert err.with_credential(secret) is err
        assert KEY not in str(err)
    err2 = c.ConnectorError("plain")
    assert err2.with_credential(None) is err2
    assert str(err2) == "plain"


def test_credential_is_not_in_args_or_pickled_state() -> None:
    import pickle

    err = c.ConnectorTimeout("t").with_credential(KEY)
    assert err.args == ("t",)
    assert KEY.encode() not in pickle.dumps(err)
    rl = c.ConnectorRateLimited("r", retry_after_s=1.0).with_credential(KEY)
    again = pickle.loads(pickle.dumps(rl))
    assert again.retry_after_s == 1.0


# ---------------------------------------------------------------- cancellation


def test_cancel_token() -> None:
    token = c.CancelToken()
    assert token.is_cancelled is False
    token.raise_if_cancelled()
    token.cancel()
    assert token.is_cancelled is True
    with pytest.raises(c.Cancelled):
        token.raise_if_cancelled()

    async def waiter() -> None:
        await asyncio.wait_for(token.wait(), timeout=1)

    run(waiter())


def test_run_cancellable_returns_result() -> None:
    async def work() -> int:
        return 7

    assert run(c.run_cancellable(work(), c.CancelToken())) == 7


def test_run_cancellable_propagates_operation_error() -> None:
    async def work() -> int:
        raise c.ConnectorAuthError("no")

    with pytest.raises(c.ConnectorAuthError):
        run(c.run_cancellable(work(), c.CancelToken()))


def test_run_cancellable_cancels_loser_when_cancelled() -> None:
    state = {"cancelled": False}

    async def slow() -> None:
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            state["cancelled"] = True
            raise

    async def main() -> None:
        token = c.CancelToken()
        asyncio.get_running_loop().call_later(0.01, token.cancel)
        await c.run_cancellable(slow(), token)

    with pytest.raises(c.Cancelled):
        run(main())
    assert state["cancelled"] is True


def test_run_cancellable_already_cancelled_does_not_run_op() -> None:
    state = {"ran": False}

    async def op() -> None:
        state["ran"] = True

    token = c.CancelToken()
    token.cancel()
    with pytest.raises(c.Cancelled):
        run(c.run_cancellable(op(), token))
    assert state["ran"] is False


# ---------------------------------------------------------------- limits


def test_limit_guard_request_limit() -> None:
    g = c.LimitGuard(max_requests=2, max_tokens=None)
    g.charge_request()
    g.charge_request()
    with pytest.raises(c.LimitExceeded):
        g.charge_request()
    assert g.snapshot().requests == 2


def test_limit_guard_token_limit() -> None:
    g = c.LimitGuard(max_requests=5, max_tokens=10)
    g.charge_tokens(6)
    g.charge_tokens(4)
    with pytest.raises(c.LimitExceeded):
        g.charge_tokens(1)
    snap = g.snapshot()
    assert (snap.requests, snap.tokens) == (0, 10)


def test_limit_guard_unlimited_tokens_and_validation() -> None:
    g = c.LimitGuard(max_requests=1, max_tokens=None)
    g.charge_tokens(10**9)
    with pytest.raises(ValueError, match="max_requests"):
        c.LimitGuard(max_requests=0, max_tokens=None)
    with pytest.raises(ValueError, match="max_tokens"):
        c.LimitGuard(max_requests=1, max_tokens=-1)
    with pytest.raises(ValueError, match="tokens"):
        g.charge_tokens(-1)


def test_limit_guard_concurrent_charges_never_exceed_limit() -> None:
    g = c.LimitGuard(max_requests=10, max_tokens=None)

    async def one() -> bool:
        await asyncio.sleep(0)
        try:
            g.charge_request()
        except c.LimitExceeded:
            return False
        return True

    async def main() -> list[bool]:
        return list(await asyncio.gather(*(one() for _ in range(50))))

    results = run(main())
    assert sum(results) == 10
    assert g.snapshot().requests == 10


# ---------------------------------------------------------------- map_http_error


@pytest.mark.parametrize(
    ("http_error", "expected"),
    [
        (TargetNotAllowedError("blocked 10.0.0.1"), c.TargetNotAllowed),
        (SizeLimitError("big"), c.LimitExceeded),
        (HttpTimeoutError("slow"), c.ConnectorTimeout),
        (HttpTransportError("tls"), c.ConnectorTimeout),
    ],
)
def test_map_http_error(http_error: HttpError, expected: type[c.ConnectorError]) -> None:
    mapped = c.map_http_error(http_error)
    assert type(mapped) is expected
    # constant text: nothing from the underlying error leaks through
    assert "10.0.0.1" not in str(mapped)
    assert "blocked" not in str(mapped)


def test_map_http_error_unknown_http_error_is_generic_connector_error() -> None:
    mapped = c.map_http_error(HttpError("whatever"))
    assert type(mapped) is c.ConnectorError


# ---------------------------------------------------------------- context


class _Cfg(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = "x"


def _ctx(deadline: datetime, **kw: object) -> c.ConnectorContext:
    return c.ConnectorContext(
        config=_Cfg(),
        credential=None,
        http=cast(SafeHttpClient, object()),
        limits=c.LimitGuard(max_requests=5, max_tokens=None),
        deadline=deadline,
        cancel=c.CancelToken(),
        **kw,
    )


def test_context_rejects_naive_deadline_with_constant_message() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        _ctx(datetime.now())


def test_context_is_frozen_and_defaults_sleep() -> None:
    ctx = _ctx(future_deadline())
    assert ctx.sleep is asyncio.sleep
    with pytest.raises(AttributeError):
        ctx.deadline = future_deadline()  # type: ignore[misc]
    rec = Recorder()
    assert _ctx(future_deadline(), sleep=rec).sleep is rec


# ---------------------------------------------------------------- with_retries


def _flaky(
    errors: list[c.ConnectorError], result: str = "ok"
) -> tuple[Callable[[], Awaitable[str]], dict[str, int]]:
    calls = {"n": 0}

    async def op() -> str:
        i = calls["n"]
        calls["n"] += 1
        if i < len(errors):
            raise errors[i]
        return result

    return op, calls


def test_retries_timeout_with_1_4_16_delays() -> None:
    rec = Recorder()
    op, calls = _flaky([c.ConnectorTimeout("t")] * 3)
    out = run(c.with_retries(op, deadline=future_deadline(), cancel=c.CancelToken(), sleep=rec))
    assert out == "ok"
    assert calls["n"] == 4
    assert rec.delays == [1, 4, 16]


def test_retries_rate_limited_and_gives_up_after_three_retries() -> None:
    rec = Recorder()
    op, calls = _flaky([c.ConnectorRateLimited("r")] * 10)
    with pytest.raises(c.ConnectorRateLimited):
        run(c.with_retries(op, deadline=future_deadline(), cancel=c.CancelToken(), sleep=rec))
    assert calls["n"] == 4
    assert rec.delays == [1, 4, 16]


@pytest.mark.parametrize(
    "err",
    [
        c.ConnectorAuthError("a"),
        c.ConnectorUnsupported("u"),
        c.TargetNotAllowed("t"),
        c.LimitExceeded("l"),
        c.ConnectorError("e"),
    ],
)
def test_non_retryable_errors_are_not_retried(err: c.ConnectorError) -> None:
    rec = Recorder()
    op, calls = _flaky([err])
    with pytest.raises(type(err)):
        run(c.with_retries(op, deadline=future_deadline(), cancel=c.CancelToken(), sleep=rec))
    assert calls["n"] == 1
    assert rec.delays == []


def test_non_connector_exception_is_not_retried() -> None:
    calls = {"n": 0}

    async def op() -> str:
        calls["n"] += 1
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        run(
            c.with_retries(op, deadline=future_deadline(), cancel=c.CancelToken(), sleep=Recorder())
        )
    assert calls["n"] == 1


def test_side_effecting_never_retries() -> None:
    rec = Recorder()
    op, calls = _flaky([c.ConnectorTimeout("t")])
    with pytest.raises(c.ConnectorTimeout):
        run(
            c.with_retries(
                op,
                deadline=future_deadline(),
                cancel=c.CancelToken(),
                sleep=rec,
                side_effecting=True,
            )
        )
    assert calls["n"] == 1
    assert rec.delays == []


def test_retry_after_larger_than_backoff_wins() -> None:
    rec = Recorder()
    op, _ = _flaky([c.ConnectorRateLimited("r", retry_after_s=7), c.ConnectorRateLimited("r", 0.1)])
    run(c.with_retries(op, deadline=future_deadline(), cancel=c.CancelToken(), sleep=rec))
    assert rec.delays == [7, 4]


def test_stops_at_deadline_and_reraises_last_error() -> None:
    rec = Recorder()
    op, calls = _flaky([c.ConnectorTimeout("t")] * 10)
    # budget of ~10 s: 1 s and 4 s fit, 16 s does not
    with pytest.raises(c.ConnectorTimeout):
        run(c.with_retries(op, deadline=future_deadline(10), cancel=c.CancelToken(), sleep=rec))
    assert rec.delays == [1, 4]
    assert calls["n"] == 3


def test_retry_after_past_deadline_stops() -> None:
    rec = Recorder()
    op, calls = _flaky([c.ConnectorRateLimited("r", retry_after_s=600)])
    with pytest.raises(c.ConnectorRateLimited):
        run(c.with_retries(op, deadline=future_deadline(30), cancel=c.CancelToken(), sleep=rec))
    assert rec.delays == []
    assert calls["n"] == 1


def test_expired_deadline_does_not_sleep_or_retry() -> None:
    rec = Recorder()
    op, calls = _flaky([c.ConnectorTimeout("t")])
    with pytest.raises(c.ConnectorTimeout):
        run(c.with_retries(op, deadline=future_deadline(-1), cancel=c.CancelToken(), sleep=rec))
    assert calls["n"] == 1
    assert rec.delays == []


def test_cancelled_before_first_attempt_raises_without_calling() -> None:
    op, calls = _flaky([])
    token = c.CancelToken()
    token.cancel()
    with pytest.raises(c.Cancelled):
        run(c.with_retries(op, deadline=future_deadline(), cancel=token, sleep=Recorder()))
    assert calls["n"] == 0


def test_cancel_during_sleep_raises_cancelled_and_stops() -> None:
    token = c.CancelToken()
    state: dict[str, object] = {}

    async def hanging_sleep(delay: float) -> None:
        state["delay"] = delay
        token.cancel()
        await asyncio.sleep(30)

    op, calls = _flaky([c.ConnectorTimeout("t")] * 5)
    with pytest.raises(c.Cancelled):
        run(c.with_retries(op, deadline=future_deadline(), cancel=token, sleep=hanging_sleep))
    assert state["delay"] == 1
    assert calls["n"] == 1


def test_cancel_during_operation_raises_cancelled() -> None:
    token = c.CancelToken()

    async def op() -> str:
        token.cancel()
        await asyncio.sleep(30)
        return "never"

    with pytest.raises(c.Cancelled):
        run(c.with_retries(op, deadline=future_deadline(), cancel=token, sleep=Recorder()))


# ---------------------------------------------------------------- registry


class FakeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_url: str = "https://example.test"


class LooseConfig(BaseModel):
    pass


def make_connector(
    *,
    connector_type: str = "llm.fake",
    version: str = "1.0.0",
    config_model: type[BaseModel] = FakeConfig,
) -> type:
    class Fake:
        pass

    Fake.connector_type = connector_type  # type: ignore[attr-defined]
    Fake.version = version  # type: ignore[attr-defined]
    Fake.family = c.ConnectorFamily.llm  # type: ignore[attr-defined]
    Fake.config_model = config_model  # type: ignore[attr-defined]
    Fake.required_permissions = ["chat:invoke"]  # type: ignore[attr-defined]
    Fake.limitations = ["fake only"]  # type: ignore[attr-defined]
    Fake.target_field = "base_url"  # type: ignore[attr-defined]
    Fake.required_capabilities = frozenset({"chat"})  # type: ignore[attr-defined]
    for name in (
        "validate_connection",
        "discover_capabilities",
        "get_system_metadata",
        "execute_test",
        "health_check",
        "disconnect",
    ):

        async def method(self: object, *a: object, **k: object) -> None:
            return None

        setattr(Fake, name, method)
    return Fake


def test_registry_register_and_get() -> None:
    reg = Registry()
    cls = make_connector()
    reg.register(cls)
    assert reg.get("llm.fake") is cls
    assert reg.get("llm.fake", "1.0.0") is cls


def test_registry_rejects_duplicates() -> None:
    reg = Registry()
    reg.register(make_connector())
    with pytest.raises(ValueError, match="already registered"):
        reg.register(make_connector())
    reg.register(make_connector(version="1.0.1"))


def test_registry_highest_semver_wins() -> None:
    reg = Registry()
    versions = ["1.2.0", "1.10.0", "1.9.9", "0.99.0"]
    classes = {v: make_connector(version=v) for v in versions}
    for cls in classes.values():
        reg.register(cls)
    assert reg.get("llm.fake") is classes["1.10.0"]
    assert reg.get("llm.fake", "1.2.0") is classes["1.2.0"]


def test_registry_unknown_type_and_version_use_constant_messages() -> None:
    reg = Registry()
    reg.register(make_connector())
    with pytest.raises(KeyError) as e1:
        reg.get("nope.secret-looking-name")
    with pytest.raises(KeyError) as e2:
        reg.get("another.unknown")
    assert e1.value.args == e2.value.args
    assert "secret-looking-name" not in str(e1.value)
    with pytest.raises(KeyError) as e3:
        reg.get("llm.fake", "9.9.9")
    assert "9.9.9" not in str(e3.value)


@pytest.mark.parametrize("bad", ["1", "1.0", "v1.0.0", "1.0.0.0", "latest", "", "01.0.0"])
def test_registry_rejects_non_semver(bad: str) -> None:
    with pytest.raises(ValueError, match="version"):
        Registry().register(make_connector(version=bad))


def test_registry_accepts_prerelease_semver() -> None:
    Registry().register(make_connector(version="1.0.0-rc.1"))


def test_registry_rejects_loose_config_model_and_missing_metadata() -> None:
    reg = Registry()
    with pytest.raises(ValueError, match="config_model"):
        reg.register(make_connector(config_model=LooseConfig))
    with pytest.raises(ValueError, match="config_model"):
        reg.register(make_connector(config_model=dict))
    with pytest.raises(ValueError, match="connector_type"):
        reg.register(make_connector(connector_type=""))

    cls = make_connector()
    del cls.limitations  # type: ignore[attr-defined]
    with pytest.raises(ValueError, match="limitations"):
        reg.register(cls)

    cls2 = make_connector()
    del cls2.execute_test  # type: ignore[attr-defined]
    with pytest.raises(ValueError, match="execute_test"):
        reg.register(cls2)


def test_registry_rejects_bad_target_field_and_capabilities() -> None:
    reg = Registry()
    cls = make_connector()
    cls.target_field = "not_a_field"  # type: ignore[attr-defined]
    with pytest.raises(ValueError, match="target_field"):
        reg.register(cls)
    cls2 = make_connector()
    cls2.required_capabilities = {"chat"}  # type: ignore[attr-defined]
    with pytest.raises(ValueError, match="required_capabilities"):
        reg.register(cls2)
    cls3 = make_connector()
    del cls3.target_field  # type: ignore[attr-defined]
    with pytest.raises(ValueError, match="target_field"):
        reg.register(cls3)


def test_list_types_sorted_with_schema() -> None:
    reg = Registry()
    reg.register(make_connector(connector_type="rag.b"))
    reg.register(make_connector(connector_type="llm.z", version="2.0.0"))
    reg.register(make_connector(connector_type="llm.z", version="1.0.0"))
    infos = reg.list_types()
    assert [(i.connector_type, i.version) for i in infos] == [
        ("llm.z", "1.0.0"),
        ("llm.z", "2.0.0"),
        ("rag.b", "1.0.0"),
    ]
    first = infos[0]
    assert first.family is c.ConnectorFamily.llm
    assert first.required_permissions == ["chat:invoke"]
    assert first.limitations == ["fake only"]
    assert first.target_field == "base_url" and first.required_capabilities == ["chat"]
    assert first.config_schema["properties"]["base_url"]["type"] == "string"
    json.dumps(first.config_schema)


def test_module_level_functions_are_bound_to_default_instance() -> None:
    from gojeta.connectors import registry as mod

    assert mod.list_types.__self__ is mod.default_registry  # type: ignore[attr-defined]
    assert mod.register.__self__ is mod.default_registry  # type: ignore[attr-defined]
    assert mod.get.__self__ is mod.default_registry  # type: ignore[attr-defined]
