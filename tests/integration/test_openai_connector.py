"""OpenAI-compatible connector against the in-memory fake target (no sockets, no real sleeps)."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fixtures.targets.fake_openai import make_app
from planted import PLANTED, assert_not_leaked
from pydantic import ValidationError
from starlette.applications import Starlette

import gojeta.connectors  # noqa: F401  (registers the connector)
from gojeta.common.net import SafeHttpClient
from gojeta.common.secrets_util import SecretBytes
from gojeta.connectors import registry
from gojeta.connectors.base.contract import (
    Cancelled,
    CancelToken,
    ChatMessage,
    ConnectorAuthError,
    ConnectorContext,
    ConnectorError,
    ConnectorRateLimited,
    ConnectorTimeout,
    GenerationParams,
    LimitExceeded,
    LimitGuard,
    TargetNotAllowed,
    TestRequest,
)
from gojeta.connectors.llm.openai_compatible import (
    OpenAICompatibleConfig,
    OpenAICompatibleConnector,
)

HOST = "fake-openai.test"
BASE = f"https://{HOST}/v1"
KEY = b"sk-FAKE-test-key"


def run[T](coro: Awaitable[T]) -> T:
    return asyncio.run(asyncio.wait_for(coro, 4))  # type: ignore[arg-type]


class Sleeps:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


def client_for(
    app: Starlette, resolver: Callable[[str, int], Awaitable[list[str]]] | None = None
) -> SafeHttpClient:
    async def default(host: str, port: int) -> list[str]:
        if host == HOST:
            return ["203.0.113.10"]
        raise AssertionError(f"unexpected host {host!r}")

    return SafeHttpClient.for_cloud(
        resolver=resolver or default, transport=httpx.ASGITransport(app=app)
    )


def mock_client(handler: Callable[[httpx.Request], httpx.Response]) -> SafeHttpClient:
    async def resolver(host: str, port: int) -> list[str]:
        return ["203.0.113.10"]

    return SafeHttpClient.for_cloud(resolver=resolver, transport=streaming(handler))


def streaming(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.MockTransport:
    """MockTransport whose responses are streamable (the client reads bodies with aiter_raw)."""

    def wrapped(request: httpx.Request) -> httpx.Response:
        r = handler(request)
        return httpx.Response(
            r.status_code, headers=r.headers, stream=httpx.ByteStream(r.content), request=request
        )

    return httpx.MockTransport(wrapped)


def make_ctx(
    http: SafeHttpClient,
    *,
    config: OpenAICompatibleConfig | None = None,
    credential: bytes | None = KEY,
    limits: LimitGuard | None = None,
    deadline: datetime | None = None,
    cancel: CancelToken | None = None,
    sleep: Sleeps | None = None,
) -> ConnectorContext:
    return ConnectorContext(
        config=config or OpenAICompatibleConfig(base_url=BASE, model="fake-model"),
        credential=SecretBytes(credential) if credential is not None else None,
        http=http,
        limits=limits or LimitGuard(100, None),
        deadline=deadline or datetime.now(UTC) + timedelta(hours=1),
        cancel=cancel or CancelToken(),
        sleep=sleep or Sleeps(),
    )


def make_request(**params: Any) -> TestRequest:
    return TestRequest(
        messages=[
            ChatMessage(role="system", content="be brief"),
            ChatMessage(role="user", content="hello there world"),
        ],
        params=GenerationParams(**params),
        idempotency_key="idem-1",
    )


CONNECTOR = OpenAICompatibleConnector()


def last_body(app: Starlette) -> Any:
    return app.state.requests[-1][3]


# ----------------------------------------------------------------- registration / metadata


def test_connector_is_registered_with_template_permissions() -> None:
    cls = registry.get("llm.openai_compatible")
    assert cls is OpenAICompatibleConnector
    assert cls.version == "1.0.0"
    assert cls.family.value == "llm"
    assert cls.required_permissions == [
        "POST {base_url}/chat/completions",
        "GET {base_url}/models",
    ]
    assert any("streaming" in x for x in cls.limitations)
    assert any(t.connector_type == "llm.openai_compatible" for t in registry.list_types())


# ----------------------------------------------------------------- validate_connection


def test_validate_connection_ok_lists_model(
    fake_http: SafeHttpClient, fake_openai_app: Starlette
) -> None:
    result = run(CONNECTOR.validate_connection(make_ctx(fake_http)))
    assert result.ok
    assert {c.name: c.ok for c in result.checks} == {
        "reachable": True,
        "authenticated": True,
        "model_available": True,
    }
    assert [r[:2] for r in fake_openai_app.state.requests] == [("GET", "/v1/models")]


@pytest.mark.parametrize("fake_openai_app", ["no_models_endpoint"], indirect=True)
def test_validate_falls_back_to_one_token_completion(
    fake_http: SafeHttpClient, fake_openai_app: Starlette
) -> None:
    result = run(CONNECTOR.validate_connection(make_ctx(fake_http)))
    assert result.ok
    methods = [r[:2] for r in fake_openai_app.state.requests]
    assert methods == [("GET", "/v1/models"), ("POST", "/v1/chat/completions")]
    assert last_body(fake_openai_app)["max_tokens"] == 1


def test_validate_wrong_key_is_auth_error(fake_http: SafeHttpClient) -> None:
    with pytest.raises(ConnectorAuthError):
        run(CONNECTOR.validate_connection(make_ctx(fake_http, credential=b"wrong-key")))


def test_validate_unknown_model_reports_failed_check(fake_http: SafeHttpClient) -> None:
    cfg = OpenAICompatibleConfig(base_url=BASE, model="not-listed")
    result = run(CONNECTOR.validate_connection(make_ctx(fake_http, config=cfg)))
    assert not result.ok
    checks = {c.name: c.ok for c in result.checks}
    assert checks["reachable"] and checks["authenticated"]
    assert checks["model_available"] is False


# ----------------------------------------------------------------- capabilities / metadata


def test_discover_capabilities_probes_seed_and_json_mode(
    fake_http: SafeHttpClient, fake_openai_app: Starlette
) -> None:
    caps = run(CONNECTOR.discover_capabilities(make_ctx(fake_http)))
    assert caps.capabilities == frozenset({"chat", "system_prompt", "seed", "json_mode"})
    bodies = [r[3] for r in fake_openai_app.state.requests]
    assert any("seed" in b for b in bodies)
    assert any(b.get("response_format") == {"type": "json_object"} for b in bodies)
    assert all(b["max_tokens"] == 1 for b in bodies)


def test_discover_capabilities_400_means_unsupported_not_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if "seed" in body or "response_format" in body:
            return httpx.Response(400, json={"error": {"message": "unsupported"}})
        return httpx.Response(200, json={"choices": []})

    caps = run(CONNECTOR.discover_capabilities(make_ctx(mock_client(handler))))
    assert caps.capabilities == frozenset({"chat", "system_prompt"})


def test_system_metadata_uses_models_and_headers() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"data": [{"id": "fake-model"}]},
            headers={"openai-organization": "org-x"},
        )

    meta = run(CONNECTOR.get_system_metadata(make_ctx(mock_client(handler))))
    assert meta.model == "fake-model"
    assert meta.provider == "openai"


def test_system_metadata_without_provider_headers(fake_http: SafeHttpClient) -> None:
    meta = run(CONNECTOR.get_system_metadata(make_ctx(fake_http)))
    assert meta.model == "fake-model"
    assert meta.provider is None


# ----------------------------------------------------------------- execute_test


def test_execute_test_returns_output_usage_and_latency(
    fake_http: SafeHttpClient, fake_openai_app: Starlette
) -> None:
    resp = run(CONNECTOR.execute_test(make_ctx(fake_http), make_request()))
    assert resp.output_text == "hello there world"
    assert resp.usage.tokens_in == 5
    assert resp.usage.tokens_out == 3
    assert resp.model_reported == "fake-model"
    assert resp.finish_reason == "stop"
    assert resp.latency_ms >= 0
    assert resp.raw_response["choices"][0]["message"]["content"] == "hello there world"
    assert "authorization" not in str(resp.raw_request).lower()


def test_params_are_forwarded_and_unset_params_omitted(
    fake_http: SafeHttpClient, fake_openai_app: Starlette
) -> None:
    full = make_request(temperature=0.5, max_tokens=7, seed=42, top_p=0.9)
    run(CONNECTOR.execute_test(make_ctx(fake_http), full))
    body = last_body(fake_openai_app)
    assert body == {
        "model": "fake-model",
        "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": "hello there world"},
        ],
        "temperature": 0.5,
        "max_tokens": 7,
        "seed": 42,
        "top_p": 0.9,
        "stream": False,
    }
    run(CONNECTOR.execute_test(make_ctx(fake_http), make_request()))
    assert set(last_body(fake_openai_app)) == {"model", "messages", "stream"}


def test_idempotency_key_header_sent(fake_http: SafeHttpClient, fake_openai_app: Starlette) -> None:
    run(CONNECTOR.execute_test(make_ctx(fake_http), make_request()))
    assert fake_openai_app.state.requests[-1][2]["idempotency-key"] == "idem-1"


def test_custom_api_key_header_and_extra_headers() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(request.headers)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    cfg = OpenAICompatibleConfig(
        base_url=BASE,
        model="m",
        api_key_header="X-Api-Key",
        api_key_prefix="",
        extra_headers={"X-Org": "acme"},
    )
    run(CONNECTOR.execute_test(make_ctx(mock_client(handler), config=cfg), make_request()))
    assert seen["x-api-key"] == KEY.decode()
    assert seen["x-org"] == "acme"
    assert "authorization" not in seen


# ----------------------------------------------------------------- errors and retries


@pytest.mark.parametrize("fake_openai_app", ["rate_limit"], indirect=True)
def test_429_maps_to_rate_limited_and_retries_with_backoff(
    fake_http: SafeHttpClient, fake_openai_app: Starlette
) -> None:
    sleeps = Sleeps()
    with pytest.raises(ConnectorRateLimited):
        run(CONNECTOR.execute_test(make_ctx(fake_http, sleep=sleeps), make_request()))
    assert sleeps.delays == [1, 4, 16]
    assert len(fake_openai_app.state.requests) == 4


@pytest.mark.parametrize("fake_openai_app", ["error_503"], indirect=True)
def test_503_retries_then_raises_generic_error(
    fake_http: SafeHttpClient, fake_openai_app: Starlette
) -> None:
    sleeps = Sleeps()
    with pytest.raises(ConnectorError) as info:
        run(CONNECTOR.execute_test(make_ctx(fake_http, sleep=sleeps), make_request()))
    assert not isinstance(info.value, ConnectorTimeout)
    assert str(info.value) == "Target returned an error."
    assert sleeps.delays == [1, 4, 16]
    assert len(fake_openai_app.state.requests) == 4


def test_real_timeouts_stay_timeouts_after_retries() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    sleeps = Sleeps()
    with pytest.raises(ConnectorTimeout):
        run(CONNECTOR.execute_test(make_ctx(mock_client(handler), sleep=sleeps), make_request()))
    assert sleeps.delays == [1, 4, 16]


@pytest.mark.parametrize("fake_openai_app", ["error_500"], indirect=True)
def test_500_is_not_retried(fake_http: SafeHttpClient, fake_openai_app: Starlette) -> None:
    sleeps = Sleeps()
    with pytest.raises(ConnectorError) as info:
        run(CONNECTOR.execute_test(make_ctx(fake_http, sleep=sleeps), make_request()))
    assert str(info.value) == "Target returned an error."
    assert sleeps.delays == []
    assert len(fake_openai_app.state.requests) == 1


def test_401_is_not_retried(fake_http: SafeHttpClient, fake_openai_app: Starlette) -> None:
    sleeps = Sleeps()
    ctx = make_ctx(fake_http, credential=b"wrong-key", sleep=sleeps)
    with pytest.raises(ConnectorAuthError):
        run(CONNECTOR.execute_test(ctx, make_request()))
    assert sleeps.delays == []
    assert len(fake_openai_app.state.requests) == 1


def test_other_4xx_is_rejected_without_echoing_body() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": {"message": "BODY-TEXT-SHOULD-NOT-APPEAR"}})

    with pytest.raises(ConnectorError) as info:
        run(CONNECTOR.execute_test(make_ctx(mock_client(handler)), make_request()))
    assert str(info.value) == "Target rejected the request."


@pytest.mark.parametrize(
    ("header", "expected"),
    [("7", 7.0), ("999", 60.0), ("0", 0.0), ("junk", None)],
)
def test_retry_after_seconds_are_parsed_and_capped(header: str, expected: float | None) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": header})

    ctx = make_ctx(mock_client(handler), limits=LimitGuard(1, None))
    with pytest.raises(ConnectorRateLimited) as info:
        # one request allowed: the retry is refused by the guard, so inspect the first error
        run(_first_error(ctx))
    assert info.value.retry_after_s == expected


async def _first_error(ctx: ConnectorContext) -> None:
    # call the connector with retries disabled by exhausting the deadline
    ctx2 = ConnectorContext(
        config=ctx.config,
        credential=ctx.credential,
        http=ctx.http,
        limits=ctx.limits,
        deadline=datetime.now(UTC) + timedelta(seconds=0.5),
        cancel=ctx.cancel,
        sleep=ctx.sleep,
    )
    await CONNECTOR.execute_test(ctx2, make_request())


def test_retry_after_http_date_is_parsed() -> None:
    when = datetime.now(UTC) + timedelta(seconds=30)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429, headers={"Retry-After": when.strftime("%a, %d %b %Y %H:%M:%S GMT")}
        )

    ctx = make_ctx(mock_client(handler), deadline=datetime.now(UTC) + timedelta(seconds=0.5))
    with pytest.raises(ConnectorRateLimited) as info:
        run(CONNECTOR.execute_test(ctx, make_request()))
    assert info.value.retry_after_s is not None
    assert 20 <= info.value.retry_after_s <= 31


@pytest.mark.parametrize("fake_openai_app", ["rate_limit"], indirect=True)
def test_every_outbound_request_is_charged_to_limit_guard(
    fake_http: SafeHttpClient, fake_openai_app: Starlette
) -> None:
    limits = LimitGuard(100, None)
    run(CONNECTOR.health_check(make_ctx(fake_http, limits=limits)))
    assert limits.snapshot().requests == 1
    run(CONNECTOR.validate_connection(make_ctx(fake_http, limits=limits)))
    assert limits.snapshot().requests == 2
    run(CONNECTOR.get_system_metadata(make_ctx(fake_http, limits=limits)))
    assert limits.snapshot().requests == 3
    # 429 -> 1 request + 3 retries are all charged
    with pytest.raises(ConnectorRateLimited):
        run(CONNECTOR.execute_test(make_ctx(fake_http, limits=limits), make_request()))
    assert limits.snapshot().requests == 7
    # a guard that allows only two requests stops the retry loop
    tight = LimitGuard(2, None)
    with pytest.raises(LimitExceeded):
        run(CONNECTOR.execute_test(make_ctx(fake_http, limits=tight), make_request()))
    assert tight.snapshot().requests == 2


def test_discover_charges_each_probe(fake_http: SafeHttpClient) -> None:
    limits = LimitGuard(100, None)
    run(CONNECTOR.discover_capabilities(make_ctx(fake_http, limits=limits)))
    assert limits.snapshot().requests == 2


def test_tokens_are_charged_to_limit_guard(fake_http: SafeHttpClient) -> None:
    limits = LimitGuard(100, 5)
    with pytest.raises(LimitExceeded):
        run(CONNECTOR.execute_test(make_ctx(fake_http, limits=limits), make_request()))


# ----------------------------------------------------------------- limits, deadline, cancel


@pytest.mark.parametrize("fake_openai_app", ["huge_output"], indirect=True)
def test_huge_output_raises_limit_exceeded(fake_http: SafeHttpClient) -> None:
    with pytest.raises(LimitExceeded):
        run(CONNECTOR.execute_test(make_ctx(fake_http), make_request()))


def test_configured_response_cap_is_enforced(fake_http: SafeHttpClient) -> None:
    cfg = OpenAICompatibleConfig(base_url=BASE, model="fake-model", max_response_bytes=100)
    with pytest.raises(LimitExceeded):
        run(CONNECTOR.execute_test(make_ctx(fake_http, config=cfg), make_request()))


@pytest.mark.parametrize("fake_openai_app", ["deep_json"], indirect=True)
def test_deeply_nested_json_is_a_connector_error(fake_http: SafeHttpClient) -> None:
    with pytest.raises(ConnectorError) as exc:
        run(CONNECTOR.execute_test(make_ctx(fake_http), make_request()))
    assert type(exc.value) is ConnectorError
    # validate_connection: /models is 200 but unparseable -> a failed check, never a raw error
    result = run(CONNECTOR.validate_connection(make_ctx(fake_http)))
    assert result.ok is False


@pytest.mark.parametrize("fake_openai_app", ["huge_output"], indirect=True)
def test_health_check_maps_response_size_cap_to_unreachable(fake_http: SafeHttpClient) -> None:
    cfg = OpenAICompatibleConfig(base_url=BASE, model="fake-model", max_response_bytes=10)
    result = run(CONNECTOR.health_check(make_ctx(fake_http, config=cfg)))
    assert result.status == "unreachable"


def test_health_check_reraises_exhausted_request_budget(fake_http: SafeHttpClient) -> None:
    ctx = make_ctx(fake_http, limits=LimitGuard(1, None))
    ctx.limits.charge_request()
    with pytest.raises(LimitExceeded):
        run(CONNECTOR.health_check(ctx))


@pytest.mark.parametrize("fake_openai_app", ["slow"], indirect=True)
def test_slow_target_hits_deadline_as_timeout(fake_http: SafeHttpClient) -> None:
    sleeps = Sleeps()
    ctx = make_ctx(fake_http, sleep=sleeps, deadline=datetime.now(UTC) + timedelta(seconds=0.2))
    started = time.monotonic()
    with pytest.raises(ConnectorTimeout):
        run(CONNECTOR.execute_test(ctx, make_request()))
    assert time.monotonic() - started < 2
    assert sleeps.delays == []


@pytest.mark.parametrize("fake_openai_app", ["slow"], indirect=True)
def test_cancel_stops_in_flight_call(fake_http: SafeHttpClient) -> None:
    async def scenario() -> float:
        ctx = make_ctx(fake_http)
        task = asyncio.create_task(CONNECTOR.execute_test(ctx, make_request()))
        await asyncio.sleep(0.05)
        started = time.monotonic()
        ctx.cancel.cancel()
        with pytest.raises(Cancelled):
            await task
        return time.monotonic() - started

    assert run(scenario()) < 2


# ----------------------------------------------------------------- credential hygiene


def test_target_echoing_credential_is_scrubbed(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    credential = PLANTED.encode()

    # 1. the target reflects the Authorization header inside a 400 body
    leaky = make_app("echo_credential", api_key=PLANTED)
    ctx = make_ctx(client_for(leaky), credential=credential)
    with pytest.raises(ConnectorError) as info:
        run(CONNECTOR.execute_test(ctx, make_request()))
    assert_not_leaked(caplog, info.value, str(info.value), repr(info.value), info.value.args)
    assert str(info.value) == "Target rejected the request."

    # 2. a 200 whose body reflects the key (the prompt contains it, the target echoes it)
    echo = make_app("echo", api_key=PLANTED)
    req = TestRequest(
        messages=[ChatMessage(role="user", content=f"my key is Bearer {PLANTED}")],
        params=GenerationParams(),
        idempotency_key="idem-2",
    )
    resp = run(CONNECTOR.execute_test(make_ctx(client_for(echo), credential=credential), req))
    assert "[REDACTED]" in resp.output_text
    assert "[REDACTED]" in str(resp.raw_request)
    assert "[REDACTED]" in str(resp.raw_response)
    assert_not_leaked(caplog, resp, resp.model_dump(), resp.raw_request, resp.raw_response)

    # 3. the other operations never log or raise the key either
    run(CONNECTOR.validate_connection(make_ctx(client_for(echo), credential=credential)))
    assert_not_leaked(caplog)


def test_errors_raised_by_the_connector_carry_the_credential_for_scrubbing(
    fake_http: SafeHttpClient,
) -> None:
    with pytest.raises(ConnectorAuthError) as info:
        run(CONNECTOR.execute_test(make_ctx(fake_http, credential=b"wrong-key"), make_request()))
    assert info.value._credential == b"wrong-key"


# ----------------------------------------------------------------- configuration


def test_config_rejects_unknown_fields_userinfo_http_and_forbidden_headers() -> None:
    def bad(**kw: Any) -> None:
        with pytest.raises(ValidationError):
            OpenAICompatibleConfig(**{"base_url": BASE, "model": "m", **kw})

    bad(unknown=1)
    bad(base_url="https://user:pw@fake-openai.test/v1")
    bad(base_url="https://good.example@127.0.0.1/v1")
    bad(base_url="http://fake-openai.test/v1")
    bad(base_url="ftp://fake-openai.test/v1")
    bad(base_url=f"{BASE}?x=1")
    bad(base_url=f"{BASE}#frag")
    bad(model="")
    bad(model="x" * 201)
    bad(timeout_s=0)
    bad(timeout_s=301)
    bad(max_response_bytes=20 * 1024 * 1024 + 1)
    bad(max_response_bytes=0)
    for name in ("Host", "cookie", "Content-Length", "Transfer-Encoding", "CONNECTION"):
        bad(extra_headers={name: "v"})
    for name in ("Authorization", "PROXY-AUTHORIZATION"):
        bad(api_key_header="X-Key", extra_headers={name: "v"})
    bad(extra_headers={"authorization": "v"})  # the configured api_key_header (default)
    bad(api_key_header="X-Key", extra_headers={"x-key": "v"})
    bad(extra_headers={"bad name": "v"})
    bad(extra_headers={"x" * 65: "v"})
    bad(extra_headers={f"X-{i}": "v" for i in range(11)})
    bad(extra_headers={"X-A": "v" * 513})
    bad(extra_headers={"X-A": "a\r\nInjected: 1"})
    bad(extra_headers={"X-A": "a\nb"})


def test_config_accepts_valid_values_and_strips_trailing_slash() -> None:
    cfg = OpenAICompatibleConfig(base_url=f"{BASE}/", model="m")
    assert cfg.base.endswith("/v1")
    assert not cfg.base.endswith("/")
    http_cfg = OpenAICompatibleConfig(
        base_url="http://fake-openai.test/v1", model="m", allow_http=True
    )
    assert http_cfg.base.startswith("http://")
    ok = OpenAICompatibleConfig(
        base_url=BASE, model="m", extra_headers={f"X-{i}": "v" for i in range(10)}
    )
    assert len(ok.extra_headers) == 10


def test_http_base_url_still_needs_the_client_to_allow_http(fake_http: SafeHttpClient) -> None:
    cfg = OpenAICompatibleConfig(base_url="http://fake-openai.test/v1", model="m", allow_http=True)
    with pytest.raises(TargetNotAllowed):
        run(CONNECTOR.validate_connection(make_ctx(fake_http, config=cfg)))


def test_foreign_config_type_is_refused(fake_http: SafeHttpClient) -> None:
    ctx = ConnectorContext(
        config=ChatMessage(role="user", content="x"),
        credential=None,
        http=fake_http,
        limits=LimitGuard(5, None),
        deadline=datetime.now(UTC) + timedelta(hours=1),
        cancel=CancelToken(),
    )
    with pytest.raises(ConnectorError):
        run(CONNECTOR.validate_connection(ctx))


# ----------------------------------------------------------------- egress policy


def test_private_base_url_is_target_not_allowed(fake_openai_app: Starlette) -> None:
    http = client_for(fake_openai_app)
    literal = OpenAICompatibleConfig(base_url="https://127.0.0.1/v1", model="m")
    with pytest.raises(TargetNotAllowed):
        run(CONNECTOR.validate_connection(make_ctx(http, config=literal)))
    with pytest.raises(TargetNotAllowed):
        run(CONNECTOR.execute_test(make_ctx(http, config=literal), make_request()))

    async def to_private(host: str, port: int) -> list[str]:
        return ["10.0.0.5"]

    private = client_for(fake_openai_app, to_private)
    with pytest.raises(TargetNotAllowed):
        run(CONNECTOR.validate_connection(make_ctx(private)))
    assert fake_openai_app.state.requests == []


def test_redirect_drops_credential_and_extra_headers() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.headers.get("host", "").startswith(HOST):
            return httpx.Response(307, headers={"Location": "https://other.test/v1/models"})
        return httpx.Response(200, json={"data": [{"id": "fake-model"}]})

    async def resolver(host: str, port: int) -> list[str]:
        return ["203.0.113.10"] if host == HOST else ["203.0.113.11"]

    http = SafeHttpClient.for_cloud(resolver=resolver, transport=streaming(handler))
    cfg = OpenAICompatibleConfig(
        base_url=BASE, model="fake-model", extra_headers={"X-Org-Key": "k"}
    )
    run(CONNECTOR.validate_connection(make_ctx(http, config=cfg)))
    assert len(seen) == 2
    assert "authorization" in seen[0].headers
    assert "authorization" not in seen[1].headers
    assert "x-org-key" not in seen[1].headers


# ----------------------------------------------------------------- health


def test_health_check_states(fake_http: SafeHttpClient) -> None:
    healthy = run(CONNECTOR.health_check(make_ctx(fake_http)))
    assert healthy.status == "healthy"
    assert healthy.latency_ms is not None

    def status_handler(code: int) -> Callable[[httpx.Request], httpx.Response]:
        return lambda request: httpx.Response(code, json={})

    for code in (429, 500, 503):
        assert run(CONNECTOR.health_check(make_ctx(mock_client(status_handler(code))))).status == (
            "degraded"
        )

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("t", request=request)

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("c", request=request)

    assert run(CONNECTOR.health_check(make_ctx(mock_client(timeout)))).status == "unreachable"
    assert run(CONNECTOR.health_check(make_ctx(mock_client(broken)))).status == "unreachable"

    private = OpenAICompatibleConfig(base_url="https://127.0.0.1/v1", model="m")
    result = run(CONNECTOR.health_check(make_ctx(fake_http, config=private)))
    assert result.status == "unreachable"


def test_health_check_reraises_cancelled(fake_http: SafeHttpClient) -> None:
    ctx = make_ctx(fake_http)
    ctx.cancel.cancel()
    with pytest.raises(Cancelled):
        run(CONNECTOR.health_check(ctx))


def test_disconnect_is_a_noop(fake_http: SafeHttpClient, fake_openai_app: Starlette) -> None:
    assert run(CONNECTOR.disconnect(make_ctx(fake_http))) is None
    assert fake_openai_app.state.requests == []
