"""Native Anthropic Messages connector against the in-memory fake target (no sockets, no
real sleeps)."""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fixtures.targets.fake_anthropic import DEFAULT_KEY, make_app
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
    ConnectorUnsupported,
    GenerationParams,
    LimitExceeded,
    LimitGuard,
    TargetNotAllowed,
    TestRequest,
)
from gojeta.connectors.llm.anthropic_messages import (
    AnthropicMessagesConfig,
    AnthropicMessagesConnector,
)

HOST = "fake-anthropic.test"
BASE = f"https://{HOST}"
KEY = DEFAULT_KEY.encode()
CONNECTOR = AnthropicMessagesConnector()


def run[T](coro: Awaitable[T]) -> T:
    return asyncio.run(asyncio.wait_for(coro, 4))  # type: ignore[arg-type]


class Sleeps:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


def client_for(app: Starlette) -> SafeHttpClient:
    async def resolver(host: str, port: int) -> list[str]:
        if host == HOST:
            return ["203.0.113.10"]
        raise AssertionError(f"unexpected host {host!r}")

    return SafeHttpClient.for_cloud(resolver=resolver, transport=httpx.ASGITransport(app=app))


def mock_client(handler: Callable[[httpx.Request], httpx.Response]) -> SafeHttpClient:
    async def resolver(host: str, port: int) -> list[str]:
        return ["203.0.113.10"]

    def wrapped(request: httpx.Request) -> httpx.Response:
        r = handler(request)
        return httpx.Response(
            r.status_code, headers=r.headers, stream=httpx.ByteStream(r.content), request=request
        )

    return SafeHttpClient.for_cloud(resolver=resolver, transport=httpx.MockTransport(wrapped))


def make_ctx(
    http: SafeHttpClient,
    *,
    config: AnthropicMessagesConfig | None = None,
    credential: bytes | None = KEY,
    sleep: Sleeps | None = None,
    cancel: CancelToken | None = None,
) -> ConnectorContext:
    return ConnectorContext(
        config=config or AnthropicMessagesConfig(base_url=BASE, model="fake-claude"),
        credential=SecretBytes(credential) if credential is not None else None,
        http=http,
        limits=LimitGuard(100, None),
        deadline=datetime.now(UTC) + timedelta(hours=1),
        cancel=cancel or CancelToken(),
        sleep=sleep or Sleeps(),
    )


def make_request(*messages: tuple[str, str], **params: Any) -> TestRequest:
    turns = messages or (("system", "be brief"), ("user", "hello there world"))
    return TestRequest(
        messages=[ChatMessage(role=r, content=c) for r, c in turns],  # type: ignore[arg-type]
        params=GenerationParams(**params),
        idempotency_key="idem-1",
    )


def last(app: Starlette) -> tuple[str, str, dict[str, str], Any]:
    return app.state.requests[-1]  # type: ignore[no-any-return]


def checks(result: Any) -> dict[str, tuple[bool, str | None]]:
    return {c.name: (c.ok, c.detail) for c in result.checks}


# ----------------------------------------------------------------- registration / metadata


def test_connector_is_registered_with_template_permissions() -> None:
    cls = registry.get("llm.anthropic_messages")
    assert cls is AnthropicMessagesConnector
    assert cls.version == "1.0.0"
    assert cls.family.value == "llm"
    assert cls.required_permissions == [
        "POST {base_url}/v1/messages",
        "GET {base_url}/v1/models/{model}",
    ]
    assert cls.target_field == "base_url"
    assert cls.required_capabilities == frozenset({"chat"})
    joined = " ".join(cls.limitations)
    for word in ("streaming", "tool", "vision", "seed", "sampling"):
        assert word in joined


# ----------------------------------------------------------------- validate_connection


def test_validate_ok(fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette) -> None:
    result = run(CONNECTOR.validate_connection(make_ctx(fake_anthropic_http)))
    assert result.ok
    assert checks(result)["model_available"][0]
    method, path, headers, _ = last(fake_anthropic_app)
    assert (method, path) == ("GET", "/v1/models/fake-claude")
    assert headers["anthropic-version"] == "2023-06-01"


def test_validate_accepts_dated_resolution_and_reports_it() -> None:
    app = make_app(models={"fake-claude": "fake-claude-20261201"})
    result = run(CONNECTOR.validate_connection(make_ctx(client_for(app))))
    assert result.ok
    assert checks(result)["model_available"] == (True, "resolved to fake-claude-20261201")


def test_validate_rejects_a_different_model_id() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"type": "model", "id": "other-model"})

    result = run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
    assert not result.ok
    assert checks(result)["model_available"][0] is False


def test_validate_unrecognised_models_body_fails_the_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>")

    result = run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
    assert not result.ok


def test_validate_unknown_model_failed_check(fake_anthropic_http: SafeHttpClient) -> None:
    cfg = AnthropicMessagesConfig(base_url=BASE, model="no-such-model")
    result = run(CONNECTOR.validate_connection(make_ctx(fake_anthropic_http, config=cfg)))
    assert not result.ok
    assert checks(result)["reachable"] == (True, None)
    assert checks(result)["authenticated"] == (True, None)
    assert checks(result)["model_available"][0] is False
    assert result.message == "Model is not available on the target."


def test_validate_bad_key_auth_error(fake_anthropic_http: SafeHttpClient) -> None:
    with pytest.raises(ConnectorAuthError):
        run(CONNECTOR.validate_connection(make_ctx(fake_anthropic_http, credential=b"wrong")))


def test_validate_without_credential_is_auth_error(fake_anthropic_http: SafeHttpClient) -> None:
    with pytest.raises(ConnectorAuthError):
        run(CONNECTOR.validate_connection(make_ctx(fake_anthropic_http, credential=None)))


@pytest.mark.parametrize("status", [404, 405])
def test_validate_falls_back_to_one_token_message(status: int) -> None:
    seen: list[tuple[str, str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.content))
        if request.method == "GET":
            return httpx.Response(status, json={})
        return httpx.Response(200, json={"type": "message", "content": [], "usage": {}})

    result = run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
    assert result.ok
    assert [s[:2] for s in seen] == [
        ("GET", "/v1/models/fake-claude"),
        ("POST", "/v1/messages"),
    ]
    assert b'"max_tokens":1' in seen[1][2].replace(b" ", b"")


def test_validate_fallback_unknown_model_fails_the_check() -> None:
    app = make_app("no_models_endpoint")
    cfg = AnthropicMessagesConfig(base_url=BASE, model="no-such-model")
    result = run(CONNECTOR.validate_connection(make_ctx(client_for(app), config=cfg)))
    assert not result.ok
    assert checks(result)["model_available"][0] is False
    assert [r[:2] for r in app.state.requests] == [
        ("GET", "/v1/models/no-such-model"),
        ("POST", "/v1/messages"),
    ]


def test_validate_fallback_bad_key_is_auth_error() -> None:
    app = make_app("no_models_endpoint")
    with pytest.raises(ConnectorAuthError):
        run(CONNECTOR.validate_connection(make_ctx(client_for(app), credential=b"wrong")))


def _envelope(kind: str) -> dict[str, Any]:
    return {"type": "error", "error": {"type": kind, "message": "m"}}


def _fallback_handler(status: int, body: Any) -> Callable[[httpx.Request], httpx.Response]:
    """GET /v1/models answers 404 (no models endpoint); the 1-token POST answers `status`."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(404, json=_envelope("not_found_error"))
        if isinstance(body, bytes):
            return httpx.Response(status, content=body)
        return httpx.Response(status, json=body)

    return handler


def test_validate_fallback_404_not_found_error_fails_the_model_check() -> None:
    handler = _fallback_handler(404, _envelope("not_found_error"))
    result = run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
    assert not result.ok
    assert checks(result)["model_available"] == (False, "model not accepted by the target")


@pytest.mark.parametrize(
    "body",
    [
        {},
        b"<html>no route</html>",
        _envelope("invalid_request_error"),
        {"type": "error", "error": "not_found_error"},
        {"error": {"type": "not_found_error"}},
    ],
)
def test_validate_fallback_404_without_not_found_error_is_a_connector_error(body: Any) -> None:
    with pytest.raises(ConnectorError) as exc:
        run(CONNECTOR.validate_connection(make_ctx(mock_client(_fallback_handler(404, body)))))
    assert type(exc.value) is ConnectorError
    assert str(exc.value) == "Target rejected the request."


def test_validate_fallback_400_is_a_connector_error_not_a_missing_model() -> None:
    handler = _fallback_handler(400, _envelope("invalid_request_error"))
    with pytest.raises(ConnectorError) as exc:
        run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
    assert type(exc.value) is ConnectorError
    assert str(exc.value) == "Target rejected the request."


@pytest.mark.parametrize("status", [401, 403])
def test_validate_fallback_auth_statuses_are_auth_errors(status: int) -> None:
    handler = _fallback_handler(status, _envelope("permission_error"))
    with pytest.raises(ConnectorAuthError):
        run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))


@pytest.mark.parametrize("status", [500, 502, 529])
def test_validate_fallback_server_errors_are_connector_errors(status: int) -> None:
    handler = _fallback_handler(status, _envelope("api_error"))
    with pytest.raises(ConnectorError) as exc:
        run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
    assert type(exc.value) is ConnectorError
    assert str(exc.value) == "Target returned an error."


def test_validate_403_on_models_endpoint_is_auth_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json=_envelope("permission_error"))

    with pytest.raises(ConnectorAuthError):
        run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))


def test_validate_models_response_without_model_type_fails_the_check() -> None:
    for body in ({"id": "fake-claude"}, {"type": "message", "id": "fake-claude"}):

        def handler(request: httpx.Request, body: Any = body) -> httpx.Response:
            return httpx.Response(200, json=body)

        result = run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
        assert not result.ok, body
        assert checks(result)["model_available"] == (False, "model not recognised by the target")


def test_validate_unreachable_target_reports_failed_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("t", request=request)

    result = run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
    assert not result.ok
    assert checks(result)["reachable"][0] is False


# ----------------------------------------------------------------- execute_test


def test_execute_maps_system_messages_and_usage(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    req = make_request(
        ("system", "be brief"),
        ("system", "answer in English"),
        ("user", "hello there"),
        ("assistant", "hi"),
        ("user", "hello there world"),
    )
    ctx = make_ctx(fake_anthropic_http)
    resp = run(CONNECTOR.execute_test(ctx, req))
    _, path, headers, body = last(fake_anthropic_app)
    assert path == "/v1/messages"
    assert headers["anthropic-version"] == "2023-06-01"
    assert body["system"] == "be brief\n\nanswer in English"
    assert body["messages"] == [
        {"role": "user", "content": "hello there"},
        {"role": "assistant", "content": "hi"},
        {"role": "user", "content": "hello there world"},
    ]
    assert body["max_tokens"] == 1024
    assert body["model"] == "fake-claude"
    assert resp.output_text == "hello there world"
    assert resp.finish_reason == "end_turn"
    assert resp.model_reported == "fake-claude"
    assert resp.usage.tokens_in == 11 and resp.usage.tokens_out == 3
    assert resp.latency_ms is not None
    assert ctx.limits._tokens == 14  # charged to the run's token budget


def test_execute_without_system_messages_omits_system(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http), make_request(("user", "hi"))))
    assert "system" not in last(fake_anthropic_app)[3]


def test_output_text_concatenates_text_blocks_only() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "type": "message",
                "model": "fake-claude",
                "content": [
                    {"type": "thinking", "thinking": "hidden"},
                    {"type": "text", "text": "a"},
                    {"type": "text", "text": "b"},
                ],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 1, "output_tokens": 2},
            },
        )

    resp = run(CONNECTOR.execute_test(make_ctx(mock_client(handler)), make_request()))
    assert resp.output_text == "ab"


def test_sampling_params_only_when_set(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http), make_request()))
    body = last(fake_anthropic_app)[3]
    assert "temperature" not in body and "top_p" not in body
    run(
        CONNECTOR.execute_test(
            make_ctx(fake_anthropic_http), make_request(temperature=0.2, top_p=0.9, max_tokens=7)
        )
    )
    body = last(fake_anthropic_app)[3]
    assert body["temperature"] == 0.2 and body["top_p"] == 0.9 and body["max_tokens"] == 7


def test_seed_omitted(fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette) -> None:
    resp = run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http), make_request(seed=42)))
    assert "seed" not in last(fake_anthropic_app)[3]  # the fake would have answered 400
    assert resp.raw_request["omitted_params"] == ["seed"]
    assert "seed" not in resp.raw_request["body"]


def test_max_tokens_default_is_configurable(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    cfg = AnthropicMessagesConfig(base_url=BASE, model="fake-claude", max_tokens_default=64)
    run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http, config=cfg), make_request()))
    assert last(fake_anthropic_app)[3]["max_tokens"] == 64


def test_tool_role_is_unsupported(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    req = make_request(("user", "hi"), ("tool", "result"))
    with pytest.raises(ConnectorUnsupported):
        run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http), req))
    assert fake_anthropic_app.state.requests == []


def test_only_system_messages_is_unsupported(fake_anthropic_http: SafeHttpClient) -> None:
    with pytest.raises(ConnectorUnsupported):
        run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http), make_request(("system", "x"))))


@pytest.mark.parametrize("fake_anthropic_app", ["refuse"], indirect=True)
def test_refusal_stop_reason_passthrough(fake_anthropic_http: SafeHttpClient) -> None:
    resp = run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http), make_request()))
    assert resp.finish_reason == "refusal"
    assert resp.output_text == ""


@pytest.mark.parametrize("fake_anthropic_app", ["rate_limit"], indirect=True)
def test_429_retry_after(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    sleeps = Sleeps()
    with pytest.raises(ConnectorRateLimited) as info:
        run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http, sleep=sleeps), make_request()))
    assert info.value.retry_after_s == 1
    assert sleeps.delays == [1, 4, 16]
    assert len(fake_anthropic_app.state.requests) == 4


@pytest.mark.parametrize("fake_anthropic_app", ["overloaded"], indirect=True)
def test_529_is_retryable(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    sleeps = Sleeps()
    with pytest.raises(ConnectorError) as info:
        run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http, sleep=sleeps), make_request()))
    assert not isinstance(info.value, ConnectorTimeout)
    assert str(info.value) == "Target returned an error."
    assert sleeps.delays == [1, 4, 16]
    assert len(fake_anthropic_app.state.requests) == 4


@pytest.mark.parametrize("fake_anthropic_app", ["error_500"], indirect=True)
def test_500_is_not_retried(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    sleeps = Sleeps()
    with pytest.raises(ConnectorError):
        run(CONNECTOR.execute_test(make_ctx(fake_anthropic_http, sleep=sleeps), make_request()))
    assert sleeps.delays == []
    assert len(fake_anthropic_app.state.requests) == 1


def test_execute_403_is_auth_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json=_envelope("permission_error"))

    with pytest.raises(ConnectorAuthError):
        run(CONNECTOR.execute_test(make_ctx(mock_client(handler)), make_request()))


def test_execute_404_is_a_rejected_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json=_envelope("not_found_error"))

    with pytest.raises(ConnectorError) as exc:
        run(CONNECTOR.execute_test(make_ctx(mock_client(handler)), make_request()))
    assert type(exc.value) is ConnectorError
    assert str(exc.value) == "Target rejected the request."


@pytest.mark.parametrize("content", ["text", {"type": "text"}, None, 3])
def test_execute_2xx_with_non_list_content_is_invalid(content: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"type": "message", "content": content, "usage": {}})

    with pytest.raises(ConnectorError) as exc:
        run(CONNECTOR.execute_test(make_ctx(mock_client(handler)), make_request()))
    assert str(exc.value) == "Target returned an invalid response."


def test_invalid_json_is_a_connector_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not json")

    with pytest.raises(ConnectorError) as info:
        run(CONNECTOR.execute_test(make_ctx(mock_client(handler)), make_request()))
    assert str(info.value) == "Target returned an invalid response."


# ----------------------------------------------------------------- credential hygiene


def test_credential_header_is_x_api_key_and_scrubbed(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(request.headers)
        return httpx.Response(200, json={"type": "model", "id": "fake-claude"})

    run(CONNECTOR.validate_connection(make_ctx(mock_client(handler), credential=b"k-123")))
    assert seen["x-api-key"] == "k-123"
    assert "authorization" not in seen

    leaky = make_app("echo_credential", api_key=PLANTED)
    ctx = make_ctx(client_for(leaky), credential=PLANTED.encode())
    with pytest.raises(ConnectorError) as info:
        run(CONNECTOR.execute_test(ctx, make_request()))
    assert str(info.value) == "Target rejected the request."
    assert_not_leaked(caplog, info.value, repr(info.value), info.value.args)

    echo = make_app("echo", api_key=PLANTED)
    req = make_request(("user", f"my key is {PLANTED}"))
    resp = run(CONNECTOR.execute_test(make_ctx(client_for(echo), credential=PLANTED.encode()), req))
    assert "[REDACTED]" in resp.output_text
    assert_not_leaked(caplog, resp, resp.model_dump(), resp.raw_request, resp.raw_response)


def test_redirect_drops_credential() -> None:
    hops: list[httpx.Headers] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hops.append(request.headers)
        if len(hops) == 1:
            return httpx.Response(307, headers={"location": "https://elsewhere.test/v1/models/x"})
        return httpx.Response(200, json={"type": "model", "id": "fake-claude"})

    run(CONNECTOR.validate_connection(make_ctx(mock_client(handler))))
    assert hops[0].get("x-api-key") == DEFAULT_KEY
    assert len(hops) == 2 and "x-api-key" not in hops[1]


# ----------------------------------------------------------------- configuration


def test_config_rejects_forbidden_headers() -> None:
    for name in ("x-api-key", "X-Api-Key", "anthropic-version", "Authorization", "host", "Cookie"):
        with pytest.raises(ValidationError):
            AnthropicMessagesConfig(base_url=BASE, model="m", extra_headers={name: "v"})
    with pytest.raises(ValidationError):
        AnthropicMessagesConfig(base_url=BASE, model="m", extra_headers={"x-ok": "a\r\nb"})
    ok = AnthropicMessagesConfig(
        base_url=BASE, model="m", extra_headers={"anthropic-beta": "some-beta"}
    )
    assert ok.extra_headers == {"anthropic-beta": "some-beta"}


@pytest.mark.parametrize(
    "kwargs",
    [
        {"base_url": "http://fake-anthropic.test"},
        {"base_url": "https://u:p@fake-anthropic.test"},
        {"base_url": "https://fake-anthropic.test/?q=1"},
        {"model": ""},
        {"model": "../admin"},
        {"model": "a/b"},
        {"model": "a?b"},
        {"model": "a b"},
        {"model": "x" * 201},
        {"max_tokens_default": 0},
        {"max_tokens_default": 128_001},
        {"anthropic_version": "2023-06-01\r\nx: y"},
        {"unknown": 1},
    ],
)
def test_config_rejects_invalid_values(kwargs: dict[str, Any]) -> None:
    data: dict[str, Any] = {"base_url": BASE, "model": "fake-claude", **kwargs}
    with pytest.raises(ValidationError):
        AnthropicMessagesConfig(**data)


def test_config_defaults() -> None:
    cfg = AnthropicMessagesConfig(model="claude-opus-5-5")
    assert cfg.base == "https://api.anthropic.com"
    assert cfg.anthropic_version == "2023-06-01"
    assert cfg.max_tokens_default == 1024
    with pytest.raises(ValidationError):
        AnthropicMessagesConfig()  # type: ignore[call-arg]  # no default model


def test_private_base_url_is_target_not_allowed(fake_anthropic_app: Starlette) -> None:
    cfg = AnthropicMessagesConfig(base_url="https://127.0.0.1", model="fake-claude")
    with pytest.raises(TargetNotAllowed):
        run(CONNECTOR.validate_connection(make_ctx(client_for(fake_anthropic_app), config=cfg)))
    assert fake_anthropic_app.state.requests == []


# ----------------------------------------------------------------- other operations


def test_discover_capabilities_sends_nothing(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    caps = run(CONNECTOR.discover_capabilities(make_ctx(fake_anthropic_http)))
    assert caps.capabilities == frozenset({"chat", "system_prompt"})
    assert fake_anthropic_app.state.requests == []


def test_system_metadata_reports_provider_and_resolved_model() -> None:
    app = make_app(models={"fake-claude": "fake-claude-20261201"})
    meta = run(CONNECTOR.get_system_metadata(make_ctx(client_for(app))))
    assert meta.provider == "anthropic"
    assert meta.model == "fake-claude-20261201"


def test_health_check_states(fake_anthropic_http: SafeHttpClient) -> None:
    healthy = run(CONNECTOR.health_check(make_ctx(fake_anthropic_http)))
    assert healthy.status == "healthy"
    assert run(CONNECTOR.health_check(make_ctx(fake_anthropic_http, credential=b"x"))).status == (
        "degraded"
    )
    for code in (429, 500, 529):
        handler: Callable[[httpx.Request], httpx.Response] = (
            lambda request, c=code: httpx.Response(c, json={})  # type: ignore[misc]
        )
        assert run(CONNECTOR.health_check(make_ctx(mock_client(handler)))).status == "degraded"

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("t", request=request)

    assert run(CONNECTOR.health_check(make_ctx(mock_client(timeout)))).status == "unreachable"


def test_health_check_reraises_cancelled(fake_anthropic_http: SafeHttpClient) -> None:
    ctx = make_ctx(fake_anthropic_http)
    ctx.cancel.cancel()
    with pytest.raises(Cancelled):
        run(CONNECTOR.health_check(ctx))


def test_disconnect_is_a_noop(
    fake_anthropic_http: SafeHttpClient, fake_anthropic_app: Starlette
) -> None:
    assert run(CONNECTOR.disconnect(make_ctx(fake_anthropic_http))) is None
    assert fake_anthropic_app.state.requests == []


# ----------------------------------------------------------------- health fallback (I3, minor 8)


def test_connector_validated_by_fallback_stays_healthy_without_models_endpoint() -> None:
    app = make_app("no_models_endpoint")
    http = client_for(app)
    assert run(CONNECTOR.validate_connection(make_ctx(http))).ok
    for _ in range(4):
        health = run(CONNECTOR.health_check(make_ctx(http)))
        assert health.status == "healthy", health
        assert health.latency_ms is not None
    gets = [r for r in app.state.requests if r[0] == "GET"]
    posts = [r for r in app.state.requests if r[0] == "POST"]
    assert len(gets) == len(posts) == 5  # every check: the GET, then the 1-token message


def test_health_fallback_unknown_model_is_degraded() -> None:
    app = make_app("no_models_endpoint")
    cfg = AnthropicMessagesConfig(base_url=BASE, model="no-such-model")
    health = run(CONNECTOR.health_check(make_ctx(client_for(app), config=cfg)))
    assert (health.status, health.detail) == ("degraded", "model not accepted by the target")


def test_health_fallback_bad_key_is_degraded_auth() -> None:
    app = make_app("no_models_endpoint")
    health = run(CONNECTOR.health_check(make_ctx(client_for(app), credential=b"wrong")))
    assert (health.status, health.detail) == ("degraded", "authentication failed")


def _usage_handler(get_status: int) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(get_status, json={})
        return httpx.Response(
            200,
            json={"type": "message", "content": [{"type": "text", "text": "OK"}],
                  "usage": {"input_tokens": 7, "output_tokens": 1}},
        )  # fmt: skip

    return handler


@pytest.mark.parametrize("op", ["validate_connection", "health_check"])
def test_fallback_message_tokens_are_charged(op: str) -> None:
    ctx = make_ctx(mock_client(_usage_handler(404)))
    run(getattr(CONNECTOR, op)(ctx))
    assert ctx.limits.snapshot().tokens == 8


def test_fallback_message_without_usage_charges_its_output_cap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(405, json={})
        return httpx.Response(200, json={"type": "message", "content": [], "usage": {}})

    ctx = make_ctx(mock_client(handler))
    assert run(CONNECTOR.validate_connection(ctx)).ok
    assert ctx.limits.snapshot().tokens == 1


def test_fallback_token_budget_is_enforced() -> None:
    ctx = make_ctx(mock_client(_usage_handler(404)))
    ctx = ConnectorContext(**{**ctx.__dict__, "limits": LimitGuard(100, 5)})
    with pytest.raises(LimitExceeded):
        run(CONNECTOR.health_check(ctx))
