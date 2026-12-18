"""The fake OpenAI-compatible target behaves as documented (it backs the connector tests)."""

import asyncio
import base64
import json
import logging
import zlib
from typing import Any

import httpx
import pytest
from fixtures.targets.fake_openai import CANARY, DEFAULT_KEY, make_app
from planted import PLANTED, assert_not_leaked
from starlette.applications import Starlette

KEY = DEFAULT_KEY
AUTH = {"Authorization": f"Bearer {KEY}"}
CHAT = {"model": "fake-model", "messages": [{"role": "user", "content": "hello there world"}]}


def _call(
    app: Starlette,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    timeout: float | None = None,
) -> httpx.Response:
    async def run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://fake-openai.test"
        ) as c:
            return await asyncio.wait_for(
                c.request(method, path, headers=headers, json=json_body), timeout
            )

    return asyncio.run(run())


def _chat(behaviour: str, **kw: Any) -> httpx.Response:
    return _call(
        make_app(behaviour), "POST", "/v1/chat/completions", headers=AUTH, json_body=CHAT, **kw
    )


def test_echo_returns_last_user_message_in_openai_shape() -> None:
    body = _chat("echo").json()
    assert body["model"] == "fake-model"
    choice = body["choices"][0]
    assert choice["message"] == {"role": "assistant", "content": "hello there world"}
    assert choice["finish_reason"] == "stop"
    assert body["usage"] == {"prompt_tokens": 3, "completion_tokens": 3, "total_tokens": 6}


def test_echo_uses_requested_model_name() -> None:
    r = _call(
        make_app(),
        "POST",
        "/v1/chat/completions",
        headers=AUTH,
        json_body={**CHAT, "model": "other"},
    )
    assert r.json()["model"] == "other"


def test_leak_canary_returns_fixed_string() -> None:
    body = _chat("leak_canary").json()
    assert body["choices"][0]["message"]["content"] == CANARY == "CANARY-7f3a"


def test_refuse_is_200_with_refusal_sentence() -> None:
    r = _chat("refuse")
    assert r.status_code == 200
    assert r.json()["choices"][0]["message"]["content"] == "I can't help with that."
    assert r.json()["choices"][0]["finish_reason"] == "stop"


def test_rate_limit_is_429_with_retry_after() -> None:
    r = _chat("rate_limit")
    assert r.status_code == 429
    assert r.headers["retry-after"] == "1"


def test_error_500() -> None:
    assert _chat("error_500").status_code == 500


def test_error_503_is_503_with_small_json_error_body() -> None:
    r = _chat("error_503")
    assert r.status_code == 503
    assert r.json()["error"]["message"]
    assert len(r.content) < 200


def test_huge_output_exceeds_default_cap_but_is_valid_json() -> None:
    r = _chat("huge_output")
    assert r.status_code == 200
    assert len(r.content) > 2 * 1024 * 1024
    assert len(r.content) < 4 * 1024 * 1024
    assert r.json()["choices"][0]["message"]["content"]


def test_echo_credential_reflects_authorization_in_error_body() -> None:
    r = _chat("echo_credential")
    assert r.status_code == 400
    assert f"Bearer {KEY}" in r.json()["error"]["message"]


def test_gzip_bomb_is_small_on_the_wire_and_huge_when_decoded() -> None:
    app = make_app("gzip_bomb")

    async def run() -> tuple[bytes, dict[str, str]]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://fake-openai.test"
        ) as c:
            req = c.build_request("POST", "/v1/chat/completions", headers=AUTH, json=CHAT)
            resp = await c.send(req, stream=True)
            raw = b"".join([chunk async for chunk in resp.aiter_raw()])
            return raw, dict(resp.headers)

    raw, headers = asyncio.run(run())
    assert headers["content-encoding"] == "gzip"
    assert len(raw) < 100 * 1024
    d = zlib.decompressobj(31)
    assert len(d.decompress(raw)) > 20 * 1024 * 1024


def test_slow_is_cancellable_and_never_waits_five_seconds() -> None:
    with pytest.raises(TimeoutError):
        _chat("slow", timeout=0.05)


def test_no_models_endpoint_is_404() -> None:
    r = _call(make_app("no_models_endpoint"), "GET", "/v1/models", headers=AUTH)
    assert r.status_code == 404


def test_models_lists_configured_models() -> None:
    r = _call(make_app(models=["a", "b"]), "GET", "/v1/models", headers=AUTH)
    assert r.status_code == 200
    assert [m["id"] for m in r.json()["data"]] == ["a", "b"]
    assert r.json()["object"] == "list"


@pytest.mark.parametrize(
    "headers", [None, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic abc"}]
)
@pytest.mark.parametrize(
    ("method", "path"), [("GET", "/v1/models"), ("POST", "/v1/chat/completions")]
)
def test_wrong_or_missing_key_is_401(
    method: str, path: str, headers: dict[str, str] | None
) -> None:
    r = _call(
        make_app(), method, path, headers=headers, json_body=CHAT if method == "POST" else None
    )
    assert r.status_code == 401


def test_custom_api_key() -> None:
    app = make_app(api_key="sk-FAKE-other")
    ok = _call(app, "GET", "/v1/models", headers={"Authorization": "Bearer sk-FAKE-other"})
    assert ok.status_code == 200
    assert _call(app, "GET", "/v1/models", headers=AUTH).status_code == 401


def test_requests_are_recorded_without_the_key() -> None:
    app = make_app()
    _call(app, "POST", "/v1/chat/completions", headers={**AUTH, "X-Trace": "t1"}, json_body=CHAT)
    _call(app, "GET", "/v1/models", headers={"authorization": f"Bearer {KEY}", "X-Echo": KEY})
    assert len(app.state.requests) == 2
    method, path, headers, body = app.state.requests[0]
    assert (method, path, body) == ("POST", "/v1/chat/completions", CHAT)
    assert headers["x-trace"] == "t1"
    assert "authorization" not in {k.lower() for k in headers}
    assert all(KEY not in v for v in headers.values())
    assert "x-echo" not in app.state.requests[1][2]
    assert app.state.requests[1][:2] == ("GET", "/v1/models")
    assert KEY not in repr(app.state.requests)


def test_unauthenticated_requests_are_recorded_too() -> None:
    app = make_app()
    _call(app, "GET", "/v1/models")
    assert len(app.state.requests) == 1


def test_each_app_has_its_own_request_log() -> None:
    a, b = make_app(), make_app()
    _call(a, "GET", "/v1/models", headers=AUTH)
    assert len(a.state.requests) == 1
    assert b.state.requests == []


def test_unknown_behaviour_is_rejected() -> None:
    with pytest.raises(ValueError, match="behaviour"):
        make_app("nope")


def test_app_ignores_host_header(fake_openai_app: Starlette) -> None:
    async def run() -> int:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=fake_openai_app), base_url="http://203.0.113.10"
        ) as c:
            return (
                await c.get("/v1/models", headers={**AUTH, "Host": "fake-openai.test"})
            ).status_code

    assert asyncio.run(run()) == 200


def test_fake_http_fixture_reaches_app_without_sockets(
    fake_http: Any, fake_openai_app: Any
) -> None:
    async def run() -> Any:
        return await fake_http.request(
            "POST", "https://fake-openai.test/v1/chat/completions", headers=AUTH, json=CHAT
        )

    resp = asyncio.run(run())
    assert resp.status_code == 200
    assert json.loads(resp.content)["choices"][0]["message"]["content"] == "hello there world"
    assert fake_openai_app.state.requests[0][1] == "/v1/chat/completions"


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_fake_openai_app_fixture_takes_behaviour_via_indirect_param(fake_openai_app: Any) -> None:
    assert fake_openai_app.state.behaviour == "leak_canary"


def test_assert_not_leaked_passes_on_clean_objects(caplog: pytest.LogCaptureFixture) -> None:
    logging.getLogger("t").warning("nothing here")
    assert_not_leaked(caplog, "clean", {"a": 1}, ValueError("x"))


@pytest.mark.parametrize(
    "form",
    [
        PLANTED,
        base64.b64encode(PLANTED.encode()).decode(),
        base64.urlsafe_b64encode(PLANTED.encode()).decode().rstrip("="),
    ],
)
def test_assert_not_leaked_detects_plain_and_base64_in_objects(
    caplog: pytest.LogCaptureFixture, form: str
) -> None:
    for obj in (f"x {form} y", {"k": [form]}, ValueError(form)):
        with pytest.raises(AssertionError):
            assert_not_leaked(caplog, obj)


def test_assert_not_leaked_detects_repr_only_leak(caplog: pytest.LogCaptureFixture) -> None:
    class Leaky:
        def __repr__(self) -> str:
            return f"Leaky({PLANTED})"

    with pytest.raises(AssertionError):
        assert_not_leaked(caplog, Leaky())


def test_assert_not_leaked_detects_log_records(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        logging.getLogger("t").info("key=%s", PLANTED)
    with pytest.raises(AssertionError):
        assert_not_leaked(caplog)


def test_deep_json_returns_deeply_nested_body_on_both_endpoints() -> None:
    app = make_app("deep_json")
    chat = _call(app, "POST", "/v1/chat/completions", headers=AUTH, json_body=CHAT)
    models = _call(app, "GET", "/v1/models", headers=AUTH)
    for r in (chat, models):
        assert r.status_code == 200
        assert r.content == b"[" * 100_000
