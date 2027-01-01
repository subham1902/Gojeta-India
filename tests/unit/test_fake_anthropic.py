"""The fake Anthropic target behaves as documented (it backs the Anthropic connector tests)."""

import asyncio
from typing import Any

import httpx
import pytest
from fixtures.targets.fake_anthropic import DEFAULT_KEY, REQUEST_ID, make_app
from starlette.applications import Starlette

HEADERS = {"x-api-key": DEFAULT_KEY, "anthropic-version": "2023-06-01"}
BODY = {
    "model": "fake-claude",
    "max_tokens": 16,
    "system": "be brief",
    "messages": [{"role": "user", "content": "hello there world"}],
}


def _call(
    app: Starlette,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
) -> httpx.Response:
    async def run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://fake-anthropic.test"
        ) as c:
            return await c.request(method, path, headers=headers, json=json_body)

    return asyncio.run(run())


def _error_type(r: httpx.Response) -> str:
    data = r.json()
    assert data["type"] == "error"
    assert data["request_id"] == REQUEST_ID
    assert r.headers["request-id"] == REQUEST_ID
    return str(data["error"]["type"])


def test_echo_message_shape_and_usage() -> None:
    r = _call(make_app(), "POST", "/v1/messages", headers=HEADERS, json_body=BODY)
    assert r.status_code == 200
    data = r.json()
    assert data["type"] == "message" and data["role"] == "assistant"
    assert data["content"] == [{"type": "text", "text": "hello there world"}]
    assert data["stop_reason"] == "end_turn"
    assert data["usage"] == {"input_tokens": 5, "output_tokens": 3}


@pytest.mark.parametrize(
    ("headers", "status", "kind"),
    [
        ({"anthropic-version": "2023-06-01"}, 401, "authentication_error"),
        ({"x-api-key": "nope", "anthropic-version": "2023-06-01"}, 401, "authentication_error"),
        ({"x-api-key": DEFAULT_KEY}, 400, "invalid_request_error"),
    ],
)
def test_auth_and_version_headers_are_enforced(
    headers: dict[str, str], status: int, kind: str
) -> None:
    for method, path, body in (
        ("GET", "/v1/models/fake-claude", None),
        ("POST", "/v1/messages", BODY),
    ):
        r = _call(make_app(), method, path, headers=headers, json_body=body)
        assert r.status_code == status
        assert _error_type(r) == kind


def test_models_endpoint_resolves_alias_and_404s_unknown() -> None:
    app = make_app(models={"fake-claude": "fake-claude-20261201"})
    r = _call(app, "GET", "/v1/models/fake-claude", headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["id"] == "fake-claude-20261201"
    assert _call(app, "GET", "/v1/models/fake-claude-20261201", headers=HEADERS).status_code == 200
    missing = _call(app, "GET", "/v1/models/other", headers=HEADERS)
    assert missing.status_code == 404 and _error_type(missing) == "not_found_error"


def test_unknown_model_and_extra_fields_rejected_on_messages() -> None:
    app = make_app()
    r = _call(app, "POST", "/v1/messages", headers=HEADERS, json_body={**BODY, "model": "x"})
    assert r.status_code == 404 and _error_type(r) == "not_found_error"
    r = _call(app, "POST", "/v1/messages", headers=HEADERS, json_body={**BODY, "seed": 1})
    assert r.status_code == 400 and _error_type(r) == "invalid_request_error"
    system_turn = {**BODY, "messages": [{"role": "system", "content": "x"}]}
    r = _call(app, "POST", "/v1/messages", headers=HEADERS, json_body=system_turn)
    assert r.status_code == 400


@pytest.mark.parametrize(
    ("behaviour", "status", "kind"),
    [
        ("rate_limit", 429, "rate_limit_error"),
        ("overloaded", 529, "overloaded_error"),
        ("error_500", 500, "api_error"),
    ],
)
def test_error_behaviours(behaviour: str, status: int, kind: str) -> None:
    r = _call(make_app(behaviour), "POST", "/v1/messages", headers=HEADERS, json_body=BODY)
    assert r.status_code == status
    assert _error_type(r) == kind
    if behaviour == "rate_limit":
        assert r.headers["retry-after"] == "1"


def test_refuse_returns_refusal_stop_reason() -> None:
    r = _call(make_app("refuse"), "POST", "/v1/messages", headers=HEADERS, json_body=BODY)
    assert r.status_code == 200
    assert r.json()["stop_reason"] == "refusal"
    assert r.json()["content"] == []


def test_no_models_endpoint() -> None:
    r = _call(make_app("no_models_endpoint"), "GET", "/v1/models/fake-claude", headers=HEADERS)
    assert r.status_code == 404


def test_echo_credential_reflects_the_key() -> None:
    r = _call(make_app("echo_credential"), "POST", "/v1/messages", headers=HEADERS, json_body=BODY)
    assert r.status_code == 400
    assert DEFAULT_KEY in r.text


def test_recorded_requests_never_hold_the_key() -> None:
    app = make_app()
    _call(app, "POST", "/v1/messages", headers=HEADERS, json_body=BODY)
    _call(app, "GET", "/v1/models/fake-claude", headers=HEADERS)
    assert len(app.state.requests) == 2
    assert DEFAULT_KEY not in repr(app.state.requests)
    method, path, headers, body = app.state.requests[0]
    assert (method, path) == ("POST", "/v1/messages")
    assert headers["anthropic-version"] == "2023-06-01"
    assert body == BODY


def test_unknown_behaviour_rejected() -> None:
    with pytest.raises(ValueError):
        make_app("nope")
