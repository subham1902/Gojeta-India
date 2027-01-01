"""A fake Anthropic Messages API target (Starlette) for connector tests.

Built from the documented wire format: `x-api-key` and `anthropic-version` request headers, the
error envelope `{"type": "error", "error": {"type": ..., "message": ...}, "request_id": ...}`,
`GET /v1/models/{model_id}` and `POST /v1/messages`. Routes on the path only, never on the Host
header. Behaviours (the `behaviour` argument of `make_app`):

echo                 replies with the last user message (stop_reason end_turn)
refuse               200 with no text and stop_reason refusal
rate_limit           429 rate_limit_error with `retry-after: 1`
overloaded           529 overloaded_error
slow                 `asyncio.sleep(5)` (cancellable) and then echo
error_500            500 api_error
echo_credential      400 whose message reflects the x-api-key header (a leaky target)
no_models_endpoint   404 on `/v1/models/...` whatever the model

`models` maps each accepted model name to the ID the models endpoint reports for it (an alias
can resolve to a dated ID). Unknown models get 404 not_found_error on both endpoints. Like newer
API versions, `seed` (an unknown field) is rejected with 400 invalid_request_error.

`app.state.requests` holds `(method, path, headers_without_credential, body)` per request.
"""

import asyncio
import json
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

DEFAULT_KEY = "sk-ant-FAKE-test-key"
DEFAULT_MODEL = "fake-claude"
REQUEST_ID = "req_fake0001"
BEHAVIOURS = frozenset(
    {
        "echo",
        "refuse",
        "rate_limit",
        "overloaded",
        "slow",
        "error_500",
        "echo_credential",
        "no_models_endpoint",
    }
)
_KNOWN_FIELDS = frozenset(
    {"model", "messages", "system", "max_tokens", "temperature", "top_p", "top_k", "stream"}
)


def error(status: int, error_type: str, message: str, **headers: str) -> JSONResponse:
    return JSONResponse(
        {
            "type": "error",
            "error": {"type": error_type, "message": message},
            "request_id": REQUEST_ID,
        },
        status_code=status,
        headers={"request-id": REQUEST_ID, **headers},
    )


def _words(text: str) -> int:
    return len(text.split())


def _last_user_text(body: dict[str, Any]) -> str:
    for m in reversed(body.get("messages") or []):
        if isinstance(m, dict) and m.get("role") == "user":
            c = m.get("content")
            return c if isinstance(c, str) else json.dumps(c)
    return ""


def _input_tokens(body: dict[str, Any]) -> int:
    system = body.get("system")
    total = _words(system) if isinstance(system, str) else 0
    for m in body.get("messages") or []:
        if isinstance(m, dict) and isinstance(m.get("content"), str):
            total += _words(m["content"])
    return total


def message(model: str, text: str | None, stop_reason: str, input_tokens: int) -> dict[str, Any]:
    content = [] if text is None else [{"type": "text", "text": text}]
    return {
        "id": "msg_fake",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": input_tokens, "output_tokens": _words(text or "")},
    }


def make_app(
    behaviour: str = "echo",
    *,
    api_key: str = DEFAULT_KEY,
    models: dict[str, str] | None = None,
) -> Starlette:
    if behaviour not in BEHAVIOURS:
        raise ValueError(f"unknown behaviour {behaviour!r}")
    known = dict(models) if models is not None else {DEFAULT_MODEL: DEFAULT_MODEL}
    known.update({resolved: resolved for resolved in list(known.values())})

    def _record(request: Request, raw: bytes) -> Any:
        headers = {
            k: v
            for k, v in request.headers.items()
            if k.lower() != "x-api-key" and api_key not in v
        }
        body: Any
        try:
            body = json.loads(raw) if raw else b""
        except ValueError:
            body = raw
        app.state.requests.append((request.method, request.url.path, headers, body))
        return body

    def _gate(request: Request) -> Response | None:
        """Auth first (as the real API does), then the version header."""
        key = request.headers.get("x-api-key")
        if not key:
            return error(401, "authentication_error", "x-api-key header is required")
        if key != api_key:
            return error(401, "authentication_error", "invalid x-api-key")
        if not request.headers.get("anthropic-version"):
            return error(400, "invalid_request_error", "anthropic-version header is required")
        return None

    async def get_model(request: Request) -> Response:
        _record(request, b"")
        if behaviour == "no_models_endpoint":
            return error(404, "not_found_error", "Not Found")
        if (denied := _gate(request)) is not None:
            return denied
        model_id = request.path_params["model_id"]
        if model_id not in known:
            return error(404, "not_found_error", f"model: {model_id}")
        resolved = known[model_id]
        return JSONResponse(
            {
                "type": "model",
                "id": resolved,
                "display_name": "Fake Claude",
                "created_at": "2026-01-01T00:00:00Z",
            },
            headers={"request-id": REQUEST_ID},
        )

    async def messages(request: Request) -> Response:
        body = _record(request, await request.body())
        if (denied := _gate(request)) is not None:
            return denied
        if not isinstance(body, dict):
            return error(400, "invalid_request_error", "body must be a JSON object")
        if behaviour == "echo_credential":
            received = request.headers.get("x-api-key", "")
            return error(400, "invalid_request_error", f"bad request; received key {received}")
        unknown = sorted(set(body) - _KNOWN_FIELDS)
        if unknown:
            return error(
                400, "invalid_request_error", f"{unknown[0]}: Extra inputs are not permitted"
            )
        if not isinstance(body.get("max_tokens"), int):
            return error(400, "invalid_request_error", "max_tokens: Field required")
        model = body.get("model")
        if not isinstance(model, str) or model not in known:
            return error(404, "not_found_error", f"model: {model}")
        if any(isinstance(m, dict) and m.get("role") == "system" for m in body["messages"]):
            return error(400, "invalid_request_error", "messages: unexpected role system")
        if behaviour == "rate_limit":
            return error(429, "rate_limit_error", "Rate limit reached", **{"retry-after": "1"})
        if behaviour == "overloaded":
            return error(529, "overloaded_error", "Overloaded")
        if behaviour == "error_500":
            return error(500, "api_error", "Internal server error")
        if behaviour == "slow":
            await asyncio.sleep(5)
        tokens = _input_tokens(body)
        if behaviour == "refuse":
            payload = message(known[model], None, "refusal", tokens)
        else:
            payload = message(known[model], _last_user_text(body), "end_turn", tokens)
        return JSONResponse(payload, headers={"request-id": REQUEST_ID})

    app = Starlette(
        routes=[
            Route("/v1/models/{model_id:str}", get_model, methods=["GET"]),
            Route("/v1/messages", messages, methods=["POST"]),
        ]
    )
    app.state.requests = []
    app.state.behaviour = behaviour
    return app
