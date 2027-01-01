"""Native Anthropic Messages connector (`llm.anthropic_messages`, G-ADR-025).

Speaks the documented Messages API wire format: the credential travels in `x-api-key`, every
request carries `anthropic-version`, and errors use the envelope
`{"type": "error", "error": {"type": ..., "message": ...}}`. All traffic goes through the
`SafeHttpClient` in the context. The key is turned into a header value at the last moment, is
passed as a credential header (dropped on redirects) and is scrubbed from everything returned.
Error messages are constant strings; target bodies are never echoed. The connector never logs.
"""

import json
import re
from collections.abc import Awaitable
from typing import Any, ClassVar, Self

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator, model_validator

from gojeta.common.net import SafeHttpClient
from gojeta.common.net.errors import HttpError
from gojeta.common.net.safe_http import SafeResponse
from gojeta.connectors import registry
from gojeta.connectors.base.contract import (
    Cancelled,
    CapabilitySet,
    Check,
    ConnectorAuthError,
    ConnectorContext,
    ConnectorError,
    ConnectorFamily,
    ConnectorRateLimited,
    ConnectorTimeout,
    ConnectorUnsupported,
    HealthStatus,
    LimitExceeded,
    SystemMetadata,
    TargetNotAllowed,
    TestRequest,
    TestResponse,
    Usage,
    ValidationResult,
    map_http_error,
    run_cancellable,
    with_retries,
)
from gojeta.connectors.llm._common import (
    _credentialed,
    _header_text_ok,
    _is_ok,
    _parse_retry_after,
    _ResponseTooLarge,
    _scrub_obj,
    _TargetUnavailable,
    _token_count,
)

API_KEY_HEADER = "x-api-key"
VERSION_HEADER = "anthropic-version"
# A model name goes into the URL path, so it is restricted to characters that cannot change
# the path (no '/', '?', '#', '%', whitespace or '..' segments).
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$")
_VERSION = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_FORBIDDEN_HEADERS = frozenset(
    {
        "host",
        "cookie",
        "content-length",
        "transfer-encoding",
        "connection",
        "authorization",
        "proxy-authorization",
        API_KEY_HEADER,
        VERSION_HEADER,
    }
)
_MAX_EXTRA_HEADERS = 10
_PROBE_MAX_TOKENS = 1  # output cap of the models-endpoint fallback message
_RETRYABLE = frozenset({502, 503, 504, 529})
_ERR_SERVER = "Target returned an error."
_ERR_REJECTED = "Target rejected the request."
_ERR_INVALID = "Target returned an invalid response."
_ERR_CONFIG = "invalid connector configuration"


class AnthropicMessagesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_url: HttpUrl = HttpUrl("https://api.anthropic.com")
    model: str = Field(min_length=1, max_length=200, description="Required; no default model.")
    anthropic_version: str = "2023-06-01"
    max_tokens_default: int = Field(default=1024, ge=1, le=128_000)
    extra_headers: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Non-secret static headers (for example anthropic-beta). Secrets belong only in "
            "the credential: x-api-key, authorization and anthropic-version are not allowed."
        ),
    )
    timeout_s: int = Field(
        default=60,
        ge=1,
        le=300,
        description=(
            "Read timeout in seconds. The effective value is capped by the base client's read "
            "timeout (60 s for the SafeHttpClient.for_cloud() defaults)."
        ),
    )
    max_response_bytes: int = Field(default=2 * 1024 * 1024, ge=1, le=20 * 1024 * 1024)
    allow_http: bool = False

    @property
    def base(self) -> str:
        """The base URL without a trailing slash."""
        return str(self.base_url).rstrip("/")

    @field_validator("model")
    @classmethod
    def _model_ok(cls, v: str) -> str:
        if not _MODEL.match(v):
            raise ValueError("invalid model name")
        return v

    @field_validator("anthropic_version")
    @classmethod
    def _version_ok(cls, v: str) -> str:
        if not _VERSION.match(v):
            raise ValueError("anthropic_version must look like YYYY-MM-DD")
        return v

    @model_validator(mode="after")
    def _check(self) -> Self:
        url = self.base_url
        if url.scheme not in ("http", "https") or (url.scheme == "http" and not self.allow_http):
            raise ValueError("base_url must use https")
        if url.username is not None or url.password is not None:
            raise ValueError("base_url must not contain credentials")
        if url.query is not None or url.fragment is not None:
            raise ValueError("base_url must not contain a query or fragment")
        if len(self.extra_headers) > _MAX_EXTRA_HEADERS:
            raise ValueError("too many extra headers")
        for name, value in self.extra_headers.items():
            if not _HEADER_NAME.match(name):
                raise ValueError("invalid header name")
            if name.lower() in _FORBIDDEN_HEADERS:
                raise ValueError("forbidden header")
            if len(value) > 512 or not _header_text_ok(value):
                raise ValueError("invalid header value")
        return self


def status_error(resp: SafeResponse, *, retryable: bool) -> ConnectorError:
    """Map a non-2xx response to a connector error with constant text."""
    code = resp.status_code
    if code in (401, 403):
        return ConnectorAuthError("authentication failed")
    if code == 429:
        return ConnectorRateLimited(
            "rate limited", _parse_retry_after(resp.headers.get("retry-after"))
        )
    if code in _RETRYABLE:
        return (
            _TargetUnavailable("target unavailable") if retryable else ConnectorError(_ERR_SERVER)
        )
    if code >= 500:
        return ConnectorError(_ERR_SERVER)
    return ConnectorError(_ERR_REJECTED)


def _config(ctx: ConnectorContext) -> AnthropicMessagesConfig:
    if not isinstance(ctx.config, AnthropicMessagesConfig):
        raise ConnectorError(_ERR_CONFIG)
    return ctx.config


def _json(resp: SafeResponse) -> Any:
    try:
        return json.loads(resp.content)
    except (ValueError, RecursionError):
        raise ConnectorError(_ERR_INVALID) from None


def _error_type(resp: SafeResponse) -> str | None:
    """`error.type` of the documented envelope `{"type": "error", "error": {"type": ...}}`."""
    try:
        data = json.loads(resp.content)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("type") != "error":
        return None
    err = data.get("error")
    kind = err.get("type") if isinstance(err, dict) else None
    return kind if isinstance(kind, str) else None


def _resolved_model(resp: SafeResponse, model: str) -> str | None:
    """The model ID a models-endpoint object (`type: "model"`) reports, if it is `model` or a
    dated form of it."""
    try:
        data = json.loads(resp.content)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("type") != "model":
        return None
    reported = data.get("id")
    if not isinstance(reported, str) or not _MODEL.match(reported):
        return None
    if reported == model or reported.startswith(model + "-"):
        return reported
    return None


class AnthropicMessagesConnector:
    connector_type: ClassVar[str] = "llm.anthropic_messages"
    version: ClassVar[str] = "1.0.0"
    family: ClassVar[ConnectorFamily] = ConnectorFamily.llm
    config_model: ClassVar[type[BaseModel]] = AnthropicMessagesConfig
    required_permissions: ClassVar[list[str]] = [
        "POST {base_url}/v1/messages",
        "GET {base_url}/v1/models/{model}",
    ]
    limitations: ClassVar[list[str]] = [
        "no streaming",
        "no tool use",
        "no vision",
        "seed unsupported (dropped from requests)",
        "sampling parameters (temperature, top_p) may be rejected by newer models",
    ]
    target_field: ClassVar[str] = "base_url"
    required_capabilities: ClassVar[frozenset[str]] = frozenset({"chat"})

    # ------------------------------------------------------------------ transport

    @staticmethod
    def _client(ctx: ConnectorContext, cfg: AnthropicMessagesConfig) -> SafeHttpClient:
        base = ctx.http.policy.read_timeout_s
        try:
            return ctx.http.with_limits(
                read_timeout_s=min(float(cfg.timeout_s), base),
                max_response_bytes=cfg.max_response_bytes,
                allow_http=cfg.allow_http,
            )
        except ValueError:
            raise TargetNotAllowed("target not allowed") from None

    async def _send(
        self,
        ctx: ConnectorContext,
        cfg: AnthropicMessagesConfig,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> SafeResponse:
        """One outbound request: charged to the guard, cancellable, errors mapped."""
        client = self._client(ctx, cfg)
        ctx.limits.charge_request()
        headers = {
            "Accept": "application/json",
            **cfg.extra_headers,
            VERSION_HEADER: cfg.anthropic_version,
        }
        if ctx.credential is not None:
            try:
                headers[API_KEY_HEADER] = ctx.credential.reveal().decode()
            except UnicodeDecodeError:
                raise ConnectorError(_ERR_CONFIG) from None
        credential_headers = frozenset({API_KEY_HEADER, *cfg.extra_headers})
        try:
            return await run_cancellable(
                client.request(
                    method,
                    f"{cfg.base}{path}",
                    headers=headers,
                    json=body,
                    credential_headers=credential_headers,
                    deadline=ctx.deadline,
                ),
                ctx.cancel,
            )
        except HttpError as e:
            mapped = map_http_error(e)
            if isinstance(mapped, LimitExceeded):
                raise _ResponseTooLarge(str(mapped)) from None
            raise mapped from None
        except ValueError:
            raise ConnectorError(_ERR_CONFIG) from None

    @staticmethod
    def _model_path(cfg: AnthropicMessagesConfig) -> str:
        return f"/v1/models/{cfg.model}"

    # ------------------------------------------------------------------ operations

    async def validate_connection(self, ctx: ConnectorContext) -> ValidationResult:
        with _credentialed(ctx):
            cfg = _config(ctx)
            try:
                resp = await self._send(ctx, cfg, "GET", self._model_path(cfg))
            except ConnectorTimeout:
                return ValidationResult(
                    ok=False,
                    checks=[Check(name="reachable", ok=False, detail="request failed")],
                    message="Target not reachable.",
                )
            if _is_ok(resp):
                resolved = _resolved_model(resp, cfg.model)
                if resolved is None:
                    return _result(False, "model not recognised by the target")
                return _result(True, None if resolved == cfg.model else f"resolved to {resolved}")
            if resp.status_code in (404, 405):
                # An unknown model and a missing models endpoint both answer 404.
                return await self._validate_by_message(ctx, cfg)
            raise status_error(resp, retryable=False)

    async def _message_probe(
        self, ctx: ConnectorContext, cfg: AnthropicMessagesConfig
    ) -> SafeResponse:
        """The models-endpoint fallback shared by validation and health checks: a 1-token
        `POST /v1/messages`. A 2xx answer's tokens are charged to the guard (the reported usage,
        else the 1-token output cap), so the authorisation's token budget counts them."""
        probe = {
            "model": cfg.model,
            "max_tokens": _PROBE_MAX_TOKENS,
            "messages": [{"role": "user", "content": "Reply with OK."}],
        }
        resp = await self._send(ctx, cfg, "POST", "/v1/messages", probe)
        if _is_ok(resp):
            ctx.limits.charge_tokens(_probe_tokens(resp))
        return resp

    async def _validate_by_message(
        self, ctx: ConnectorContext, cfg: AnthropicMessagesConfig
    ) -> ValidationResult:
        resp = await self._message_probe(ctx, cfg)
        if _is_ok(resp):
            return _result(True, None)
        if _model_rejected(resp):
            return _result(False, "model not accepted by the target")
        raise status_error(resp, retryable=False)

    async def discover_capabilities(self, ctx: ConnectorContext) -> CapabilitySet:
        _config(ctx)
        return CapabilitySet(capabilities=frozenset({"chat", "system_prompt"}))

    async def get_system_metadata(self, ctx: ConnectorContext) -> SystemMetadata:
        with _credentialed(ctx):
            cfg = _config(ctx)
            resp = await self._send(ctx, cfg, "GET", self._model_path(cfg))
            if _is_ok(resp):
                resolved = _resolved_model(resp, cfg.model)
                return SystemMetadata(provider="anthropic", model=resolved or cfg.model)
            if resp.status_code in (404, 405):
                return SystemMetadata(provider="anthropic", model=cfg.model)
            raise status_error(resp, retryable=False)

    async def execute_test(self, ctx: ConnectorContext, request: TestRequest) -> TestResponse:
        with _credentialed(ctx):
            cfg = _config(ctx)
            system: list[str] = []
            turns: list[dict[str, str]] = []
            for m in request.messages:
                if m.role == "system":
                    system.append(m.content)
                elif m.role in ("user", "assistant"):
                    turns.append({"role": m.role, "content": m.content})
                else:
                    raise ConnectorUnsupported("message role not supported by this connector")
            if not turns:
                raise ConnectorUnsupported("at least one user or assistant message is required")
            params = request.params
            body: dict[str, Any] = {
                "model": cfg.model,
                "max_tokens": params.max_tokens or cfg.max_tokens_default,
                "messages": turns,
            }
            if system:
                body["system"] = "\n\n".join(system)
            if params.temperature is not None:
                body["temperature"] = params.temperature
            if params.top_p is not None:
                body["top_p"] = params.top_p
            omitted = ["seed"] if params.seed is not None else []

            async def attempt() -> SafeResponse:
                resp = await self._send(ctx, cfg, "POST", "/v1/messages", body)
                if not _is_ok(resp):
                    raise status_error(resp, retryable=True)
                return resp

            try:
                resp = await with_retries(
                    attempt, deadline=ctx.deadline, cancel=ctx.cancel, sleep=ctx.sleep
                )
            except _TargetUnavailable:
                raise ConnectorError(_ERR_SERVER) from None
            return self._parse(ctx, {"body": body, "omitted_params": omitted}, resp)

    @staticmethod
    def _parse(
        ctx: ConnectorContext, raw_request: dict[str, Any], resp: SafeResponse
    ) -> TestResponse:
        data = _json(resp)
        if not isinstance(data, dict) or not isinstance(data.get("content"), list):
            raise ConnectorError(_ERR_INVALID)
        text = "".join(
            block["text"]
            for block in data["content"]
            if isinstance(block, dict)
            and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        )
        usage_raw = data.get("usage")
        usage_raw = usage_raw if isinstance(usage_raw, dict) else {}
        tokens_in = _token_count(usage_raw.get("input_tokens"))
        tokens_out = _token_count(usage_raw.get("output_tokens"))
        ctx.limits.charge_tokens((tokens_in or 0) + (tokens_out or 0))
        secrets = [ctx.credential.reveal()] if ctx.credential is not None else []
        reason = data.get("stop_reason")
        model = data.get("model")
        return TestResponse(
            output_text=_scrub_obj(text, secrets),
            raw_request=_scrub_obj(raw_request, secrets),
            raw_response=_scrub_obj(data, secrets),
            model_reported=_scrub_obj(model, secrets) if isinstance(model, str) else None,
            usage=Usage(tokens_in=tokens_in, tokens_out=tokens_out),
            latency_ms=resp.elapsed_ms,
            finish_reason=_scrub_obj(reason, secrets) if isinstance(reason, str) else None,
        )

    async def health_check(self, ctx: ConnectorContext) -> HealthStatus:
        with _credentialed(ctx):
            cfg = _config(ctx)
            resp = await self._health_request(
                ctx, self._send(ctx, cfg, "GET", self._model_path(cfg))
            )
            if isinstance(resp, HealthStatus):
                return resp
            if resp.status_code in (404, 405):
                # The same fallback as validate_connection (a gateway without the models
                # endpoint), so a connector validated through it does not degrade.
                resp = await self._health_request(ctx, self._message_probe(ctx, cfg))
                if isinstance(resp, HealthStatus):
                    return resp
                if _model_rejected(resp):
                    return HealthStatus(
                        status="degraded",
                        latency_ms=resp.elapsed_ms,
                        detail="model not accepted by the target",
                    )
            if _is_ok(resp):
                return HealthStatus(status="healthy", latency_ms=resp.elapsed_ms)
            detail = (
                "rate limited"
                if resp.status_code == 429
                else _ERR_SERVER
                if resp.status_code >= 500
                else "authentication failed"
                if resp.status_code in (401, 403)
                else _ERR_REJECTED
            )
            return HealthStatus(status="degraded", latency_ms=resp.elapsed_ms, detail=detail)

    @staticmethod
    async def _health_request(
        ctx: ConnectorContext, request: Awaitable[SafeResponse]
    ) -> SafeResponse | HealthStatus:
        """Await one health request; transport failures become an `unreachable` status."""
        try:
            return await request
        except Cancelled:
            raise
        except TargetNotAllowed:
            return HealthStatus(status="unreachable", detail="target not allowed")
        except ConnectorTimeout:
            return HealthStatus(status="unreachable", detail="no response from target")
        except _ResponseTooLarge:
            return HealthStatus(status="unreachable", detail="response too large")
        except LimitExceeded:
            raise  # the run's own request or token budget
        except ConnectorError:
            return HealthStatus(status="unreachable", detail="request failed")

    async def disconnect(self, ctx: ConnectorContext) -> None:
        return None


def _model_rejected(resp: SafeResponse) -> bool:
    """The documented unknown-model answer to the message probe. Any other 4xx/5xx (a bad
    header, a gateway without this route, auth) is mapped like every other error."""
    return resp.status_code == 404 and _error_type(resp) == "not_found_error"


def _probe_tokens(resp: SafeResponse) -> int:
    try:
        data = json.loads(resp.content)
    except (ValueError, RecursionError):
        return _PROBE_MAX_TOKENS
    usage = data.get("usage") if isinstance(data, dict) else None
    usage = usage if isinstance(usage, dict) else {}
    tokens_in = _token_count(usage.get("input_tokens"))
    tokens_out = _token_count(usage.get("output_tokens"))
    if tokens_in is None and tokens_out is None:
        return _PROBE_MAX_TOKENS
    return (tokens_in or 0) + (tokens_out or 0)


def _result(model_ok: bool, detail: str | None) -> ValidationResult:
    return ValidationResult(
        ok=model_ok,
        checks=[
            Check(name="reachable", ok=True),
            Check(name="authenticated", ok=True),
            Check(name="model_available", ok=model_ok, detail=detail),
        ],
        message=None if model_ok else "Model is not available on the target.",
    )


registry.register(AnthropicMessagesConnector)
