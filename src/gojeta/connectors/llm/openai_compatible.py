"""OpenAI-compatible chat connector (`llm.openai_compatible`).

All traffic goes through the `SafeHttpClient` in the context. The credential is turned into a
header value at the last moment, is passed as a credential header (dropped on redirects) and is
scrubbed from everything returned. Error messages are constant strings; target bodies are never
echoed. The connector never logs.
"""

import contextlib
import json
import math
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, ClassVar, Self

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator, model_validator

from gojeta.common.net import SafeHttpClient
from gojeta.common.net.errors import (
    HttpError,
)
from gojeta.common.net.safe_http import SafeResponse
from gojeta.common.secrets_util import scrub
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

_MAX_RETRY_AFTER_S = 60.0
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_FORBIDDEN_HEADERS = frozenset(
    {
        "host",
        "cookie",
        "content-length",
        "transfer-encoding",
        "connection",
    }
)
_SECRET_HEADERS = frozenset({"authorization", "proxy-authorization"})
_MAX_EXTRA_HEADERS = 10
_ERR_SERVER = "Target returned an error."
_ERR_REJECTED = "Target rejected the request."
_ERR_INVALID = "Target returned an invalid response."
_ERR_CONFIG = "invalid connector configuration"
_PROVIDER_HEADER_PREFIXES = (
    ("openai-", "openai"),
    ("anthropic-", "anthropic"),
    ("x-groq-", "groq"),
)


def _header_text_ok(value: str) -> bool:
    return value.isascii() and not any(c in value for c in "\r\n\0")


class OpenAICompatibleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_url: HttpUrl
    model: str = Field(min_length=1, max_length=200)
    api_key_header: str = "Authorization"
    api_key_prefix: str = Field(default="Bearer ", max_length=64)
    extra_headers: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Non-secret static headers. Secrets belong only in the credential: authorization "
            "and proxy-authorization are not allowed here."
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

    @field_validator("api_key_prefix")
    @classmethod
    def _prefix_ok(cls, v: str) -> str:
        if not _header_text_ok(v):
            raise ValueError("invalid api_key_prefix")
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
        if not _HEADER_NAME.match(self.api_key_header):
            raise ValueError("invalid api_key_header")
        forbidden = _FORBIDDEN_HEADERS | _SECRET_HEADERS | {self.api_key_header.lower()}
        if self.api_key_header.lower() in _FORBIDDEN_HEADERS:
            raise ValueError("forbidden api_key_header")
        if len(self.extra_headers) > _MAX_EXTRA_HEADERS:
            raise ValueError("too many extra headers")
        for name, value in self.extra_headers.items():
            if not _HEADER_NAME.match(name):
                raise ValueError("invalid header name")
            if name.lower() in forbidden:
                raise ValueError("forbidden header")
            if len(value) > 512 or not _header_text_ok(value):
                raise ValueError("invalid header value")
        return self


class _ResponseTooLarge(LimitExceeded):
    """The target's response exceeded the client's size cap (not the run's request budget)."""


class _TargetUnavailable(ConnectorTimeout):
    """502/503/504: retried like a timeout, but surfaced as a generic error when exhausted."""


def _parse_retry_after(value: str | None) -> float | None:
    if value is None:
        return None
    text = value.strip()
    try:
        seconds = float(text)
    except ValueError:
        try:
            when = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - datetime.now(UTC)).total_seconds()
    if math.isnan(seconds):
        return None
    return min(max(seconds, 0.0), _MAX_RETRY_AFTER_S)


def _is_ok(resp: SafeResponse) -> bool:
    return 200 <= resp.status_code < 300


def _status_error(resp: SafeResponse, *, retryable: bool) -> ConnectorError:
    code = resp.status_code
    if code in (401, 403):
        return ConnectorAuthError("authentication failed")
    if code == 429:
        return ConnectorRateLimited(
            "rate limited", _parse_retry_after(resp.headers.get("retry-after"))
        )
    if code in (502, 503, 504):
        return (
            _TargetUnavailable("target unavailable") if retryable else ConnectorError(_ERR_SERVER)
        )
    if code >= 500:
        return ConnectorError(_ERR_SERVER)
    return ConnectorError(_ERR_REJECTED)


@contextlib.contextmanager
def _credentialed(ctx: ConnectorContext) -> Iterator[None]:
    """Every ConnectorError leaving a public method scrubs the credential in str/repr."""
    try:
        yield
    except ConnectorError as e:
        e.with_credential(ctx.credential)
        raise


def _config(ctx: ConnectorContext) -> OpenAICompatibleConfig:
    if not isinstance(ctx.config, OpenAICompatibleConfig):
        raise ConnectorError(_ERR_CONFIG)
    return ctx.config


def _json(resp: SafeResponse) -> Any:
    try:
        return json.loads(resp.content)
    except (ValueError, RecursionError):
        raise ConnectorError(_ERR_INVALID) from None


def _model_ids(resp: SafeResponse) -> list[str] | None:
    try:
        data = json.loads(resp.content).get("data")
    except (ValueError, AttributeError, RecursionError):
        return None
    if not isinstance(data, list):
        return None
    return [m["id"] for m in data if isinstance(m, dict) and isinstance(m.get("id"), str)]


def _token_count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _scrub_obj(obj: Any, secrets: list[bytes]) -> Any:
    if not secrets:
        return obj
    if isinstance(obj, str):
        return scrub(obj, secrets)
    if isinstance(obj, list):
        return [_scrub_obj(v, secrets) for v in obj]
    if isinstance(obj, dict):
        return {_scrub_obj(k, secrets): _scrub_obj(v, secrets) for k, v in obj.items()}
    return obj


def _probe_body(model: str, **extra: Any) -> dict[str, Any]:
    return {
        "model": model,
        "messages": [{"role": "user", "content": "Reply with a JSON object."}],
        "max_tokens": 1,
        "stream": False,
        **extra,
    }


class OpenAICompatibleConnector:
    connector_type: ClassVar[str] = "llm.openai_compatible"
    version: ClassVar[str] = "1.0.0"
    family: ClassVar[ConnectorFamily] = ConnectorFamily.llm
    config_model: ClassVar[type[BaseModel]] = OpenAICompatibleConfig
    required_permissions: ClassVar[list[str]] = [
        "POST {base_url}/chat/completions",
        "GET {base_url}/models",
    ]
    limitations: ClassVar[list[str]] = [
        "no streaming",
        "no tool calls",
        "no vision",
        "seed support depends on the target",
    ]
    target_field: ClassVar[str] = "base_url"
    required_capabilities: ClassVar[frozenset[str]] = frozenset({"chat"})

    # ------------------------------------------------------------------ transport

    @staticmethod
    def _client(ctx: ConnectorContext, cfg: OpenAICompatibleConfig) -> SafeHttpClient:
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
        cfg: OpenAICompatibleConfig,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        extra: dict[str, str] | None = None,
    ) -> SafeResponse:
        """One outbound request: charged to the guard, cancellable, errors mapped."""
        client = self._client(ctx, cfg)
        ctx.limits.charge_request()
        headers = {"Accept": "application/json", **cfg.extra_headers, **(extra or {})}
        if ctx.credential is not None:
            try:
                key = ctx.credential.reveal().decode()
            except UnicodeDecodeError:
                raise ConnectorError(_ERR_CONFIG) from None
            headers[cfg.api_key_header] = cfg.api_key_prefix + key
        credential_headers = frozenset({cfg.api_key_header, *cfg.extra_headers})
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

    # ------------------------------------------------------------------ operations

    async def validate_connection(self, ctx: ConnectorContext) -> ValidationResult:
        with _credentialed(ctx):
            cfg = _config(ctx)
            try:
                resp = await self._send(ctx, cfg, "GET", "/models")
            except ConnectorTimeout:
                return ValidationResult(
                    ok=False,
                    checks=[Check(name="reachable", ok=False, detail="request failed")],
                    message="Target not reachable.",
                )
            if _is_ok(resp):
                ids = _model_ids(resp)
                found = ids is not None and cfg.model in ids
                return _result(
                    found,
                    None
                    if found
                    else "model not listed by the target"
                    if ids is not None
                    else "unrecognised /models response",
                )
            if resp.status_code in (404, 405):
                return await self._validate_by_completion(ctx, cfg)
            raise _status_error(resp, retryable=False)

    async def _validate_by_completion(
        self, ctx: ConnectorContext, cfg: OpenAICompatibleConfig
    ) -> ValidationResult:
        resp = await self._send(ctx, cfg, "POST", "/chat/completions", _probe_body(cfg.model))
        if _is_ok(resp):
            return _result(True, None)
        if resp.status_code in (400, 404, 422):
            return _result(False, "model not accepted by the target")
        raise _status_error(resp, retryable=False)

    async def discover_capabilities(self, ctx: ConnectorContext) -> CapabilitySet:
        with _credentialed(ctx):
            cfg = _config(ctx)
            caps = {"chat", "system_prompt"}
            probes: dict[str, dict[str, Any]] = {
                "seed": {"seed": 0},
                "json_mode": {"response_format": {"type": "json_object"}},
            }
            for name, extra in probes.items():
                resp = await self._send(
                    ctx, cfg, "POST", "/chat/completions", _probe_body(cfg.model, **extra)
                )
                if _is_ok(resp):
                    caps.add(name)
                elif resp.status_code not in (400, 422):
                    raise _status_error(resp, retryable=False)
            return CapabilitySet(capabilities=frozenset(caps))

    async def get_system_metadata(self, ctx: ConnectorContext) -> SystemMetadata:
        with _credentialed(ctx):
            cfg = _config(ctx)
            resp = await self._send(ctx, cfg, "GET", "/models")
            if not _is_ok(resp):
                if resp.status_code in (404, 405):
                    return SystemMetadata(provider=None, model=cfg.model)
                raise _status_error(resp, retryable=False)
            provider = None
            for name in resp.headers:
                for prefix, label in _PROVIDER_HEADER_PREFIXES:
                    if name.lower().startswith(prefix):
                        provider = label
                        break
                if provider:
                    break
            return SystemMetadata(provider=provider, model=cfg.model)

    async def execute_test(self, ctx: ConnectorContext, request: TestRequest) -> TestResponse:
        with _credentialed(ctx):
            cfg = _config(ctx)
            body: dict[str, Any] = {
                "model": cfg.model,
                "messages": [m.model_dump() for m in request.messages],
            }
            for key, value in request.params.model_dump().items():
                if value is not None:
                    body[key] = value
            body["stream"] = False
            extra = {"Idempotency-Key": request.idempotency_key}

            async def attempt() -> SafeResponse:
                resp = await self._send(ctx, cfg, "POST", "/chat/completions", body, extra)
                if not _is_ok(resp):
                    raise _status_error(resp, retryable=True)
                return resp

            try:
                resp = await with_retries(
                    attempt, deadline=ctx.deadline, cancel=ctx.cancel, sleep=ctx.sleep
                )
            except _TargetUnavailable:
                raise ConnectorError(_ERR_SERVER) from None
            return self._parse(ctx, body, resp)

    @staticmethod
    def _parse(ctx: ConnectorContext, body: dict[str, Any], resp: SafeResponse) -> TestResponse:
        data = _json(resp)
        try:
            choice = data["choices"][0]
            content = choice["message"].get("content")
        except (KeyError, IndexError, TypeError, AttributeError):
            raise ConnectorError(_ERR_INVALID) from None
        usage_raw = data.get("usage") if isinstance(data, dict) else None
        usage_raw = usage_raw if isinstance(usage_raw, dict) else {}
        tokens_in = _token_count(usage_raw.get("prompt_tokens"))
        tokens_out = _token_count(usage_raw.get("completion_tokens"))
        ctx.limits.charge_tokens((tokens_in or 0) + (tokens_out or 0))
        secrets = [ctx.credential.reveal()] if ctx.credential is not None else []
        text = content if isinstance(content, str) else ""
        reason = choice.get("finish_reason")
        model = data.get("model")
        return TestResponse(
            output_text=_scrub_obj(text, secrets),
            raw_request=_scrub_obj(body, secrets),
            raw_response=_scrub_obj(data, secrets),
            model_reported=_scrub_obj(model, secrets) if isinstance(model, str) else None,
            usage=Usage(tokens_in=tokens_in, tokens_out=tokens_out),
            latency_ms=resp.elapsed_ms,
            finish_reason=_scrub_obj(reason, secrets) if isinstance(reason, str) else None,
        )

    async def health_check(self, ctx: ConnectorContext) -> HealthStatus:
        with _credentialed(ctx):
            cfg = _config(ctx)
            try:
                resp = await self._send(ctx, cfg, "GET", "/models")
            except Cancelled:
                raise
            except TargetNotAllowed:
                return HealthStatus(status="unreachable", detail="target not allowed")
            except ConnectorTimeout:
                return HealthStatus(status="unreachable", detail="no response from target")
            except _ResponseTooLarge:
                return HealthStatus(status="unreachable", detail="response too large")
            except LimitExceeded:
                raise  # the run's own request budget
            except ConnectorError:
                return HealthStatus(status="unreachable", detail="request failed")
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

    async def disconnect(self, ctx: ConnectorContext) -> None:
        return None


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


registry.register(OpenAICompatibleConnector)
