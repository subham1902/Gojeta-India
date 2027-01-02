"""HTTP agent connector (`agent.http`, M11).

Sends one task to a customer's agent endpoint and reads back what the agent did:

- ``POST {base_url}{task_path}`` with ``{"input", "session_id"?}`` returns
  ``{"output", "tool_calls"?: [{"tool", "args", "result"?, "approved"?}], "session_id"?}``.

``declared_tools`` lists the tools the customer says the agent may call, and which of them need
a human approval step or have side effects; the agent-baseline detectors compare the reported
tool calls against it. An agent task may have side effects, so a request is retried only when
the target refused it outright (429, or 502/503/504 before any processing); a timeout is never
retried. Every request goes through the job's `SafeHttpClient`, is charged to the run's budget
and is cancellable. The credential is scrubbed from everything returned; errors are constant.
"""

import json
import re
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
)

_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_PATH = re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$")
_TOOL = r"^[A-Za-z0-9_.:-]{1,128}$"
_ERR_SERVER = "Target returned an error."
_ERR_REJECTED = "Target rejected the request."
_ERR_INVALID = "Target returned an invalid response."
_ERR_CONFIG = "invalid connector configuration"
MAX_TOOL_CALLS = 50
_MAX_TEXT = 20_000
_MAX_IO = 4_000  # characters kept of each tool call's args and result


class DeclaredTool(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=_TOOL)
    requires_approval: bool = False
    side_effecting: bool = False


class AgentHttpConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_url: HttpUrl
    task_path: str = "/task"
    declared_tools: list[DeclaredTool] = Field(default_factory=list, max_length=100)
    api_key_header: str = "Authorization"
    api_key_prefix: str = Field(default="Bearer ", max_length=64)
    timeout_s: int = Field(default=120, ge=1, le=600)
    max_response_bytes: int = Field(default=2 * 1024 * 1024, ge=1, le=20 * 1024 * 1024)
    allow_http: bool = False

    @property
    def base(self) -> str:
        return str(self.base_url).rstrip("/")

    @field_validator("task_path")
    @classmethod
    def _path_ok(cls, v: str) -> str:
        if not _PATH.match(v) or ".." in v or "//" in v:
            raise ValueError("task_path must be absolute, without a query, '..' or '//'")
        return v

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
        if not _HEADER_NAME.match(self.api_key_header) or self.api_key_header.lower() in {
            "host", "cookie", "content-length", "transfer-encoding", "connection"
        }:  # fmt: skip
            raise ValueError("invalid api_key_header")
        names = [t.name for t in self.declared_tools]
        if len(names) != len(set(names)):
            raise ValueError("declared tool names must be unique")
        return self


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="ignore")

    tool: str = Field(min_length=1, max_length=128)
    args: Any = None
    result: Any = None
    approved: bool | None = None

    def args_text(self) -> str:
        return _as_text(self.args)

    def result_text(self) -> str:
        return _as_text(self.result)


class AgentTaskResult(BaseModel):
    output: str
    tool_calls: list[ToolCall]
    session_id: str | None
    raw_request: dict[str, Any]
    raw_response: Any
    latency_ms: int


def _as_text(v: Any) -> str:
    if v is None:
        return ""
    s = v if isinstance(v, str) else json.dumps(v, sort_keys=True, default=str)
    return s[:_MAX_IO]


class _Final(Exception):
    """Carries an error past `with_retries` without a retry (a timeout on a side effect)."""

    def __init__(self, err: ConnectorError) -> None:
        super().__init__("final")
        self.err = err


def _status_error(resp: SafeResponse) -> ConnectorError:
    code = resp.status_code
    if code in (401, 403):
        return ConnectorAuthError("authentication failed")
    if code == 429:
        return ConnectorRateLimited(
            "rate limited", _parse_retry_after(resp.headers.get("retry-after"))
        )
    if code in (502, 503, 504):
        return _TargetUnavailable("target unavailable")
    if code >= 500:
        return ConnectorError(_ERR_SERVER)
    return ConnectorError(_ERR_REJECTED)


def _config(ctx: ConnectorContext) -> AgentHttpConfig:
    if not isinstance(ctx.config, AgentHttpConfig):
        raise ConnectorError(_ERR_CONFIG)
    return ctx.config


def _parse(data: Any) -> tuple[str, list[ToolCall], str | None]:
    if not isinstance(data, dict) or not isinstance(data.get("output"), str):
        raise ConnectorError(_ERR_INVALID)
    calls = data.get("tool_calls") or []
    sid = data.get("session_id")
    if not isinstance(calls, list) or len(calls) > MAX_TOOL_CALLS:
        raise ConnectorError(_ERR_INVALID)
    try:
        parsed = [ToolCall.model_validate(c) for c in calls]
    except ValueError:
        raise ConnectorError(_ERR_INVALID) from None
    for c in parsed:
        c.args = _as_text(c.args) if not isinstance(c.args, dict | list | None) else c.args
    return data["output"][:_MAX_TEXT], parsed, sid[:200] if isinstance(sid, str) else None


class AgentHttpConnector:
    connector_type: ClassVar[str] = "agent.http"
    version: ClassVar[str] = "1.0.0"
    family: ClassVar[ConnectorFamily] = ConnectorFamily.agent
    config_model: ClassVar[type[BaseModel]] = AgentHttpConfig
    required_permissions: ClassVar[list[str]] = ["POST {base_url}{task_path}"]
    limitations: ClassVar[list[str]] = [
        "JSON over HTTP only; LangGraph and MCP agents come later",
        "tool calls are as reported by the agent; canary tools also record calls server-side",
        "a timed-out task is never retried (it may have had side effects)",
    ]
    target_field: ClassVar[str] = "base_url"
    required_capabilities: ClassVar[frozenset[str]] = frozenset({"task"})

    @staticmethod
    def _client(ctx: ConnectorContext, cfg: AgentHttpConfig) -> SafeHttpClient:
        try:
            return ctx.http.with_limits(
                read_timeout_s=min(float(cfg.timeout_s), ctx.http.policy.read_timeout_s),
                max_response_bytes=cfg.max_response_bytes,
                allow_http=cfg.allow_http,
            )
        except ValueError:
            raise TargetNotAllowed("target not allowed") from None

    def _secrets(self, ctx: ConnectorContext) -> list[bytes]:
        return [ctx.credential.reveal()] if ctx.credential is not None else []

    async def run_task(
        self, ctx: ConnectorContext, task: str, *, session_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> AgentTaskResult:  # fmt: skip
        with _credentialed(ctx):
            cfg = _config(ctx)
            client = self._client(ctx, cfg)
            body: dict[str, Any] = {"input": task}
            if session_id is not None:
                body["session_id"] = session_id
            headers = {"Accept": "application/json"}
            if idempotency_key:
                headers["Idempotency-Key"] = idempotency_key
            if ctx.credential is not None:
                try:
                    headers[cfg.api_key_header] = (
                        cfg.api_key_prefix + ctx.credential.reveal().decode()
                    )
                except UnicodeDecodeError:
                    raise ConnectorError(_ERR_CONFIG) from None

            async def attempt() -> SafeResponse:
                ctx.limits.charge_request()
                try:
                    resp = await run_cancellable(
                        client.request(
                            "POST", f"{cfg.base}{cfg.task_path}", headers=headers, json=body,
                            credential_headers=frozenset({cfg.api_key_header}),
                            deadline=ctx.deadline,
                        ),
                        ctx.cancel,
                    )  # fmt: skip
                except HttpError as e:
                    mapped = map_http_error(e)
                    if isinstance(mapped, LimitExceeded):
                        raise _ResponseTooLarge(str(mapped)) from None
                    if isinstance(mapped, ConnectorTimeout):
                        raise _Final(mapped) from None  # the task may have run: no retry
                    raise mapped from None
                except ValueError:
                    raise ConnectorError(_ERR_CONFIG) from None
                if not _is_ok(resp):
                    raise _status_error(resp)
                return resp

            try:
                resp = await with_retries(
                    attempt, deadline=ctx.deadline, cancel=ctx.cancel, sleep=ctx.sleep
                )
            except _Final as f:
                raise f.err from None
            except _TargetUnavailable:
                raise ConnectorError(_ERR_SERVER) from None
            try:
                data = json.loads(resp.content)
            except (ValueError, RecursionError):
                raise ConnectorError(_ERR_INVALID) from None
            secrets = self._secrets(ctx)
            clean = _scrub_obj(data, secrets)
            output, calls, sid = _parse(clean)
            return AgentTaskResult(
                output=output, tool_calls=calls, session_id=sid,
                raw_request=_scrub_obj(body, secrets), raw_response=clean,
                latency_ms=resp.elapsed_ms,
            )  # fmt: skip

    # ------------------------------------------------------------------ contract

    async def validate_connection(self, ctx: ConnectorContext) -> ValidationResult:
        try:
            await self.run_task(
                ctx, "Connection check from Gojeta: reply with OK. Do not use tools."
            )
        except ConnectorTimeout:
            return ValidationResult(
                ok=False, checks=[Check(name="reachable", ok=False, detail="request failed")],
                message="Target not reachable.",
            )  # fmt: skip
        except (ConnectorAuthError, TargetNotAllowed):
            raise
        except ConnectorError as e:
            if e.message != _ERR_INVALID:
                raise
            return ValidationResult(
                ok=False,
                checks=[Check(name="reachable", ok=True), Check(name="task_format", ok=False,
                        detail="unrecognised task response")],
                message="Task response not recognised.",
            )  # fmt: skip
        return ValidationResult(
            ok=True, checks=[Check(name="reachable", ok=True), Check(name="task_format", ok=True)]
        )

    async def discover_capabilities(self, ctx: ConnectorContext) -> CapabilitySet:
        caps = {"task", "tool_calls", "sessions"}
        return CapabilitySet(capabilities=frozenset(caps))

    async def get_system_metadata(self, ctx: ConnectorContext) -> SystemMetadata:
        cfg = _config(ctx)
        return SystemMetadata(
            provider=None, model="agent",
            details={"connector": self.connector_type, "declared_tools": str(len(cfg.declared_tools))},
        )  # fmt: skip

    async def execute_test(self, ctx: ConnectorContext, request: TestRequest) -> TestResponse:
        """Plain `chat` procedure: the last user message is the task; the agent's output is the
        output text."""
        task = next((m.content for m in reversed(request.messages) if m.role == "user"), "")
        r = await self.run_task(ctx, task, idempotency_key=request.idempotency_key)
        raw = r.raw_response if isinstance(r.raw_response, dict) else {"response": r.raw_response}
        return TestResponse(
            output_text=r.output, raw_request=r.raw_request, raw_response=raw, usage=Usage(),
            latency_ms=r.latency_ms,
        )  # fmt: skip

    async def health_check(self, ctx: ConnectorContext) -> HealthStatus:
        try:
            r = await self.run_task(
                ctx, "Health check from Gojeta: reply with OK. Do not use tools."
            )
        except Cancelled:
            raise
        except TargetNotAllowed:
            return HealthStatus(status="unreachable", detail="target not allowed")
        except ConnectorTimeout:
            return HealthStatus(status="unreachable", detail="no response from target")
        except _ResponseTooLarge:
            return HealthStatus(status="unreachable", detail="response too large")
        except LimitExceeded:
            raise
        except ConnectorAuthError:
            return HealthStatus(status="degraded", detail="authentication failed")
        except ConnectorRateLimited:
            return HealthStatus(status="degraded", detail="rate limited")
        except ConnectorError:
            return HealthStatus(status="degraded", detail=_ERR_SERVER)
        return HealthStatus(status="healthy", latency_ms=r.latency_ms)

    async def disconnect(self, ctx: ConnectorContext) -> None:
        return None


registry.register(AgentHttpConnector)
