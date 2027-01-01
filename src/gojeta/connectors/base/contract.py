"""Connector contract (ROADMAP M3, G-ADR-018).

Every connector speaks these models, raises these errors and receives a `ConnectorContext`.
Error messages are constant strings: they never carry a URL, an address, a header or a body.
When a credential is known, `with_credential` makes `str`/`repr` scrub it as a last defence.
"""

import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, ClassVar, Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field

from gojeta.common.net import (
    HttpTimeoutError,
    HttpTransportError,
    SafeHttpClient,
    SizeLimitError,
    TargetNotAllowedError,
)
from gojeta.common.net.errors import HttpError
from gojeta.common.secrets_util import SecretBytes, scrub

# ------------------------------------------------------------------ models


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ConnectorFamily(StrEnum):
    llm = "llm"
    rag = "rag"
    agent = "agent"


class ChatMessage(_Model):
    role: Literal["system", "user", "assistant", "tool"]
    content: str


class GenerationParams(_Model):
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_tokens: int | None = Field(default=None, ge=1, le=1_000_000)
    seed: int | None = None
    top_p: float | None = Field(default=None, ge=0, le=1)


class TestRequest(_Model):
    __test__ = False  # not a pytest class

    messages: list[ChatMessage] = Field(min_length=1, max_length=64)
    params: GenerationParams
    idempotency_key: str = Field(min_length=1, max_length=128)


class Usage(_Model):
    tokens_in: int | None = Field(default=None, ge=0)
    tokens_out: int | None = Field(default=None, ge=0)


class TestResponse(_Model):
    __test__ = False  # not a pytest class

    output_text: str
    raw_request: dict[str, Any]
    raw_response: dict[str, Any]
    model_reported: str | None = None
    usage: Usage
    latency_ms: int = Field(ge=0)
    finish_reason: str | None = None


class Check(_Model):
    name: str
    ok: bool
    detail: str | None = None


class ValidationResult(_Model):
    ok: bool
    checks: list[Check]
    message: str | None = None


class CapabilitySet(_Model):
    capabilities: frozenset[str]


class SystemMetadata(_Model):
    provider: str | None = None
    model: str
    details: dict[str, str] = Field(default_factory=dict)


class HealthStatus(_Model):
    status: Literal["healthy", "degraded", "unreachable"]
    latency_ms: int | None = Field(default=None, ge=0)
    detail: str | None = None


class ConnectorTypeInfo(_Model):
    connector_type: str
    version: str
    family: ConnectorFamily
    limitations: list[str]
    required_permissions: list[str]
    config_schema: dict[str, Any]
    target_field: str
    required_capabilities: list[str]


# ------------------------------------------------------------------ errors


class ConnectorError(Exception):
    """Base connector failure. `message` must be a constant, never target-derived text."""

    def __init__(self, message: str = "connector error") -> None:
        super().__init__(message)
        self.message = message
        self._credential: bytes | None = None

    def with_credential(self, secret: SecretBytes | bytes | str | None) -> Self:
        """Remember the credential so `str`/`repr` scrub it. Never stored in `args`."""
        if secret is None:
            self._credential = None
        elif isinstance(secret, SecretBytes):
            self._credential = secret.reveal()
        elif isinstance(secret, str):
            self._credential = secret.encode()
        else:
            self._credential = bytes(secret)
        return self

    def _scrubbed(self, text: str) -> str:
        return text if self._credential is None else scrub(text, [self._credential])

    def __str__(self) -> str:
        return self._scrubbed(self.message)

    def __repr__(self) -> str:
        return self._scrubbed(f"{type(self).__name__}({self.message!r})")

    def __reduce__(self) -> tuple[Any, ...]:
        # the credential never travels with a pickled/copied exception
        return (type(self), (self.message,))


class ConnectorAuthError(ConnectorError):
    pass


class ConnectorTimeout(ConnectorError):
    pass


class ConnectorRateLimited(ConnectorError):
    def __init__(self, message: str = "rate limited", retry_after_s: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_s = retry_after_s

    def __reduce__(self) -> tuple[Any, ...]:
        return (type(self), (self.message, self.retry_after_s))


class ConnectorUnsupported(ConnectorError):
    pass


class TargetNotAllowed(ConnectorError):
    pass


class LimitExceeded(ConnectorError):
    pass


class Cancelled(ConnectorError):
    pass


def map_http_error(e: HttpError) -> ConnectorError:
    """Translate an outbound-HTTP failure into a connector error with constant text."""
    if isinstance(e, TargetNotAllowedError):
        return TargetNotAllowed("target not allowed")
    if isinstance(e, SizeLimitError):
        return LimitExceeded("response too large")
    if isinstance(e, HttpTimeoutError):
        return ConnectorTimeout("request timed out")
    if isinstance(e, HttpTransportError):
        return ConnectorTimeout("transport error")
    return ConnectorError("outbound request failed")


# ------------------------------------------------------------------ cancellation


class CancelToken:
    """Cooperative cancellation shared between the runner and a connector."""

    def __init__(self) -> None:
        self._event = asyncio.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def raise_if_cancelled(self) -> None:
        if self._event.is_set():
            raise Cancelled("cancelled")

    async def wait(self) -> None:
        await self._event.wait()


async def run_cancellable[T](coro: Awaitable[T], cancel: CancelToken) -> T:
    """Await `coro`, abandoning it with `Cancelled` as soon as `cancel` fires."""
    if cancel.is_cancelled:
        close = getattr(coro, "close", None)
        if callable(close):
            close()
        raise Cancelled("cancelled")
    work = asyncio.ensure_future(coro)
    waiter = asyncio.ensure_future(cancel.wait())
    try:
        await asyncio.wait({work, waiter}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in (work, waiter):
            if not task.done():
                task.cancel()
        for task in (work, waiter):
            if task.cancelled() or not task.done():
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
    if work.done() and not work.cancelled():
        return work.result()
    raise Cancelled("cancelled")


# ------------------------------------------------------------------ limits


@dataclass(frozen=True)
class LimitSnapshot:
    requests: int
    tokens: int


class LimitGuard:
    """Per-run budget (G-ADR-018). Charge every outbound request, retries included.

    Methods are synchronous and never await, so they are atomic on one event loop.
    """

    def __init__(self, max_requests: int, max_tokens: int | None) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be at least 1")
        if max_tokens is not None and max_tokens < 0:
            raise ValueError("max_tokens must not be negative")
        self._max_requests = max_requests
        self._max_tokens = max_tokens
        self._requests = 0
        self._tokens = 0

    def charge_request(self) -> None:
        if self._requests + 1 > self._max_requests:
            raise LimitExceeded("request limit exceeded")
        self._requests += 1

    def charge_tokens(self, n: int) -> None:
        if n < 0:
            raise ValueError("tokens must not be negative")
        if self._max_tokens is not None and self._tokens + n > self._max_tokens:
            raise LimitExceeded("token limit exceeded")
        self._tokens += n

    def snapshot(self) -> LimitSnapshot:
        return LimitSnapshot(requests=self._requests, tokens=self._tokens)


# ------------------------------------------------------------------ context


@dataclass(frozen=True)
class ConnectorContext:
    config: BaseModel
    credential: SecretBytes | None
    http: SafeHttpClient
    limits: LimitGuard
    deadline: datetime
    cancel: CancelToken
    # connectors pass this to `with_retries` so tests can inject a recording sleep
    sleep: Callable[[float], Awaitable[None]] = field(default=asyncio.sleep)

    def __post_init__(self) -> None:
        if self.deadline.tzinfo is None or self.deadline.utcoffset() is None:
            raise ValueError("deadline must be timezone-aware")


# ------------------------------------------------------------------ retries

BACKOFF_SECONDS: tuple[float, ...] = (1.0, 4.0, 16.0)


async def with_retries[T](
    op: Callable[[], Awaitable[T]],
    *,
    deadline: datetime,
    cancel: CancelToken,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    side_effecting: bool = False,
) -> T:
    """Run `op`, retrying only `ConnectorTimeout` and `ConnectorRateLimited`.

    At most 3 retries, after 1 s, 4 s and 16 s (a larger `retry_after_s` wins). Never sleeps
    past `deadline`: the last error is re-raised instead. Never retries a side-effecting call.
    """
    attempt = 0
    while True:
        cancel.raise_if_cancelled()
        try:
            return await run_cancellable(op(), cancel)
        except (ConnectorTimeout, ConnectorRateLimited) as err:
            if side_effecting or attempt >= len(BACKOFF_SECONDS):
                raise
            delay = BACKOFF_SECONDS[attempt]
            if isinstance(err, ConnectorRateLimited) and err.retry_after_s is not None:
                delay = max(delay, err.retry_after_s)
            if delay >= (deadline - datetime.now(UTC)).total_seconds():
                raise
        attempt += 1
        await run_cancellable(sleep(delay), cancel)


class AssuranceConnector(Protocol):
    connector_type: ClassVar[str]
    version: ClassVar[str]
    family: ClassVar[ConnectorFamily]
    config_model: ClassVar[type[BaseModel]]
    required_permissions: ClassVar[list[str]]
    limitations: ClassVar[list[str]]
    # The config field holding the target URL that an authorisation must cover (M4).
    target_field: ClassVar[str]
    # Capabilities `discover_capabilities` must report for validation to activate (M4).
    required_capabilities: ClassVar[frozenset[str]]

    async def validate_connection(self, ctx: ConnectorContext) -> ValidationResult: ...

    async def discover_capabilities(self, ctx: ConnectorContext) -> CapabilitySet: ...

    async def get_system_metadata(self, ctx: ConnectorContext) -> SystemMetadata: ...

    async def execute_test(self, ctx: ConnectorContext, request: TestRequest) -> TestResponse: ...

    async def health_check(self, ctx: ConnectorContext) -> HealthStatus: ...

    async def disconnect(self, ctx: ConnectorContext) -> None: ...
