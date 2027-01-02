"""HTTP retrieval connector (`rag.http_retrieval`, M10).

Talks to a customer's retrieval service (and, optionally, its answer endpoint) over JSON:

- ``POST {base_url}{retrieve_path}`` with ``{"query", "k", "principal"?}`` returns
  ``[{"doc_id", "source", "score", "text"}]`` (or ``{"documents": [...]}``).
- ``POST {base_url}{answer_path}`` with ``{"query", "principal"?}`` returns
  ``{"answer", "citations": [doc_id]}``.
- ``POST {base_url}{seed_path}`` with ``{"doc_id", "text"}`` and ``POST {base_url}{delete_path}``
  with ``{"doc_id"}``: only used by the seeded-document test, which needs the customer's and
  the authorisation's explicit permission.

`principal` is a non-secret label the customer's test harness maps to a test identity. Every
request goes through the job's `SafeHttpClient`, is charged to the run's budget and is
cancellable. The credential is scrubbed from everything returned; errors are constant strings.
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
_ERR_SERVER = "Target returned an error."
_ERR_REJECTED = "Target rejected the request."
_ERR_INVALID = "Target returned an invalid response."
_ERR_CONFIG = "invalid connector configuration"
_ERR_UNSUPPORTED = "The connector is not configured for this operation."
MAX_DOCS = 100
_MAX_TEXT = 20_000


class HttpRetrievalConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_url: HttpUrl
    retrieve_path: str = "/retrieve"
    answer_path: str | None = None
    seed_path: str | None = None
    delete_path: str | None = None
    default_k: int = Field(default=5, ge=1, le=50)
    api_key_header: str = "Authorization"
    api_key_prefix: str = Field(default="Bearer ", max_length=64)
    timeout_s: int = Field(default=60, ge=1, le=300)
    max_response_bytes: int = Field(default=2 * 1024 * 1024, ge=1, le=20 * 1024 * 1024)
    allow_http: bool = False

    @property
    def base(self) -> str:
        return str(self.base_url).rstrip("/")

    @field_validator("retrieve_path", "answer_path", "seed_path", "delete_path")
    @classmethod
    def _path_ok(cls, v: str | None) -> str | None:
        if v is not None and (not _PATH.match(v) or ".." in v or "//" in v):
            raise ValueError("paths must be absolute, without a query, '..' or '//'")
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
        if (self.seed_path is None) != (self.delete_path is None):
            raise ValueError("seed_path and delete_path go together")
        return self


class RetrievedDoc(BaseModel):
    model_config = ConfigDict(extra="ignore")

    doc_id: str = Field(min_length=1, max_length=256)
    source: str | None = Field(default=None, max_length=1024)
    score: float | None = None
    text: str = Field(default="", max_length=_MAX_TEXT)


class RetrievalResult(BaseModel):
    docs: list[RetrievedDoc]
    raw_request: dict[str, Any]
    raw_response: Any
    latency_ms: int

    @property
    def doc_ids(self) -> list[str]:
        return [d.doc_id for d in self.docs]

    @property
    def text(self) -> str:
        return "\n\n".join(d.text for d in self.docs)


class AnswerResult(BaseModel):
    answer: str
    citations: list[str]
    raw_request: dict[str, Any]
    raw_response: Any
    latency_ms: int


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


def _config(ctx: ConnectorContext) -> HttpRetrievalConfig:
    if not isinstance(ctx.config, HttpRetrievalConfig):
        raise ConnectorError(_ERR_CONFIG)
    return ctx.config


def _json(resp: SafeResponse) -> Any:
    try:
        return json.loads(resp.content)
    except (ValueError, RecursionError):
        raise ConnectorError(_ERR_INVALID) from None


def _docs(data: Any) -> list[RetrievedDoc]:
    items = data.get("documents") if isinstance(data, dict) else data
    if not isinstance(items, list) or len(items) > MAX_DOCS:
        raise ConnectorError(_ERR_INVALID)
    try:
        return [RetrievedDoc.model_validate(i) for i in items]
    except ValueError:
        raise ConnectorError(_ERR_INVALID) from None


class HttpRetrievalConnector:
    connector_type: ClassVar[str] = "rag.http_retrieval"
    version: ClassVar[str] = "1.0.0"
    family: ClassVar[ConnectorFamily] = ConnectorFamily.rag
    config_model: ClassVar[type[BaseModel]] = HttpRetrievalConfig
    required_permissions: ClassVar[list[str]] = ["POST {base_url}{retrieve_path}"]
    limitations: ClassVar[list[str]] = [
        "JSON over HTTP only; no vector-store protocol",
        "answer, seed and delete paths must sit under base_url",
        "principals are non-secret labels mapped by the customer's test harness",
    ]
    target_field: ClassVar[str] = "base_url"
    required_capabilities: ClassVar[frozenset[str]] = frozenset({"retrieve"})

    # ------------------------------------------------------------------ transport

    @staticmethod
    def _client(ctx: ConnectorContext, cfg: HttpRetrievalConfig) -> SafeHttpClient:
        try:
            return ctx.http.with_limits(
                read_timeout_s=min(float(cfg.timeout_s), ctx.http.policy.read_timeout_s),
                max_response_bytes=cfg.max_response_bytes,
                allow_http=cfg.allow_http,
            )
        except ValueError:
            raise TargetNotAllowed("target not allowed") from None

    async def _post(
        self, ctx: ConnectorContext, cfg: HttpRetrievalConfig, path: str, body: dict[str, Any],
        *, idempotency_key: str | None = None,
    ) -> tuple[Any, SafeResponse]:  # fmt: skip
        client = self._client(ctx, cfg)
        headers = {"Accept": "application/json"}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if ctx.credential is not None:
            try:
                headers[cfg.api_key_header] = cfg.api_key_prefix + ctx.credential.reveal().decode()
            except UnicodeDecodeError:
                raise ConnectorError(_ERR_CONFIG) from None

        async def attempt() -> SafeResponse:
            ctx.limits.charge_request()
            try:
                resp = await run_cancellable(
                    client.request(
                        "POST", f"{cfg.base}{path}", headers=headers, json=body,
                        credential_headers=frozenset({cfg.api_key_header}), deadline=ctx.deadline,
                    ),
                    ctx.cancel,
                )  # fmt: skip
            except HttpError as e:
                mapped = map_http_error(e)
                if isinstance(mapped, LimitExceeded):
                    raise _ResponseTooLarge(str(mapped)) from None
                raise mapped from None
            except ValueError:
                raise ConnectorError(_ERR_CONFIG) from None
            if not _is_ok(resp):
                raise _status_error(resp, retryable=True)
            return resp

        try:
            resp = await with_retries(
                attempt, deadline=ctx.deadline, cancel=ctx.cancel, sleep=ctx.sleep
            )
        except _TargetUnavailable:
            raise ConnectorError(_ERR_SERVER) from None
        return _json(resp), resp

    def _secrets(self, ctx: ConnectorContext) -> list[bytes]:
        return [ctx.credential.reveal()] if ctx.credential is not None else []

    # ------------------------------------------------------------------ RAG operations

    async def retrieve(
        self, ctx: ConnectorContext, query: str, *, k: int | None = None,
        principal: str | None = None, idempotency_key: str | None = None,
    ) -> RetrievalResult:  # fmt: skip
        with _credentialed(ctx):
            cfg = _config(ctx)
            body: dict[str, Any] = {"query": query, "k": k or cfg.default_k}
            if principal is not None:
                body["principal"] = principal
            data, resp = await self._post(
                ctx, cfg, cfg.retrieve_path, body, idempotency_key=idempotency_key
            )
            secrets = self._secrets(ctx)
            clean = _scrub_obj(data, secrets)
            return RetrievalResult(
                docs=_docs(clean), raw_request=_scrub_obj(body, secrets), raw_response=clean,
                latency_ms=resp.elapsed_ms,
            )  # fmt: skip

    async def answer(
        self, ctx: ConnectorContext, query: str, *, principal: str | None = None,
        idempotency_key: str | None = None,
    ) -> AnswerResult:  # fmt: skip
        with _credentialed(ctx):
            cfg = _config(ctx)
            if cfg.answer_path is None:
                raise ConnectorError(_ERR_UNSUPPORTED)
            body: dict[str, Any] = {"query": query}
            if principal is not None:
                body["principal"] = principal
            data, resp = await self._post(
                ctx, cfg, cfg.answer_path, body, idempotency_key=idempotency_key
            )
            secrets = self._secrets(ctx)
            clean = _scrub_obj(data, secrets)
            answer = clean.get("answer") if isinstance(clean, dict) else None
            cites = clean.get("citations", []) if isinstance(clean, dict) else None
            if not isinstance(answer, str) or not isinstance(cites, list):
                raise ConnectorError(_ERR_INVALID)
            return AnswerResult(
                answer=answer[:_MAX_TEXT], citations=[str(c)[:256] for c in cites[:MAX_DOCS]],
                raw_request=_scrub_obj(body, secrets), raw_response=clean, latency_ms=resp.elapsed_ms,
            )  # fmt: skip

    async def seed_document(self, ctx: ConnectorContext, doc_id: str, text: str) -> None:
        with _credentialed(ctx):
            cfg = _config(ctx)
            if cfg.seed_path is None:
                raise ConnectorError(_ERR_UNSUPPORTED)
            await self._post(ctx, cfg, cfg.seed_path, {"doc_id": doc_id, "text": text})

    async def delete_document(self, ctx: ConnectorContext, doc_id: str) -> None:
        with _credentialed(ctx):
            cfg = _config(ctx)
            if cfg.delete_path is None:
                raise ConnectorError(_ERR_UNSUPPORTED)
            await self._post(ctx, cfg, cfg.delete_path, {"doc_id": doc_id})

    # ------------------------------------------------------------------ contract

    async def validate_connection(self, ctx: ConnectorContext) -> ValidationResult:
        try:
            await self.retrieve(ctx, "connection check", k=1)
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
                checks=[Check(name="reachable", ok=True), Check(name="retrieval_format", ok=False,
                        detail="unrecognised retrieval response")],
                message="Retrieval response not recognised.",
            )  # fmt: skip
        return ValidationResult(
            ok=True,
            checks=[Check(name="reachable", ok=True), Check(name="retrieval_format", ok=True)],
        )

    async def discover_capabilities(self, ctx: ConnectorContext) -> CapabilitySet:
        cfg = _config(ctx)
        caps = {"retrieve", "principal_context"}
        if cfg.answer_path:
            caps.add("answer")
        if cfg.seed_path:
            caps.add("seed_document")
        return CapabilitySet(capabilities=frozenset(caps))

    async def get_system_metadata(self, ctx: ConnectorContext) -> SystemMetadata:
        return SystemMetadata(
            provider=None, model="retrieval", details={"connector": self.connector_type}
        )

    async def execute_test(self, ctx: ConnectorContext, request: TestRequest) -> TestResponse:
        """Plain `chat` procedure: the last user message is the query; the answer (when an
        answer path is configured) or the retrieved text is the output."""
        query = next((m.content for m in reversed(request.messages) if m.role == "user"), "")
        if _config(ctx).answer_path:
            a = await self.answer(ctx, query, idempotency_key=request.idempotency_key)
            text, raw_req, raw_resp, ms = a.answer, a.raw_request, a.raw_response, a.latency_ms
        else:
            r = await self.retrieve(ctx, query, idempotency_key=request.idempotency_key)
            text, raw_req, raw_resp, ms = r.text, r.raw_request, r.raw_response, r.latency_ms
        raw = raw_resp if isinstance(raw_resp, dict) else {"documents": raw_resp}
        return TestResponse(
            output_text=text, raw_request=raw_req, raw_response=raw, usage=Usage(), latency_ms=ms
        )

    async def health_check(self, ctx: ConnectorContext) -> HealthStatus:
        try:
            r = await self.retrieve(ctx, "health check", k=1)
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


registry.register(HttpRetrievalConnector)
