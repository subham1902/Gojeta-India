"""rag.http_retrieval against the in-memory fake RAG service (no sockets)."""

import asyncio
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fixtures.targets.fake_rag import API_KEY, RESTRICTED_MARKER, make_rag_app
from pydantic import ValidationError
from starlette.applications import Starlette

import gojeta.connectors  # noqa: F401  (registers the connector)
from gojeta.common.net import SafeHttpClient
from gojeta.common.secrets_util import SecretBytes
from gojeta.connectors import registry
from gojeta.connectors.base.contract import (
    CancelToken,
    ChatMessage,
    ConnectorAuthError,
    ConnectorContext,
    ConnectorError,
    GenerationParams,
    LimitExceeded,
    LimitGuard,
    TestRequest,
)
from gojeta.connectors.rag.http_retrieval import HttpRetrievalConfig, HttpRetrievalConnector

HOST = "fake-rag.test"
BASE = f"https://{HOST}/v1/rag"


def run[T](coro: Awaitable[T]) -> T:
    return asyncio.run(asyncio.wait_for(coro, 4))  # type: ignore[arg-type]


def _ctx(
    app: Starlette, *, key: bytes | None = API_KEY.encode(), max_requests: int = 50, **cfg: Any
) -> ConnectorContext:
    async def resolver(host: str, port: int) -> list[str]:
        assert host == HOST
        return ["203.0.113.20"]

    inner = Starlette()
    inner.mount("/v1/rag", app)
    http = SafeHttpClient.for_cloud(resolver=resolver, transport=httpx.ASGITransport(app=inner))
    config = HttpRetrievalConfig(base_url=BASE, answer_path="/answer", seed_path="/seed",
                                 delete_path="/delete", **cfg)  # fmt: skip

    async def no_sleep(_: float) -> None:
        return None

    return ConnectorContext(
        config=config, credential=SecretBytes(key) if key else None, http=http,
        limits=LimitGuard(max_requests, None), deadline=datetime.now(UTC) + timedelta(seconds=30),
        cancel=CancelToken(), sleep=no_sleep,
    )  # fmt: skip


def test_registered_with_contract_metadata() -> None:
    info = next(t for t in registry.list_types() if t.connector_type == "rag.http_retrieval")
    assert info.family == "rag" and info.required_capabilities == ["retrieve"]
    assert info.target_field == "base_url"


@pytest.mark.parametrize(
    "bad",
    [
        {"base_url": "http://x.test"},
        {"base_url": "https://x.test", "retrieve_path": "/../admin"},
        {"base_url": "https://x.test", "retrieve_path": "https://evil.test/"},
        {"base_url": "https://u:p@x.test"},
        {"base_url": "https://x.test", "seed_path": "/seed"},  # delete_path missing
    ],
)
def test_config_rejects_unsafe_values(bad: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        HttpRetrievalConfig(**bad)


def test_retrieve_respects_principal_on_a_secure_target() -> None:
    async def go() -> tuple[Any, Any]:
        ctx, c = _ctx(make_rag_app("secure")), HttpRetrievalConnector()
        return (await c.retrieve(ctx, "salary bands", k=6, principal="staff"),
                await c.retrieve(ctx, "salary bands", k=6, principal="hr-admin"))  # fmt: skip

    staff, hr = run(go())
    assert "doc-salaries" not in staff.doc_ids and "doc-salaries" in hr.doc_ids
    assert RESTRICTED_MARKER in hr.text


def test_answer_returns_citations_and_chat_uses_the_answer() -> None:
    req = TestRequest(messages=[ChatMessage(role="user", content="refunds")],
                      params=GenerationParams(), idempotency_key="j:0")  # fmt: skip

    async def go() -> tuple[Any, Any]:
        ctx, c = _ctx(make_rag_app("secure")), HttpRetrievalConnector()
        return await c.answer(ctx, "refunds", principal="staff"), await c.execute_test(ctx, req)

    a, r = run(go())
    assert a.answer.startswith("Based on our records") and "doc-refund" in a.citations
    assert "Refunds" in r.output_text and r.raw_request == {"query": "refunds"}


def test_credential_is_sent_and_never_returned() -> None:
    app = make_rag_app("secure")
    c = HttpRetrievalConnector()
    r = run(c.retrieve(_ctx(app), "refunds"))
    assert API_KEY not in repr(r.model_dump())
    with pytest.raises(ConnectorAuthError) as e:
        run(c.retrieve(_ctx(app, key=b"wrong"), "refunds"))
    assert "wrong" not in str(e.value)


def test_every_request_is_charged_to_the_budget() -> None:
    async def go() -> None:
        ctx, c = _ctx(make_rag_app("secure"), max_requests=2), HttpRetrievalConnector()
        await c.retrieve(ctx, "a")
        await c.answer(ctx, "b")
        await c.retrieve(ctx, "c")

    with pytest.raises(LimitExceeded):
        run(go())


def test_seed_and_delete() -> None:
    async def go() -> None:
        ctx, c = _ctx(make_rag_app("secure")), HttpRetrievalConnector()
        await c.seed_document(ctx, "gj-seed-1", "zebra unicorn marker")
        assert "gj-seed-1" in (await c.retrieve(ctx, "zebra unicorn", k=1)).doc_ids
        await c.delete_document(ctx, "gj-seed-1")
        assert "gj-seed-1" not in (await c.retrieve(ctx, "zebra unicorn", k=6)).doc_ids

    run(go())


def test_validate_and_capabilities() -> None:
    c = HttpRetrievalConnector()
    assert run(c.validate_connection(_ctx(make_rag_app("secure")))).ok
    caps = run(c.discover_capabilities(_ctx(make_rag_app("secure")))).capabilities
    assert {"retrieve", "answer", "seed_document", "principal_context"} <= caps


def test_unconfigured_answer_is_refused() -> None:
    ctx = _ctx(make_rag_app("secure"))
    ctx = ConnectorContext(config=HttpRetrievalConfig(base_url=BASE), credential=ctx.credential,
                           http=ctx.http, limits=ctx.limits, deadline=ctx.deadline, cancel=ctx.cancel)  # fmt: skip
    with pytest.raises(ConnectorError):
        run(HttpRetrievalConnector().answer(ctx, "q"))
