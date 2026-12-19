"""SSRF and egress tests for SafeHttpClient.

No test here opens a real outbound connection: DNS is a stub and transports are in-process
fakes. The one exception is the TLS pin test, which binds 127.0.0.1 on an ephemeral port.
"""

import asyncio
import dataclasses
import gzip
import ssl
import time
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from gojeta.common.net import (
    HttpPolicy,
    SafeHttpClient,
    SizeLimitError,
    TargetNotAllowedError,
)
from gojeta.common.net.errors import HttpTimeoutError, HttpTransportError

MIB = 1024 * 1024
PUBLIC = "203.0.113.10"
PUBLIC2 = "203.0.113.11"


def run(coro: Awaitable[Any]) -> Any:
    async def _wrap() -> Any:
        return await coro

    return asyncio.run(_wrap())


class StubResolver:
    """Maps names to answers; `sequence` returns a different answer list on each call."""

    def __init__(
        self,
        mapping: dict[str, list[str]] | None = None,
        sequence: list[list[str]] | None = None,
    ) -> None:
        self.mapping = mapping or {}
        self.sequence = sequence
        self.calls: list[tuple[str, int]] = []

    async def __call__(self, host: str, port: int) -> list[str]:
        self.calls.append((host, port))
        if self.sequence is not None:
            idx = min(len(self.calls) - 1, len(self.sequence) - 1)
            return list(self.sequence[idx])
        return list(self.mapping[host])


class ForbiddenResolver:
    async def __call__(self, host: str, port: int) -> list[str]:
        raise AssertionError(f"resolver must not be called (got {host!r})")


class Recorder(httpx.AsyncBaseTransport):
    def __init__(self, handler: Callable[[httpx.Request], httpx.Response] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self.handler = handler or (lambda request: reply(200, b"ok"))
        self.closed = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    async def aclose(self) -> None:
        self.closed = True


class FuncStream(httpx.AsyncByteStream):
    def __init__(self, make: Callable[[], AsyncIterator[bytes]]) -> None:
        self.make = make
        self.started = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        self.started = True
        async for chunk in self.make():
            yield chunk


def client_for(
    handler: Callable[[httpx.Request], httpx.Response] | None = None,
    mapping: dict[str, list[str]] | None = None,
    policy: HttpPolicy | None = None,
) -> tuple[SafeHttpClient, Recorder, StubResolver]:
    transport = Recorder(handler)
    resolver = StubResolver(mapping or {"a.example": [PUBLIC]})
    client = SafeHttpClient.for_cloud(policy, resolver=resolver, transport=transport)
    return client, transport, resolver


def reply(
    status: int = 200, body: bytes = b"", headers: dict[str, str] | None = None
) -> httpx.Response:
    """A streamed response (never pre-read, never pre-decoded), like a real transport returns."""
    merged = {"content-length": str(len(body))}
    merged.update({k.lower(): v for k, v in (headers or {}).items()})
    return httpx.Response(status, headers=merged, stream=FuncStream(_raw_chunks(body)))


def redirect(status: int, location: str) -> httpx.Response:
    return reply(status, b"", {"Location": location})


# ----------------------------------------------------------------------------- ranges


BLOCKED_SAMPLES = [
    "0.0.0.1",
    "10.1.2.3",
    "100.64.0.1",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "fc00::1",
    "fd00:ec2::254",
    "fe80::1",
    "ff02::1",
    "::ffff:127.0.0.1",
    "::127.0.0.1",
    "64:ff9b::7f00:1",
    "64:ff9b:1::1",
    "2002:7f00:1::",
    "2001::1",
]


@pytest.mark.parametrize("address", BLOCKED_SAMPLES)
def test_every_blocked_range_is_refused(address: str) -> None:
    literal = f"[{address}]" if ":" in address else address
    client, transport, _ = client_for(mapping={"a.example": [address]})
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", f"https://{literal}/"))
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "https://a.example/"))
    assert transport.requests == []


def test_name_resolving_to_loopback_is_refused() -> None:
    client, transport, resolver = client_for(mapping={"a.example": ["127.0.0.1"]})
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "https://a.example/"))
    assert transport.requests == []
    assert resolver.calls == [("a.example", 443)]


def test_name_with_mixed_public_and_private_answers_is_refused() -> None:
    for answers in (
        [PUBLIC, "10.0.0.5"],
        ["10.0.0.5", PUBLIC],
        [PUBLIC, "2606:4700:4700::1111", "::1"],
    ):
        client, transport, _ = client_for(mapping={"a.example": answers})
        with pytest.raises(TargetNotAllowedError):
            run(client.request("GET", "https://a.example/"))
        assert transport.requests == []


def test_name_with_scoped_ipv6_answer_is_refused() -> None:
    client, transport, _ = client_for(mapping={"a.example": ["fe80::1%eth0"]})
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "https://a.example/"))
    assert transport.requests == []


# -------------------------------------------------------------------- rebinding


def test_dns_rebinding_cannot_reach_private_ip() -> None:
    resolver = StubResolver(sequence=[[PUBLIC], ["10.0.0.5"], ["127.0.0.1"]])
    built: list[tuple[str, str]] = []
    transports: list[Recorder] = []

    def factory(ip: str, sni: str) -> httpx.AsyncBaseTransport:
        built.append((ip, sni))
        transports.append(Recorder())
        return transports[-1]

    client = SafeHttpClient.for_cloud(resolver=resolver, transport_factory=factory)
    resp = run(client.request("GET", "https://rebind.example/path?q=1"))
    assert resp.status_code == 200
    assert built == [(PUBLIC, "rebind.example")]
    assert len(transports) == 1 and len(transports[0].requests) == 1
    req = transports[0].requests[0]
    assert req.url.host == PUBLIC
    assert req.headers["host"] == "rebind.example"
    assert req.extensions["sni_hostname"] == "rebind.example"
    assert req.url.raw_path == b"/path?q=1"
    assert resolver.calls == [("rebind.example", 443)]
    assert transports[0].closed is True
    assert resp.url == "https://rebind.example/path?q=1"


def test_same_host_redirect_after_rebinding_is_refused() -> None:
    resolver = StubResolver(sequence=[[PUBLIC], ["10.0.0.5"]])
    transport = Recorder(lambda request: redirect(302, "/next"))
    client = SafeHttpClient.for_cloud(resolver=resolver, transport=transport)
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "https://a.example/"))
    assert len(transport.requests) == 1
    assert len(resolver.calls) == 2


def test_pinned_address_fallback_uses_only_validated_addresses() -> None:
    resolver = StubResolver({"a.example": [PUBLIC, PUBLIC2]})
    seen: list[str] = []

    class Failing(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

    good = Recorder()

    def factory(ip: str, sni: str) -> httpx.AsyncBaseTransport:
        seen.append(ip)
        return Failing() if ip == PUBLIC else good

    client = SafeHttpClient.for_cloud(resolver=resolver, transport_factory=factory)
    resp = run(client.request("GET", "https://a.example/"))
    assert resp.status_code == 200
    assert seen == [PUBLIC, PUBLIC2]
    assert len(resolver.calls) == 1
    assert good.requests[0].url.host == PUBLIC2


def test_connect_failure_on_all_addresses_is_a_transport_error() -> None:
    resolver = StubResolver({"a.example": [PUBLIC]})

    class Failing(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

    client = SafeHttpClient.for_cloud(
        resolver=resolver, transport_factory=lambda ip, sni: Failing()
    )
    with pytest.raises(HttpTransportError) as info:
        run(client.request("GET", "https://a.example/"))
    assert PUBLIC not in str(info.value)


# ------------------------------------------------------------------ literal forms


@pytest.mark.parametrize(
    "url",
    [
        "https://2130706433/",
        "https://0177.0.0.1/",
        "https://0x7f.1/",
        "https://0x7f000001/",
        "https://127.1/",
        "https://127.0.1/",
        "https://0/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:7f00:1]/",
        "https://[::1]/",
        "https://[fe80::1%25eth0]/",
        "https://[fe80::1%eth0]/",
        "https://good.example@127.0.0.1/",
        "https://user:pw@good.example/",
        "https://127.0.0.1./",
        "https://localhost/",
        "https://LOCALHOST/",
        "https://localhost./",
        "https://foo.localhost/",
        "https://\uff11\uff12\uff17\uff0e\uff10\uff0e\uff10\uff0e\uff11/",
        "https://127\u30020\u30020\u30021/",
        "https://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/",
        "https://169.254.169.254/latest/meta-data",
        "https://[fd00:ec2::254]/",
        "https:///path",
        "https://:443/",
        "https://[::1/",
        "https://127.0.0.1\\@good.example/",
        "https://good.example\t@127.0.0.1/",
    ],
)
def test_ip_literal_forms_are_blocked(url: str) -> None:
    transport = Recorder()
    client = SafeHttpClient.for_cloud(resolver=ForbiddenResolver(), transport=transport)
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", url))
    assert transport.requests == []


# ---------------------------------------------------------------------- redirects


def test_redirect_to_metadata_ip_is_blocked() -> None:
    client, transport, _ = client_for(lambda r: redirect(302, "https://169.254.169.254/latest"))
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "https://a.example/"))
    assert len(transport.requests) == 1


def test_redirect_to_other_origin_drops_credential_headers() -> None:
    policy = HttpPolicy(allowed_ports=frozenset({8443}))
    sent: dict[str, httpx.Request] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        sent[request.url.path] = request
        if request.url.path == "/start":
            return redirect(302, request.headers["x-next"])
        return reply(200, b"done")

    mapping = {"a.example": [PUBLIC], "b.example": [PUBLIC2]}
    hdrs = {
        "Authorization": "Bearer throwaway",
        "X-Api-Key": "throwaway",
        "Cookie": "s=throwaway",
        "Proxy-Authorization": "Basic throwaway",
        "X-Other": "keep",
    }
    for nxt in ("https://b.example/end", "https://a.example:8443/end"):
        sent.clear()
        client, _, _ = client_for(handler, mapping, policy)
        run(
            client.request(
                "GET",
                "https://a.example/start",
                headers={**hdrs, "X-Next": nxt},
                credential_headers=frozenset({"x-api-key"}),
            )
        )
        first, last = sent["/start"], sent["/end"]
        assert first.headers["authorization"] == "Bearer throwaway"
        assert first.headers["x-api-key"] == "throwaway"
        for name in ("authorization", "x-api-key", "cookie", "proxy-authorization"):
            assert name not in last.headers, (nxt, name)
        assert last.headers["x-other"] == "keep"


def test_redirect_to_same_origin_keeps_credential_headers() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return redirect(302, "/end")
        return reply(200, b"done")

    client, transport, _ = client_for(handler)
    run(
        client.request(
            "GET",
            "https://a.example/start",
            headers={"Authorization": "Bearer throwaway"},
            credential_headers=frozenset({"X-Api-Key"}),
        )
    )
    assert transport.requests[1].headers["authorization"] == "Bearer throwaway"


def test_https_to_http_redirect_is_refused() -> None:
    for policy in (HttpPolicy(), HttpPolicy(allow_http=True)):
        client, transport, _ = client_for(
            lambda r: redirect(302, "http://a.example/x"), policy=policy
        )
        with pytest.raises(TargetNotAllowedError):
            run(client.request("GET", "https://a.example/"))
        assert len(transport.requests) == 1


def test_more_than_three_redirects_fail() -> None:
    counter = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        counter["n"] += 1
        return redirect(302, f"/hop{counter['n']}")

    client, transport, resolver = client_for(handler)
    with pytest.raises(HttpTransportError):
        run(client.request("GET", "https://a.example/"))
    assert len(transport.requests) == 4
    assert len(resolver.calls) == 4


def test_exactly_three_redirects_succeed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        n = int(request.url.path.removeprefix("/hop") or 0) if request.url.path != "/" else 0
        if n < 3:
            return redirect(302, f"/hop{n + 1}")
        return reply(200, b"end")

    client, transport, _ = client_for(handler)
    resp = run(client.request("GET", "https://a.example/"))
    assert resp.content == b"end" and resp.url == "https://a.example/hop3"
    assert len(transport.requests) == 4


def test_post_302_becomes_get_and_307_keeps_body() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start302":
            return redirect(302, "/end")
        if request.url.path == "/start307":
            return redirect(307, "/end")
        return reply(200, b"done")

    client, transport, _ = client_for(handler)
    run(client.request("POST", "https://a.example/start302", json={"k": "v"}))
    first, second = transport.requests
    assert first.method == "POST" and first.read() == b'{"k":"v"}'
    assert second.method == "GET" and second.read() == b"" and "content-type" not in second.headers

    client, transport, _ = client_for(handler)
    run(client.request("POST", "https://a.example/start307", content=b"payload"))
    first, second = transport.requests
    assert second.method == "POST" and second.read() == b"payload"


def test_redirect_with_userinfo_or_odd_location_is_refused() -> None:
    for location in ("https://x@b.example/", "https://b.example\\@c.example/", "//u:p@b.example/"):
        client, transport, _ = client_for(
            lambda r, loc=location: redirect(302, loc),  # type: ignore[misc]
            {"a.example": [PUBLIC], "b.example": [PUBLIC2]},
        )
        with pytest.raises(TargetNotAllowedError):
            run(client.request("GET", "https://a.example/"))
        assert len(transport.requests) == 1


# -------------------------------------------------------------- ports and schemes


@pytest.mark.parametrize("port", [8443, 22, 5432, 80, 0, 65536, 99999])
def test_disallowed_port_is_refused(port: int) -> None:
    client, transport, resolver = client_for()
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", f"https://a.example:{port}/"))
    assert transport.requests == [] and resolver.calls == []


def test_port_allowlist_and_explicit_default_port() -> None:
    client, transport, _ = client_for(policy=HttpPolicy(allowed_ports=frozenset({8443})))
    run(client.request("GET", "https://a.example:8443/"))
    run(client.request("GET", "https://a.example:443/"))
    assert transport.requests[0].headers["host"] == "a.example:8443"
    assert transport.requests[1].headers["host"] == "a.example"
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "https://a.example:8444/"))
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "https://a.example:/"))


def test_http_scheme_needs_allow_http() -> None:
    client, transport, _ = client_for()
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "http://a.example/"))
    assert transport.requests == []
    client, transport, _ = client_for(policy=HttpPolicy(allow_http=True))
    run(client.request("GET", "http://a.example/"))
    assert transport.requests[0].url.scheme == "http"
    assert transport.requests[0].headers["host"] == "a.example"
    for bad in ("ftp://a.example/", "file:///etc/passwd", "gopher://a.example/", "//a.example/"):
        with pytest.raises(TargetNotAllowedError):
            run(client.request("GET", bad))


def test_forbidden_request_headers_are_refused() -> None:
    client, transport, _ = client_for()
    for name in ("Host", "connection", "Transfer-Encoding", "CONTENT-LENGTH"):
        with pytest.raises(ValueError):
            run(client.request("GET", "https://a.example/", headers={name: "x"}))
    with pytest.raises(ValueError):
        run(client.request("GET", "https://a.example/", headers={"X-A": "b\r\nX-B: c"}))
    assert transport.requests == []


def test_request_sets_safe_default_headers() -> None:
    client, transport, _ = client_for()
    run(client.request("GET", "https://a.example/"))
    req = transport.requests[0]
    assert req.headers["accept-encoding"] == "gzip, deflate"
    assert req.headers["connection"] == "close"


# --------------------------------------------------------------------- body size


def _stream_response(
    chunks: Callable[[], AsyncIterator[bytes]], headers: dict[str, str] | None = None
) -> tuple[httpx.Response, FuncStream]:
    stream = FuncStream(chunks)
    return httpx.Response(200, headers=headers or {}, stream=stream), stream


def _raw_chunks(data: bytes, size: int = 4096) -> Callable[[], AsyncIterator[bytes]]:
    async def gen() -> AsyncIterator[bytes]:
        for i in range(0, len(data), size):
            yield data[i : i + size]

    return gen


def test_response_size_cap_applies_after_decompression() -> None:
    bomb = gzip.compress(b"\0" * (20 * MIB))
    assert len(bomb) < 100 * 1024

    def handler(request: httpx.Request) -> httpx.Response:
        return reply(200, bomb, {"Content-Encoding": "gzip"})

    client, _, _ = client_for(handler, policy=HttpPolicy(max_response_bytes=1 * MIB))
    with pytest.raises(SizeLimitError):
        run(client.request("GET", "https://a.example/"))


def test_decompressed_body_under_cap_is_returned() -> None:
    payload = b'{"hello":"world"}' * 100
    for enc, body in (
        ("gzip", gzip.compress(payload)),
        ("deflate", zlib.compress(payload)),
        ("deflate", zlib.compress(payload)[2:-4]),
        ("identity", payload),
    ):
        client, _, _ = client_for(
            lambda r, e=enc, b=body: reply(  # type: ignore[misc]
                200, b, {"Content-Encoding": e, "X-K": "v"}
            )
        )
        resp = run(client.request("GET", "https://a.example/"))
        assert resp.content == payload, enc
        assert resp.headers["x-k"] == "v"
        assert "content-encoding" not in resp.headers


def test_decoder_output_is_bounded_per_chunk(monkeypatch: pytest.MonkeyPatch) -> None:
    cap = 1 * MIB
    bomb = gzip.compress(b"\0" * (50 * MIB))
    calls: list[tuple[int, int, int]] = []
    real = zlib.decompressobj

    class Spy:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.inner = real(*args, **kwargs)

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            out = self.inner.decompress(data, max_length)
            calls.append((len(data), max_length, len(out)))
            return out

        def __getattr__(self, name: str) -> Any:
            return getattr(self.inner, name)

    monkeypatch.setattr(zlib, "decompressobj", Spy)

    def handler(request: httpx.Request) -> httpx.Response:
        response, _ = _stream_response(_raw_chunks(bomb), {"Content-Encoding": "gzip"})
        return response

    client, _, _ = client_for(handler, policy=HttpPolicy(max_response_bytes=cap))
    with pytest.raises(SizeLimitError):
        run(client.request("GET", "https://a.example/"))
    assert calls, "the decoder was never used"
    assert all(0 < max_length <= cap + 1 for _, max_length, _ in calls)
    assert max(out for _, _, out in calls) <= cap + 1


def test_response_over_cap_raises_while_streaming() -> None:
    served = {"bytes": 0}
    chunk = b"x" * 65536

    async def endless() -> AsyncIterator[bytes]:
        while True:
            served["bytes"] += len(chunk)
            yield chunk

    def handler(request: httpx.Request) -> httpx.Response:
        response, _ = _stream_response(endless)
        return response

    client, _, _ = client_for(handler, policy=HttpPolicy(max_response_bytes=1 * MIB))
    with pytest.raises(SizeLimitError):
        run(client.request("GET", "https://a.example/"))
    assert served["bytes"] <= 1 * MIB + 2 * len(chunk)


def test_content_length_over_cap_refused_up_front() -> None:
    holder: dict[str, FuncStream] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        response, holder["stream"] = _stream_response(
            _raw_chunks(b"x" * 10), {"Content-Length": str(5 * MIB)}
        )
        return response

    client, _, _ = client_for(handler, policy=HttpPolicy(max_response_bytes=1 * MIB))
    with pytest.raises(SizeLimitError):
        run(client.request("GET", "https://a.example/"))
    assert holder["stream"].started is False


def test_invalid_content_length_is_a_transport_error() -> None:
    client, _, _ = client_for(lambda r: reply(200, b"x", {"Content-Length": "abc"}))
    with pytest.raises(HttpTransportError):
        run(client.request("GET", "https://a.example/"))


@pytest.mark.parametrize("encoding", ["br", "zstd", "gzip, gzip", "gzip, deflate", "compress", "x"])
def test_unknown_or_stacked_content_encoding_refused(encoding: str) -> None:
    client, _, _ = client_for(lambda r: reply(200, b"abc", {"Content-Encoding": encoding}))
    with pytest.raises(HttpTransportError):
        run(client.request("GET", "https://a.example/"))


def test_corrupt_or_truncated_compressed_body_is_a_transport_error() -> None:
    good = gzip.compress(b"hello world" * 100)
    for body in (b"not gzip at all", good[: len(good) // 2]):
        client, _, _ = client_for(
            lambda r, b=body: reply(200, b, {"Content-Encoding": "gzip"})  # type: ignore[misc]
        )
        with pytest.raises(HttpTransportError):
            run(client.request("GET", "https://a.example/"))


def test_max_response_bytes_over_20_mib_rejected() -> None:
    HttpPolicy(max_response_bytes=20 * MIB)
    with pytest.raises(ValueError):
        HttpPolicy(max_response_bytes=20 * MIB + 1)
    with pytest.raises(ValueError):
        HttpPolicy(max_response_bytes=0)
    client, _, _ = client_for()
    with pytest.raises(ValueError):
        client.with_limits(max_response_bytes=20 * MIB + 1)


def test_policy_rejects_nonsense() -> None:
    for kwargs in (
        {"max_redirects": 4},
        {"max_redirects": -1},
        {"connect_timeout_s": 0},
        {"read_timeout_s": -1.0},
        {"allowed_ports": frozenset({0})},
        {"allowed_ports": frozenset({70000})},
    ):
        with pytest.raises(ValueError):
            HttpPolicy(**kwargs)  # type: ignore[arg-type]


# ----------------------------------------------------------------------- timeouts


def test_expired_deadline_raises_before_connect() -> None:
    client, transport, resolver = client_for()
    with pytest.raises(HttpTimeoutError):
        run(
            client.request(
                "GET", "https://a.example/", deadline=datetime.now(UTC) - timedelta(seconds=1)
            )
        )
    assert transport.requests == [] and resolver.calls == []
    with pytest.raises(ValueError):
        run(client.request("GET", "https://a.example/", deadline=datetime.now()))


def test_slow_drip_response_hits_overall_timeout() -> None:
    async def drip() -> AsyncIterator[bytes]:
        while True:
            await asyncio.sleep(0.1)
            yield b"x"

    def handler(request: httpx.Request) -> httpx.Response:
        response, _ = _stream_response(drip)
        return response

    policy = HttpPolicy(connect_timeout_s=0.3, read_timeout_s=0.3)
    client, _, _ = client_for(handler, policy=policy)
    started = time.monotonic()
    with pytest.raises(HttpTimeoutError):
        run(client.request("GET", "https://a.example/"))
    assert time.monotonic() - started < 2.0


def test_deadline_shorter_than_budget_wins() -> None:
    async def drip() -> AsyncIterator[bytes]:
        while True:
            await asyncio.sleep(0.05)
            yield b"x"

    def handler(request: httpx.Request) -> httpx.Response:
        response, _ = _stream_response(drip)
        return response

    client, _, _ = client_for(handler)  # budget is 65 s
    started = time.monotonic()
    with pytest.raises(HttpTimeoutError):
        run(
            client.request(
                "GET",
                "https://a.example/",
                deadline=datetime.now(UTC) + timedelta(milliseconds=300),
            )
        )
    assert time.monotonic() - started < 3.0


def test_slow_dns_hits_the_resolver_timeout() -> None:
    async def slow(host: str, port: int) -> list[str]:
        await asyncio.sleep(30)
        return [PUBLIC]

    client = SafeHttpClient.for_cloud(
        HttpPolicy(connect_timeout_s=0.2), resolver=slow, transport=Recorder()
    )
    started = time.monotonic()
    with pytest.raises(HttpTimeoutError):
        run(client.request("GET", "https://a.example/"))
    assert time.monotonic() - started < 2.0


def test_dns_failure_and_empty_answer_are_transport_errors() -> None:
    async def failing(host: str, port: int) -> list[str]:
        raise OSError("dns down")

    async def empty(host: str, port: int) -> list[str]:
        return []

    for resolver in (failing, empty):
        client = SafeHttpClient.for_cloud(resolver=resolver, transport=Recorder())
        with pytest.raises(HttpTransportError):
            run(client.request("GET", "https://a.example/"))


# ------------------------------------------------------------------ error hygiene


def test_blocked_error_message_has_no_ip() -> None:
    secret_ip = "10.20.30.40"
    client, _, _ = client_for(mapping={"a.example": [secret_ip]})
    for url in ("https://a.example/", f"https://{secret_ip}/"):
        with pytest.raises(TargetNotAllowedError) as info:
            run(client.request("GET", url))
        text = f"{info.value} {info.value!r} {info.value.reason}"
        assert secret_ip not in text and "10.20" not in text
    with pytest.raises(TargetNotAllowedError) as info:
        run(client.request("GET", "https://[fe80::1]/"))
    assert "fe80" not in f"{info.value!r}"


# ---------------------------------------------------- proxies, pooling, hardening


def test_env_proxy_vars_are_ignored(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import trustme

    ca = trustme.CA()
    ca_file = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(str(ca_file))
    for name, value in (
        ("HTTPS_PROXY", "http://127.0.0.1:9"),
        ("HTTP_PROXY", "http://127.0.0.1:9"),
        ("ALL_PROXY", "socks5://127.0.0.1:9"),
        ("SSL_CERT_FILE", str(ca_file)),
        ("SSL_CERT_DIR", str(tmp_path)),
        ("REQUESTS_CA_BUNDLE", str(ca_file)),
    ):
        monkeypatch.setenv(name, value)

    client = SafeHttpClient.for_cloud()
    ctx = client._ssl_context
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    ca_der = ssl.PEM_cert_to_DER_cert(ca.cert_pem.bytes().decode())
    assert ca_der not in ctx.get_ca_certs(binary_form=True)

    transport = client._build_transport(PUBLIC, "a.example")
    assert type(transport._pool).__name__ == "AsyncConnectionPool"  # type: ignore[attr-defined]
    assert transport._pool._ssl_context is ctx  # type: ignore[attr-defined]
    assert transport._pool._max_keepalive_connections == 0  # type: ignore[attr-defined]


def test_no_connection_reuse_across_hostnames() -> None:
    resolver = StubResolver({"a.example": [PUBLIC], "b.example": [PUBLIC]})
    made: list[tuple[str, str, Recorder]] = []

    def factory(ip: str, sni: str) -> httpx.AsyncBaseTransport:
        transport = Recorder()
        made.append((ip, sni, transport))
        return transport

    client = SafeHttpClient.for_cloud(resolver=resolver, transport_factory=factory)
    run(client.request("GET", "https://a.example/"))
    run(client.request("GET", "https://b.example/"))
    assert [(ip, sni) for ip, sni, _ in made] == [(PUBLIC, "a.example"), (PUBLIC, "b.example")]
    first, second = made[0][2], made[1][2]
    assert first is not second
    assert len(first.requests) == 1 and len(second.requests) == 1
    assert first.requests[0].headers["host"] == "a.example"
    assert second.requests[0].headers["host"] == "b.example"
    assert first.closed and second.closed


def test_each_hop_gets_its_own_transport() -> None:
    resolver = StubResolver({"a.example": [PUBLIC]})
    made: list[Recorder] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return redirect(302, "/next")
        return reply(200, b"ok")

    def factory(ip: str, sni: str) -> httpx.AsyncBaseTransport:
        made.append(Recorder(handler))
        return made[-1]

    client = SafeHttpClient.for_cloud(resolver=resolver, transport_factory=factory)
    run(client.request("GET", "https://a.example/"))
    assert len(made) == 2 and all(len(t.requests) == 1 for t in made)


def test_transport_and_factory_are_mutually_exclusive() -> None:
    with pytest.raises(ValueError):
        SafeHttpClient.for_cloud(transport=Recorder(), transport_factory=lambda ip, sni: Recorder())


def test_cloud_client_has_no_private_network_switch() -> None:
    field_names = {f.name for f in dataclasses.fields(HttpPolicy)}
    assert not any("private" in n or "internal" in n for n in field_names)
    with pytest.raises(TypeError):
        HttpPolicy(allow_private_networks=True)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        SafeHttpClient.for_cloud(allow_private_networks=True)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        SafeHttpClient(HttpPolicy())  # type: ignore[call-arg]
    for args in ({}, {"policy": HttpPolicy(allow_http=True, allowed_ports=frozenset({8443}))}):
        client = SafeHttpClient.for_cloud(
            resolver=StubResolver({"a.example": ["10.0.0.5"]}), transport=Recorder(), **args
        )
        with pytest.raises(TargetNotAllowedError):
            run(client.request("GET", "https://a.example/"))
        with pytest.raises(TargetNotAllowedError):
            run(client.request("GET", "https://10.0.0.5/"))


def test_with_limits_tightens_and_caps_response_size() -> None:
    base = SafeHttpClient.for_cloud(
        HttpPolicy(read_timeout_s=30.0, max_response_bytes=2 * MIB),
        resolver=StubResolver({"a.example": [PUBLIC]}),
        transport=Recorder(),
    )
    tighter = base.with_limits(read_timeout_s=5.0, max_response_bytes=1 * MIB, allow_http=False)
    assert tighter.policy.read_timeout_s == 5.0
    assert tighter.policy.max_response_bytes == 1 * MIB
    assert base.policy.read_timeout_s == 30.0 and base.policy.max_response_bytes == 2 * MIB
    assert base.with_limits(max_response_bytes=20 * MIB).policy.max_response_bytes == 20 * MIB
    assert base.with_limits().policy == base.policy
    with pytest.raises(ValueError):
        base.with_limits(read_timeout_s=31.0)
    with pytest.raises(ValueError):
        base.with_limits(read_timeout_s=0)
    with pytest.raises(ValueError):
        base.with_limits(max_response_bytes=20 * MIB + 1)
    with pytest.raises(ValueError):
        base.with_limits(allow_http=True)
    permissive = SafeHttpClient.for_cloud(
        HttpPolicy(allow_http=True), resolver=StubResolver(), transport=Recorder()
    )
    assert permissive.with_limits(allow_http=True).policy.allow_http is True
    assert permissive.with_limits(allow_http=False).policy.allow_http is False
    # the derived client keeps the same protections
    derived = base.with_limits(read_timeout_s=1.0)
    with pytest.raises(TargetNotAllowedError):
        run(derived.request("GET", "https://127.0.0.1/"))


# --------------------------------------------------------------------- TLS pinning


def test_pin_verifies_certificate_against_name() -> None:
    import trustme

    ca = trustme.CA()
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ca.issue_cert("good.example").configure_cert(server_ctx)
    seen_sni: list[str | None] = []
    server_ctx.sni_callback = lambda sslobj, name, ctx: seen_sni.append(name)  # type: ignore[assignment,return-value]
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ca.configure_trust(client_ctx)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def scenario() -> None:
        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx)
        port = server.sockets[0].getsockname()[1]
        resolver = StubResolver({"good.example": ["127.0.0.1"], "bad.example": ["127.0.0.1"]})
        policy = HttpPolicy(
            allowed_ports=frozenset({port}), connect_timeout_s=5.0, read_timeout_s=5.0
        )
        client = SafeHttpClient._for_tests(ssl_context=client_ctx, policy=policy, resolver=resolver)
        try:
            resp = await client.request("GET", f"https://good.example:{port}/")
            assert resp.status_code == 200 and resp.content == b"ok"
            assert "good.example" in seen_sni
            with pytest.raises(HttpTransportError):
                await client.request("GET", f"https://bad.example:{port}/")
            with pytest.raises(HttpTransportError):
                await client.request("GET", f"https://127.0.0.1:{port}/")
        finally:
            server.close()
            await server.wait_closed()
        # the production factory never allows loopback, even with the same resolver
        prod = SafeHttpClient.for_cloud(policy, resolver=resolver)
        with pytest.raises(TargetNotAllowedError):
            await prod.request("GET", f"https://good.example:{port}/")

    asyncio.run(scenario())


def test_non_ascii_header_values_and_names_are_refused_without_echo() -> None:
    client, transport, _ = client_for()
    secret = "Bearer sk-secret\u00e9xyz"
    cases = [
        {"authorization": secret},
        {"X-Api-Key": secret},
        {"X-Na\u00efve-" + "sk-secret": "v"},
    ]
    for headers in cases:
        with pytest.raises(ValueError) as info:
            run(client.request("GET", "https://a.example/", headers=headers))
        text = f"{info.value} {info.value!r} {info.value.args!r}"
        assert "sk-secret" not in text and "xyz" not in text
    assert transport.requests == []


def test_httpx_and_httpcore_do_not_log_request_urls_at_info(
    fake_http: SafeHttpClient, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    caplog.set_level(logging.DEBUG)
    resp = asyncio.run(
        fake_http.request(
            "GET",
            "https://fake-openai.test/v1/models?token=Q-SENTINEL",
            headers={"Authorization": "Bearer sk-FAKE-test-key"},
        )
    )
    assert resp.status_code == 200
    leaked = [
        r
        for r in caplog.records
        if r.name.split(".")[0] in ("httpx", "httpcore") and r.levelno < logging.WARNING
    ]
    assert leaked == []
    assert "Q-SENTINEL" not in caplog.text


# --------------------------------------------------------------------- URL guard (M4)


def test_url_guard_runs_before_every_hop_and_survives_with_limits() -> None:
    seen: list[str] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        host = dict(scope["headers"])[b"host"].decode()
        seen.append(host)
        await send(
            {
                "type": "http.response.start",
                "status": 302,
                "headers": [(b"location", b"https://b.example/next")],
            }
        )
        await send({"type": "http.response.body", "body": b""})

    guarded: list[str] = []

    def guard(url: str) -> None:
        guarded.append(url)
        if "b.example" in url:
            raise TargetNotAllowedError("outside authorised scope")

    resolver = StubResolver({"a.example": [PUBLIC], "b.example": [PUBLIC2]})
    client = (
        SafeHttpClient.for_cloud(resolver=resolver, transport=httpx.ASGITransport(app=app))
        .with_url_guard(guard)
        .with_limits(read_timeout_s=5)
    )
    with pytest.raises(TargetNotAllowedError):
        run(client.request("GET", "https://a.example/start"))
    assert seen == ["a.example"]  # b.example was refused before DNS or connect
    assert guarded == ["https://a.example/start", "https://b.example/next"]


def test_with_url_guard_composes_and_cannot_be_replaced_by_a_noop() -> None:
    def scope(url: str) -> None:
        if "b.example" in url:
            raise TargetNotAllowedError("outside authorised scope")

    resolver = StubResolver({"a.example": [PUBLIC], "b.example": [PUBLIC2]})
    client = SafeHttpClient.for_cloud(resolver=resolver).with_url_guard(scope)
    widened = client.with_url_guard(lambda _url: None)
    with pytest.raises(TargetNotAllowedError):
        run(widened.request("GET", "https://b.example/x"))
