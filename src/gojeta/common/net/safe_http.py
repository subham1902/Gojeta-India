"""The only outbound HTTP client for customer-controlled URLs (SSRF-safe).

For every hop it validates the URL, resolves DNS exactly once, judges every answer against the
blocked ranges, and connects to the pinned IP while keeping the original name for the Host
header, TLS SNI and certificate verification. Redirects are followed by hand and re-validated.
Bodies are streamed under a hard cap that also bounds decompression.

This is the only module family allowed to import httpx (enforced by a test).
"""

import asyncio
import contextlib
import copy
import ipaddress
import json as _json
import logging
import re
import socket
import ssl
import time
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import httpx

from gojeta.common.net.errors import (
    HttpConnectError,
    HttpDnsError,
    HttpTimeoutError,
    HttpTlsError,
    HttpTransportError,
    SizeLimitError,
    TargetNotAllowedError,
)
from gojeta.common.net.ip_policy import IPAddress, check_resolved, is_denied_name, parse_host

# httpx/httpcore log request URLs (pinned IPs, query strings) at INFO; keep them quiet unless the
# application configured those loggers itself.
for _name in ("httpx", "httpcore"):
    _lg = logging.getLogger(_name)
    if _lg.level == logging.NOTSET:
        _lg.setLevel(logging.WARNING)

Resolver = Callable[[str, int], Awaitable[list[str]]]
TransportFactory = Callable[[str, str], httpx.AsyncBaseTransport]

MAX_RESPONSE_BYTES_CEILING = 20 * 1024 * 1024
_MAX_URL_LENGTH = 8192
_USER_AGENT = "gojeta-egress/1"
_ALWAYS_DROPPED_ON_NEW_ORIGIN = frozenset({"authorization", "cookie", "proxy-authorization"})
_FORBIDDEN_REQUEST_HEADERS = frozenset(
    {"host", "connection", "transfer-encoding", "content-length"}
)
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_HEADER_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_METHOD = re.compile(r"[A-Z]{1,16}")
_PORT = re.compile(r"[0-9]{1,5}")
_PATH_SAFE = "/%:@!$&'()*+,;=-._~"
_QUERY_SAFE = _PATH_SAFE + "?"
_PRIVATE_CONSTRUCTION = object()


@dataclass(frozen=True)
class HttpPolicy:
    allow_http: bool = False
    allowed_ports: frozenset[int] = frozenset()
    max_redirects: int = 3
    max_response_bytes: int = 2 * 1024 * 1024
    connect_timeout_s: float = 5.0
    read_timeout_s: float = 60.0

    def __post_init__(self) -> None:
        if not 0 <= self.max_redirects <= 3:
            raise ValueError("max_redirects must be between 0 and 3")
        if not 1 <= self.max_response_bytes <= MAX_RESPONSE_BYTES_CEILING:
            raise ValueError("max_response_bytes must be between 1 byte and 20 MiB")
        if self.connect_timeout_s <= 0 or self.read_timeout_s <= 0:
            raise ValueError("timeouts must be positive")
        if any(not 1 <= p <= 65535 for p in self.allowed_ports):
            raise ValueError("allowed_ports must be valid TCP ports")


@dataclass(frozen=True)
class SafeResponse:
    status_code: int
    headers: Mapping[str, str] = field(repr=False)
    content: bytes = field(repr=False)
    url: str
    elapsed_ms: int


@dataclass(frozen=True)
class _Target:
    scheme: str
    host: IPAddress | str
    port: int
    target: str  # path and query, already percent-encoded

    @property
    def default_port(self) -> int:
        return 443 if self.scheme == "https" else 80

    @property
    def host_text(self) -> str:
        if isinstance(self.host, ipaddress.IPv6Address):
            return f"[{self.host}]"
        return str(self.host)

    @property
    def authority(self) -> str:
        suffix = "" if self.port == self.default_port else f":{self.port}"
        return f"{self.host_text}{suffix}"

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, str(self.host), self.port)

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.authority}{self.target}"


def _default_ssl_context() -> ssl.SSLContext:
    # trust_env=False: SSL_CERT_FILE / SSL_CERT_DIR are ignored; httpx loads the certifi bundle.
    ctx = httpx.create_ssl_context(verify=True, trust_env=False)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


async def _system_resolver(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
    )
    return [str(info[4][0]) for info in infos]


class _Decoder:
    """gzip/deflate decoding whose output per call is bounded by the caller."""

    def __init__(self, encoding: str) -> None:
        self._encoding = encoding
        self._pending = b""
        self._d: Any = None

    def _start(self, head: bytes) -> None:
        if self._encoding == "gzip":
            wbits = 16 + zlib.MAX_WBITS
        elif (head[0] & 0x0F) == 8 and ((head[0] << 8) | head[1]) % 31 == 0:
            wbits = zlib.MAX_WBITS  # zlib-wrapped deflate
        else:
            wbits = -zlib.MAX_WBITS  # raw deflate, which some servers send
        self._d = zlib.decompressobj(wbits)

    def feed(self, chunk: bytes, remaining: int) -> bytes:
        if self._d is None:
            self._pending += chunk
            if len(self._pending) < 2:
                return b""
            self._start(self._pending)
            chunk, self._pending = self._pending, b""
        try:
            out: bytes = self._d.decompress(chunk, remaining + 1)
        except zlib.error:
            raise HttpTransportError("invalid compressed body") from None
        return out

    def finish(self) -> None:
        if self._pending or (self._d is not None and not self._d.eof):
            raise HttpTransportError("truncated compressed body")


def _caused_by(exc: BaseException | None, kind: type[BaseException]) -> bool:
    seen = 0
    while exc is not None and seen < 8:
        if isinstance(exc, kind):
            return True
        exc = exc.__cause__ or exc.__context__
        seen += 1
    return False


def _caused_by_ssl(exc: BaseException | None) -> bool:
    return _caused_by(exc, ssl.SSLError)


def _content_encoding(value: str | None) -> str | None:
    if value is None:
        return None
    tokens = [t.strip().lower() for t in value.split(",") if t.strip()]
    tokens = [t for t in tokens if t != "identity"]
    if not tokens:
        return None
    if len(tokens) > 1:
        raise HttpTransportError("stacked content encodings are not supported")
    if tokens[0] in ("gzip", "x-gzip"):
        return "gzip"
    if tokens[0] == "deflate":
        return "deflate"
    raise HttpTransportError("unsupported content encoding")


class SafeHttpClient:
    """Resolve once, validate every address, pin the connection to a validated IP."""

    def __init__(
        self,
        token: object,
        policy: HttpPolicy,
        resolver: Resolver | None,
        transport: httpx.AsyncBaseTransport | None,
        transport_factory: TransportFactory | None,
        ssl_context: ssl.SSLContext | None,
        allow_loopback: bool,
    ) -> None:
        if token is not _PRIVATE_CONSTRUCTION:
            raise TypeError("use SafeHttpClient.for_cloud()")
        if transport is not None and transport_factory is not None:
            raise ValueError("pass transport or transport_factory, not both")
        self._policy = policy
        self._resolver: Resolver = resolver or _system_resolver
        self._transport = transport
        self._transport_factory = transport_factory
        self._ssl_context = ssl_context or _default_ssl_context()
        self._allow_loopback = allow_loopback
        self._url_guard: Callable[[str], None] | None = None

    @classmethod
    def for_cloud(
        cls,
        policy: HttpPolicy | None = None,
        *,
        resolver: Resolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        transport_factory: TransportFactory | None = None,
    ) -> "SafeHttpClient":
        return cls(
            _PRIVATE_CONSTRUCTION,
            policy or HttpPolicy(),
            resolver,
            transport,
            transport_factory,
            None,
            False,
        )

    @classmethod
    def _for_tests(
        cls,
        *,
        ssl_context: ssl.SSLContext,
        policy: HttpPolicy | None = None,
        resolver: Resolver | None = None,
        allow_loopback: bool = True,
    ) -> "SafeHttpClient":
        return cls(
            _PRIVATE_CONSTRUCTION,
            policy or HttpPolicy(),
            resolver,
            None,
            None,
            ssl_context,
            allow_loopback,
        )

    @property
    def policy(self) -> HttpPolicy:
        return self._policy

    def with_limits(
        self,
        *,
        read_timeout_s: float | None = None,
        max_response_bytes: int | None = None,
        allow_http: bool | None = None,
    ) -> "SafeHttpClient":
        """A derived client with tightened timeouts and `allow_http`.

        `read_timeout_s` can only be lowered and `allow_http` can only be turned off.
        `max_response_bytes` may be raised or lowered, but never above the 20 MiB ceiling.
        """
        base = self._policy
        if read_timeout_s is not None and not 0 < read_timeout_s <= base.read_timeout_s:
            raise ValueError("read_timeout_s can only be tightened")
        if max_response_bytes is not None and not 1 <= max_response_bytes <= (
            MAX_RESPONSE_BYTES_CEILING
        ):
            raise ValueError("max_response_bytes must be between 1 byte and 20 MiB")
        if allow_http and not base.allow_http:
            raise ValueError("allow_http cannot be turned on")
        derived = copy.copy(self)
        derived._policy = replace(
            base,
            read_timeout_s=read_timeout_s if read_timeout_s is not None else base.read_timeout_s,
            max_response_bytes=(
                max_response_bytes if max_response_bytes is not None else base.max_response_bytes
            ),
            allow_http=base.allow_http if allow_http is None else allow_http,
        )
        return derived

    def with_url_guard(self, guard: Callable[[str], None]) -> "SafeHttpClient":
        """A derived client that calls `guard(url)` before every hop, redirects included.

        The guard raises (normally `TargetNotAllowedError`) to refuse a URL. It runs before DNS,
        so a refused URL is never resolved or connected to. Derived clients keep the guard.

        Guards compose: a derived client runs the existing guard first, then `guard`, so a
        later call can only narrow what the client may reach, never widen it.
        """
        derived = copy.copy(self)
        previous = self._url_guard
        if previous is None:
            derived._url_guard = guard
        else:

            def chained(url: str) -> None:
                previous(url)
                guard(url)

            derived._url_guard = chained
        return derived

    # ------------------------------------------------------------------ public API

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
        json: Any = None,
        credential_headers: frozenset[str] = frozenset(),
        deadline: datetime | None = None,
    ) -> SafeResponse:
        method = method.upper()
        if not _METHOD.fullmatch(method):
            raise ValueError("invalid method")
        if content is not None and json is not None:
            raise ValueError("pass content or json, not both")
        request_headers = self._clean_headers(headers)
        body = content
        if json is not None:
            body = _json.dumps(json, separators=(",", ":"), ensure_ascii=False).encode()
            request_headers.setdefault("content-type", "application/json")
        credentials = _ALWAYS_DROPPED_ON_NEW_ORIGIN | {h.lower() for h in credential_headers}

        budget = self._policy.connect_timeout_s + self._policy.read_timeout_s
        if deadline is not None:
            if deadline.tzinfo is None:
                raise ValueError("deadline must be timezone-aware")
            remaining = (deadline - datetime.now(UTC)).total_seconds()
            if remaining <= 0:
                raise HttpTimeoutError("deadline expired")
            budget = min(budget, remaining)

        started = time.monotonic()
        try:
            async with asyncio.timeout(budget):
                return await self._follow(method, url, request_headers, body, credentials, started)
        except TimeoutError:
            raise HttpTimeoutError("request timed out") from None

    # --------------------------------------------------------------------- internals

    @staticmethod
    def _clean_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
        out: dict[str, str] = {}
        for name, value in (headers or {}).items():
            lowered = name.lower()
            if not _HEADER_NAME.fullmatch(name):
                raise ValueError("invalid header name")
            if lowered in _FORBIDDEN_REQUEST_HEADERS:
                raise ValueError(f"header {lowered!r} cannot be set by the caller")
            if not value.isascii() or any(c in value for c in "\r\n\0"):
                raise ValueError("invalid header value")
            out[lowered] = value
        return out

    def _parse_url(self, url: str) -> _Target:
        policy = self._policy
        if len(url) > _MAX_URL_LENGTH:
            raise TargetNotAllowedError("url too long")
        if any(ord(c) <= 0x20 or ord(c) == 0x7F or c == "\\" for c in url):
            raise TargetNotAllowedError("invalid url")
        try:
            parts = urlsplit(url)
        except ValueError:
            raise TargetNotAllowedError("invalid url") from None
        scheme = parts.scheme.lower()
        if scheme != "https" and not (scheme == "http" and policy.allow_http):
            raise TargetNotAllowedError("scheme not allowed")
        netloc = parts.netloc
        if not netloc:
            raise TargetNotAllowedError("empty host")
        if "@" in netloc:
            raise TargetNotAllowedError("userinfo not allowed")

        port_text: str | None
        if netloc.startswith("["):
            end = netloc.find("]")
            if end == -1:
                raise TargetNotAllowedError("invalid host")
            host_text, rest = netloc[: end + 1], netloc[end + 1 :]
            if rest and not rest.startswith(":"):
                raise TargetNotAllowedError("invalid host")
            port_text = rest[1:] if rest else None
        elif netloc.count(":") > 1:
            raise TargetNotAllowedError("invalid host")
        else:
            host_text, sep, tail = netloc.partition(":")
            port_text = tail if sep else None

        if port_text is None:
            port = 443 if scheme == "https" else 80
        elif _PORT.fullmatch(port_text):
            port = int(port_text)
        else:
            raise TargetNotAllowedError("invalid port")
        if not 1 <= port <= 65535 or not (
            port == 443 or (port == 80 and policy.allow_http) or port in policy.allowed_ports
        ):
            raise TargetNotAllowedError("port not allowed")

        try:
            host = parse_host(host_text)
        except ValueError:
            raise TargetNotAllowedError("invalid host") from None
        if isinstance(host, str) and is_denied_name(host):
            raise TargetNotAllowedError("local host name")

        path = quote(parts.path or "/", safe=_PATH_SAFE)
        query = f"?{quote(parts.query, safe=_QUERY_SAFE)}" if parts.query else ""
        return _Target(scheme=scheme, host=host, port=port, target=path + query)

    async def _resolve(self, target: _Target) -> list[IPAddress]:
        host = target.host
        if not isinstance(host, str):
            return check_resolved([str(host)], allow_loopback=self._allow_loopback)
        try:
            async with asyncio.timeout(self._policy.connect_timeout_s):
                answers = await self._resolver(host, target.port)
        except TimeoutError:
            raise HttpTimeoutError("dns timeout") from None
        except OSError:
            raise HttpDnsError("dns resolution failed") from None
        if not answers:
            raise HttpDnsError("dns returned no addresses")
        return check_resolved(answers, allow_loopback=self._allow_loopback)

    def _build_transport(self, ip: str, sni: str) -> httpx.AsyncHTTPTransport:
        """The default per-hop transport: one connection, no keep-alive, no env proxies."""
        return httpx.AsyncHTTPTransport(
            verify=self._ssl_context,
            trust_env=False,
            http1=True,
            http2=False,
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
            retries=0,
        )

    def _open_transport(self, ip: str, sni: str) -> tuple[httpx.AsyncBaseTransport, bool]:
        if self._transport_factory is not None:
            return self._transport_factory(ip, sni), True
        if self._transport is not None:
            return self._transport, False
        return self._build_transport(ip, sni), True

    @contextlib.asynccontextmanager
    async def _hop(
        self,
        target: _Target,
        addresses: list[IPAddress],
        method: str,
        headers: dict[str, str],
        content: bytes | None,
    ) -> AsyncIterator[httpx.Response]:
        policy = self._policy
        hop_headers = {
            "user-agent": _USER_AGENT,
            **headers,
            "host": target.authority,
            "accept-encoding": "gzip, deflate",
            "connection": "close",
        }
        sni = target.host if isinstance(target.host, str) else None
        timeout = httpx.Timeout(
            connect=policy.connect_timeout_s,
            read=policy.read_timeout_s,
            write=policy.read_timeout_s,
            pool=policy.connect_timeout_s,
        )
        last: Exception | None = None
        for ip in addresses:
            ip_text = f"[{ip}]" if isinstance(ip, ipaddress.IPv6Address) else str(ip)
            transport, owned = self._open_transport(str(ip), sni or str(ip))
            client = httpx.AsyncClient(
                transport=transport,
                trust_env=False,
                http2=False,
                follow_redirects=False,
                timeout=timeout,
            )
            try:
                request = client.build_request(
                    method,
                    f"{target.scheme}://{ip_text}:{target.port}{target.target}",
                    headers=hop_headers,
                    content=content,
                    extensions={"sni_hostname": sni} if sni is not None else None,
                )
                response = await client.send(request, stream=True, follow_redirects=False)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                last = exc
                if owned:
                    await transport.aclose()
                continue
            except httpx.TimeoutException:
                if owned:
                    await transport.aclose()
                raise HttpTimeoutError("request timed out") from None
            except httpx.HTTPError as exc:
                if owned:
                    await transport.aclose()
                raise HttpTransportError(f"transport error: {type(exc).__name__}") from None
            try:
                yield response
            finally:
                await response.aclose()
                if owned:
                    await transport.aclose()
            return
        if isinstance(last, httpx.ConnectTimeout):
            raise HttpTimeoutError("connect timed out")
        if _caused_by_ssl(last):
            if _caused_by(last, ssl.SSLCertVerificationError):
                raise HttpTlsError("tls certificate verification failed", certificate=True)
            raise HttpTlsError("tls handshake failed", certificate=False)
        raise HttpConnectError("connection failed")

    async def _follow(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        content: bytes | None,
        credentials: frozenset[str],
        started: float,
    ) -> SafeResponse:
        previous: _Target | None = None
        for hop in range(self._policy.max_redirects + 1):
            if self._url_guard is not None:
                self._url_guard(url)
            target = self._parse_url(url)
            if previous is not None:
                if previous.scheme == "https" and target.scheme == "http":
                    raise TargetNotAllowedError("https to http redirect")
                if target.origin != previous.origin:
                    headers = {k: v for k, v in headers.items() if k not in credentials}
            addresses = await self._resolve(target)
            async with self._hop(target, addresses, method, headers, content) as response:
                location = response.headers.get("location", "").strip()
                if response.status_code in _REDIRECT_STATUSES and location:
                    if hop == self._policy.max_redirects:
                        raise HttpTransportError("too many redirects")
                    status = response.status_code
                    if (status in (301, 302) and method == "POST") or (
                        status == 303 and method not in ("GET", "HEAD")
                    ):
                        method, content = "GET", None
                        headers = {k: v for k, v in headers.items() if k != "content-type"}
                    previous = target
                    url = urljoin(target.url, location)
                    continue
                data = await self._read_body(response, method)
                return SafeResponse(
                    status_code=response.status_code,
                    headers=self._response_headers(response),
                    content=data,
                    url=target.url,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                )
        raise HttpTransportError("too many redirects")  # pragma: no cover

    @staticmethod
    def _response_headers(response: httpx.Response) -> Mapping[str, str]:
        merged = {k.lower(): v for k, v in response.headers.items()}
        merged.pop("content-encoding", None)  # the body we return is already decoded
        merged.pop("content-length", None)
        return MappingProxyType(merged)

    async def _read_body(self, response: httpx.Response, method: str) -> bytes:
        cap = self._policy.max_response_bytes
        encoding = _content_encoding(response.headers.get("content-encoding"))
        if method == "HEAD":
            return b""
        declared = response.headers.get("content-length")
        if declared is not None:
            if not declared.isascii() or not declared.isdigit():
                raise HttpTransportError("invalid content-length")
            if int(declared) > cap:
                raise SizeLimitError("response exceeds the size limit")
        decoder = _Decoder(encoding) if encoding is not None else None
        out = bytearray()
        raw_total = 0
        try:
            async for chunk in response.aiter_raw():
                raw_total += len(chunk)
                if raw_total > cap:
                    raise SizeLimitError("response exceeds the size limit")
                out += decoder.feed(chunk, cap - len(out)) if decoder else chunk
                if len(out) > cap:
                    raise SizeLimitError("response exceeds the size limit")
        except httpx.TimeoutException:
            raise HttpTimeoutError("request timed out") from None
        except httpx.HTTPError as exc:
            raise HttpTransportError(f"transport error: {type(exc).__name__}") from None
        if decoder is not None:
            decoder.finish()
        return bytes(out)
