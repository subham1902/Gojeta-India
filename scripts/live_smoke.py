"""Manual, keyless live connectivity probe for the Anthropic Messages connector.

NOT FOR CI, and not collected by pytest (it lives outside `tests/`). It needs outbound access to
the API host, so running it from a session needs the owner's go-ahead.

    python scripts/live_smoke.py [--base-url https://api.anthropic.com] [--model claude-opus-5-5]

No API key is used anywhere (owner decision, 19 Dec 2026): the script takes no key option and
reads no key from the environment. It runs the connector's `validate_connection` with no
credential through a real `SafeHttpClient` (DNS, IP pinning, TLS with SNI, the
`anthropic-version` header, size caps and error mapping).

Pass condition: the API answers HTTP 401 with the documented error envelope
`{"type": "error", "error": {"type": "authentication_error", ...}}`, and the connector maps it to
`ConnectorAuthError`. Anything else fails (DNS or TLS failure, a refused target, a timeout, a
non-JSON or differently shaped 401, a 2xx, any redirect). Redirects are never followed
(`HttpPolicy(max_redirects=0)`, as in the worker): a 401 from another host proves nothing about
the API. Generation through a real model is not tested here.

Output is one JSON object, also for invalid arguments (`mapped_error: "InvalidArguments"`).
When no response arrives, `error_type` names the transport failure instead of the API's error
type: `tls_verification_failed` (for example egress that re-signs TLS; `reachable` is true),
`tls_handshake_failed`, `connect_failed`, `dns_failed`, `timeout`, `target_not_allowed` or
`transport_error`.
Response bodies are never printed beyond the parsed `error.type`. The exit code is 0 only on the
pass condition.
"""

import argparse
import asyncio
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from pydantic import ValidationError

from gojeta.common.net import HttpError, HttpPolicy, SafeHttpClient
from gojeta.common.net.errors import (
    HttpConnectError,
    HttpDnsError,
    HttpTimeoutError,
    HttpTlsError,
    TargetNotAllowedError,
)
from gojeta.common.net.safe_http import SafeResponse
from gojeta.connectors.base.contract import (
    CancelToken,
    ConnectorContext,
    ConnectorError,
    LimitGuard,
)
from gojeta.connectors.llm.anthropic_messages import (
    AnthropicMessagesConfig,
    AnthropicMessagesConnector,
)

DEFAULT_BASE_URL = "https://api.anthropic.com"
DEFAULT_MODEL = "claude-opus-5-5"
EXPECTED_MAPPING = "ConnectorAuthError"
INVALID_ARGUMENTS = "InvalidArguments"
_ERROR_TYPE = re.compile(r"^[a-z_]{1,64}$")
_PROBE_TIMEOUT_S = 30


@dataclass(frozen=True)
class ProbeResult:
    reachable: bool
    tls_ok: bool
    status_code: int | None
    error_type: str | None
    request_id_present: bool
    mapped_error: str | None = None
    latency_ms: int | None = None

    @property
    def wire_ok(self) -> bool:
        """The response is the documented 401 authentication_error envelope."""
        return (
            self.reachable
            and self.tls_ok
            and self.status_code == 401
            and self.error_type == "authentication_error"
        )

    @property
    def passed(self) -> bool:
        return self.wire_ok and self.mapped_error == EXPECTED_MAPPING

    @classmethod
    def unreachable(
        cls, mapped_error: str | None, error_type: str | None = None, *, reachable: bool = False
    ) -> "ProbeResult":
        return cls(reachable, False, None, error_type, False, mapped_error)

    @classmethod
    def transport_failure(cls, err: HttpError, mapped_error: str | None) -> "ProbeResult":
        """No response: name the transport failure in `error_type` (a fixed category, never
        the exception text). TLS failures mean the host accepted a TCP connection."""
        if isinstance(err, HttpTlsError):
            kind = "tls_verification_failed" if err.certificate else "tls_handshake_failed"
            return cls.unreachable(mapped_error, kind, reachable=True)
        if isinstance(err, TargetNotAllowedError):
            return cls.unreachable(mapped_error, "target_not_allowed")
        if isinstance(err, HttpDnsError):
            return cls.unreachable(mapped_error, "dns_failed")
        if isinstance(err, HttpConnectError):
            return cls.unreachable(mapped_error, "connect_failed")
        if isinstance(err, HttpTimeoutError):
            return cls.unreachable(mapped_error, "timeout")
        return cls.unreachable(mapped_error, "transport_error", reachable=True)

    def to_json(self) -> dict[str, Any]:
        return {**asdict(self), "passed": self.passed}


def classify_keyless_probe(status: int, headers: Mapping[str, str], body: bytes) -> ProbeResult:
    """Read the wire facts of one response. Only `error.type` is taken from the body."""
    error_type: str | None = None
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, dict) and data.get("type") == "error":
        err = data.get("error")
        kind = err.get("type") if isinstance(err, dict) else None
        if isinstance(kind, str):
            error_type = kind if _ERROR_TYPE.match(kind) else "unrecognised"
    lowered = {k.lower() for k in headers}
    return ProbeResult(
        reachable=True,
        tls_ok=True,
        status_code=status,
        error_type=error_type,
        request_id_present="request-id" in lowered,
    )


class _RecordingClient(SafeHttpClient):
    """Keeps every response so the probe can report wire facts the connector maps away."""

    responses: list[SafeResponse]
    errors: list[HttpError]

    async def request(self, *args: Any, **kwargs: Any) -> SafeResponse:
        try:
            resp = await super().request(*args, **kwargs)
        except HttpError as e:
            self.errors.append(e)  # the connector maps it to a constant error; keep the kind
            raise
        self.responses.append(resp)
        return resp


async def run_probe(
    base_url: str = DEFAULT_BASE_URL,
    model: str = DEFAULT_MODEL,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Any = None,
) -> ProbeResult:
    """One keyless `validate_connection`. `transport` and `resolver` exist for offline tests."""
    try:
        config = AnthropicMessagesConfig(base_url=base_url, model=model)  # type: ignore[arg-type]
    except ValidationError:
        return ProbeResult.unreachable(INVALID_ARGUMENTS)  # never echo the rejected values
    # No redirects: a 3xx fails the probe (no response is recorded, so it reports unreachable).
    client = _RecordingClient.for_cloud(
        HttpPolicy(max_redirects=0), resolver=resolver, transport=transport
    )
    assert isinstance(client, _RecordingClient)
    client.responses = []
    client.errors = []
    ctx = ConnectorContext(
        config=config,
        credential=None,
        http=client,
        limits=LimitGuard(2, None),
        deadline=datetime.now(UTC) + timedelta(seconds=_PROBE_TIMEOUT_S),
        cancel=CancelToken(),
        sleep=asyncio.sleep,
    )
    mapped: str
    try:
        outcome = await AnthropicMessagesConnector().validate_connection(ctx)
        mapped = f"ValidationResult(ok={outcome.ok})"
    except ConnectorError as e:
        mapped = type(e).__name__
    if not client.responses:
        if client.errors:
            return ProbeResult.transport_failure(client.errors[-1], mapped)
        return ProbeResult.unreachable(mapped)
    resp = client.responses[-1]
    result = classify_keyless_probe(resp.status_code, resp.headers, resp.content)
    return replace(
        result,
        tls_ok=resp.url.startswith("https://"),
        mapped_error=mapped,
        latency_ms=resp.elapsed_ms,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    args = parser.parse_args(argv)
    result = asyncio.run(run_probe(args.base_url, args.model))
    print(json.dumps(result.to_json(), indent=2))
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
