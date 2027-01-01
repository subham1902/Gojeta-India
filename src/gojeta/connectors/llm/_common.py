"""HTTP helpers shared by the LLM connectors. Private to `gojeta.connectors.llm`."""

import contextlib
import math
from collections.abc import Iterator
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from gojeta.common.net.safe_http import SafeResponse
from gojeta.common.secrets_util import scrub
from gojeta.connectors.base.contract import (
    ConnectorContext,
    ConnectorError,
    ConnectorTimeout,
    LimitExceeded,
)

_MAX_RETRY_AFTER_S = 60.0


def _header_text_ok(value: str) -> bool:
    return value.isascii() and not any(c in value for c in "\r\n\0")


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


@contextlib.contextmanager
def _credentialed(ctx: ConnectorContext) -> Iterator[None]:
    """Every ConnectorError leaving a public method scrubs the credential in str/repr."""
    try:
        yield
    except ConnectorError as e:
        e.with_credential(ctx.credential)
        raise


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
