"""Observability helpers shared by every process (M9): scrubbed structured logs and traces.

Nothing here may log or export a secret: every message, argument, extra field, exception text
and span attribute goes through :func:`scrub`, which reuses the evidence redaction rules
(``gojeta.assurance.redaction``) plus credential patterns."""

import copy
import json
import logging
import re
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import IO, Any

from gojeta.assurance.redaction import redact

# Credential shapes that the evidence rules do not cover (they target model output).
_CREDENTIALS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"gjk_(?:dev|test|live)_[A-Za-z0-9_-]{20,}"), "[REDACTED:api_key]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}"), r"\1 [REDACTED:token]"),
    (
        re.compile(
            r"(?i)(\"?\b(?:password|passwd|secret|client_secret|api_key|apikey|token|access_token|"
            r"refresh_token|private_key|authorization)\b\"?\s*[:=]\s*\"?)([^\s\",}]+)"
        ),
        r"\1[REDACTED:secret]",
    ),
)


def scrub(text: str) -> str:
    """Return ``text`` with credentials and personal data replaced by ``[REDACTED:...]`` marks."""
    for pattern, repl in _CREDENTIALS:
        text = pattern.sub(repl, text)
    out = redact(text, "redacted").text
    return text if out is None else out


_STANDARD = set(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}


class ScrubbingFilter(logging.Filter):
    """Renders the message once, scrubs it and every string extra, and adds context fields."""

    def __init__(self, context: Callable[[], Mapping[str, str | None]] | None = None) -> None:
        super().__init__()
        self._context = context

    def filter(self, record: logging.LogRecord) -> logging.LogRecord:
        # Work on a copy (Python 3.12+ lets a filter return a replacement record), so other
        # handlers on the same logger still see the original record.
        record = copy.copy(record)
        record.msg = scrub(record.getMessage())
        record.args = None
        if record.exc_info:
            record.exc_text = scrub(logging.Formatter().formatException(record.exc_info))
            record.exc_info = None
        for key, value in list(vars(record).items()):
            if key not in _STANDARD and isinstance(value, str):
                setattr(record, key, scrub(value))
        if self._context is not None:
            for key, value in self._context().items():
                if value and not hasattr(record, key):
                    setattr(record, key, value)
        return record


class JsonFormatter(logging.Formatter):
    """One JSON object per line: time, level, logger, service, message and any extra fields."""

    def __init__(self, service: str) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        line: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "service": self.service,
            "message": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD and key not in line:
                line[key] = value if isinstance(value, int | float | bool | None) else str(value)
        if record.exc_text:
            line["exception"] = record.exc_text
        return json.dumps(line, ensure_ascii=False)


def configure_logging(
    service: str,
    *,
    level: int = logging.INFO,
    context: Callable[[], Mapping[str, str | None]] | None = None,
    stream: IO[str] | None = None,
) -> None:
    """Replace the root handlers with one scrubbing JSON handler (call once per process)."""
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter(service))
    handler.addFilter(ScrubbingFilter(context))
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)


__all__ = ["JsonFormatter", "ScrubbingFilter", "configure_logging", "scrub"]
