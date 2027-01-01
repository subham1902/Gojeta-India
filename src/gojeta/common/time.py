"""Clock helper: one place for "now" so tests and callers agree on aware UTC."""

from datetime import UTC, datetime


def utcnow() -> datetime:
    return datetime.now(UTC)
