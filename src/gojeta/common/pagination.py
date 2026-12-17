"""Keyset pagination: opaque cursors over `(created_at, id)`, newest first.

Cursor = base64url (no padding) of `<created_at ISO 8601 with microseconds, UTC>|<id>`.
"""

import base64
import binascii
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from gojeta.common.errors import ApiError, ErrorCode

DEFAULT_LIMIT = 50
MAX_LIMIT = 200
_MAX_CURSOR_LEN = 512


class PageParams(BaseModel):
    limit: int = Field(DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = Field(None, max_length=_MAX_CURSOR_LEN)


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None = None


def encode_cursor(created_at: datetime, id: str) -> str:
    if created_at.tzinfo is None:
        raise ValueError("created_at must be timezone-aware")
    stamp = created_at.astimezone(UTC).isoformat(timespec="microseconds")
    return base64.urlsafe_b64encode(f"{stamp}|{id}".encode()).rstrip(b"=").decode("ascii")


def _bad() -> ApiError:
    return ApiError(ErrorCode.BAD_REQUEST, "Invalid cursor.")


def decode_cursor(cursor: str) -> tuple[datetime, str]:
    if not cursor or len(cursor) > _MAX_CURSOR_LEN or not cursor.isascii():
        raise _bad()
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode("utf-8")
        stamp, sep, id_ = raw.partition("|")
        if not sep or not id_ or "\x00" in id_:
            raise ValueError("shape")
        created_at = datetime.fromisoformat(stamp)
        if created_at.tzinfo is None:
            raise ValueError("naive timestamp")
        return created_at.astimezone(UTC), id_
    except (binascii.Error, UnicodeDecodeError, ValueError, OverflowError) as e:
        raise _bad() from e
