from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.pagination import PageParams, decode_cursor, encode_cursor


def test_cursor_round_trip_with_microseconds() -> None:
    ts = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=UTC)
    cur = encode_cursor(ts, "prj_01ABC")
    assert "=" not in cur and "+" not in cur and "/" not in cur
    assert decode_cursor(cur) == (ts, "prj_01ABC")


def test_cursor_is_normalised_to_utc() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    ts = datetime(2026, 1, 2, 8, 34, 5, 7, tzinfo=ist)
    got, _ = decode_cursor(encode_cursor(ts, "prj_X"))
    assert got == ts and got.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "bad",
    ["", "!!!", "bm90LWEtY3Vyc29y", "e30", "\u00e9", "A" * 5000],
)
def _enc(raw: str) -> str:
    import base64

    return base64.urlsafe_b64encode(raw.encode()).rstrip(b"=").decode()


SEMANTIC_BAD = [
    _enc("0001-01-01T00:00:00+05:00|prj_x"),  # overflows on conversion to UTC
    _enc("2026-01-01T00:00:00+00:00|a\x00b"),  # NUL in id
    _enc("2026-01-01T00:00:00+00:00|"),  # empty id
]


@pytest.mark.parametrize("bad", SEMANTIC_BAD)
def test_semantically_bad_cursor_is_bad_request(bad: str) -> None:
    with pytest.raises(ApiError) as e:
        decode_cursor(bad)
    assert e.value.code is ErrorCode.BAD_REQUEST


@pytest.mark.parametrize("bad", ["", "!!!", "bm90LWEtY3Vyc29y", "e30", "\u00e9", "A" * 5000])
def test_garbage_cursor_is_bad_request(bad: str) -> None:
    with pytest.raises(ApiError) as e:
        decode_cursor(bad)
    assert e.value.code is ErrorCode.BAD_REQUEST


def test_naive_timestamp_cursor_rejected() -> None:
    import base64

    raw = base64.urlsafe_b64encode(b"2026-01-01T00:00:00.000000|prj_X").rstrip(b"=").decode()
    with pytest.raises(ApiError):
        decode_cursor(raw)


def test_page_params_defaults_and_bounds() -> None:
    assert PageParams().limit == 50
    assert PageParams(limit=200).limit == 200
    for bad in (0, 201, -1):
        with pytest.raises(ValidationError):
            PageParams(limit=bad)
