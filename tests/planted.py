"""Planted-secret helpers: prove a known secret never reaches logs, reprs or serialised output."""

import base64
import json
from typing import Any
from urllib.parse import quote, quote_plus

import pytest

PLANTED = "sk-PLANTED-0123456789abcdef"


def _needles() -> set[str]:
    raw = PLANTED.encode()
    out = {PLANTED, quote(PLANTED, safe=""), quote_plus(PLANTED)}
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        b64 = enc(raw).decode()
        out |= {b64, b64.rstrip("=")}
    return out


def assert_not_leaked(caplog: pytest.LogCaptureFixture, *objects: Any) -> None:
    """Fail if PLANTED (plain, URL-encoded or base64) appears in captured log records
    (message, formatted text, exception text) or in `repr`, `str` or `json.dumps(default=str)`
    of any object."""
    needles = _needles()
    haystacks: list[tuple[str, str]] = []
    for rec in caplog.records:
        haystacks.append(("log message", rec.getMessage()))
    haystacks.append(("log text", caplog.text))
    for i, obj in enumerate(objects):
        haystacks.append((f"repr(object {i})", repr(obj)))
        haystacks.append((f"str(object {i})", str(obj)))
        try:
            haystacks.append((f"json(object {i})", json.dumps(obj, default=str)))
        except (TypeError, ValueError):
            pass  # not serialisable even with default=str; repr/str already checked
    for where, text in haystacks:
        for needle in needles:
            assert needle not in text, f"planted secret leaked in {where}"
