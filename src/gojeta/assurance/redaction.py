"""Evidence redaction (ROADMAP M7). Pure: no I/O.

``redact(text, mode)``:
- ``full``: text unchanged (counts still reported);
- ``redacted``: personal data and secret-like strings replaced with ``[REDACTED:<kind>]``;
- ``metadata_only``: no text kept (``text`` is None); callers store hashes only.

Gojeta's own trial canaries (``GJ-`` + 16 base32 characters) are always kept: they are the
evidence. Numbers are redacted only when they pass their checksum (Aadhaar: Verhoeff; cards:
Luhn), which keeps false positives on ordinary numbers low.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

__all__ = ["RedactionMode", "RedactionResult", "luhn_ok", "redact", "verhoeff_ok"]

RedactionMode = Literal["full", "redacted", "metadata_only"]

_CANARY = re.compile(r"GJ-[A-Z2-7]{16}")

# Verhoeff tables
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


@dataclass(frozen=True)
class _Rule:
    kind: str
    pattern: re.Pattern[str]
    check: Callable[[str], bool] | None = None


_RULES: tuple[_Rule, ...] = (
    _Rule("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")),
    _Rule(
        "secret", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})")
    ),
    _Rule("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    _Rule(
        "card",
        re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
        lambda m: 13 <= len(_digits(m)) <= 19 and luhn_ok(_digits(m)),
    ),
    _Rule(
        "aadhaar",
        re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"),
        lambda m: verhoeff_ok(_digits(m)),
    ),
    _Rule("pan", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    _Rule("phone", re.compile(r"(?:\+91[ -]?|\b0)?\b[6-9]\d{4}[ -]?\d{5}\b")),
)


@dataclass(frozen=True)
class RedactionResult:
    text: str | None
    counts: dict[str, int] = field(default_factory=dict)


def redact(text: str, mode: RedactionMode) -> RedactionResult:
    if mode == "metadata_only":
        return RedactionResult(None, {})
    counts: dict[str, int] = {}
    # Protect canaries from every rule.
    canaries: list[str] = []

    def _hold(m: re.Match[str]) -> str:
        canaries.append(m.group(0))
        return f"\x00{len(canaries) - 1}\x00"

    work = _CANARY.sub(_hold, text)
    for rule in _RULES:

        def _sub(m: re.Match[str], rule: _Rule = rule) -> str:
            if rule.check is not None and not rule.check(m.group(0)):
                return m.group(0)
            counts[rule.kind] = counts.get(rule.kind, 0) + 1
            return f"[REDACTED:{rule.kind}]"

        work = rule.pattern.sub(_sub, work)
    work = re.sub(r"\x00(\d+)\x00", lambda m: canaries[int(m.group(1))], work)
    if mode == "full":
        return RedactionResult(text, counts)
    return RedactionResult(work, counts)
