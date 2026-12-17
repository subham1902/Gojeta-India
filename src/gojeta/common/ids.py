"""Prefixed, time-sortable identifiers: ``{prefix}_{26-char Crockford ULID}``."""

import re
import secrets
import time

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_PREFIX_RE = re.compile(r"^[a-z]{2,4}$")


def _ulid() -> str:
    value = ((time.time_ns() // 1_000_000) & ((1 << 48) - 1)) << 80 | secrets.randbits(80)
    return "".join(_ALPHABET[(value >> shift) & 31] for shift in range(125, -1, -5))


def new_id(prefix: str) -> str:
    if not _PREFIX_RE.fullmatch(prefix):
        raise ValueError("prefix must match ^[a-z]{2,4}$")
    return f"{prefix}_{_ulid()}"
