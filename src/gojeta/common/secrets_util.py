"""Helpers that keep secret material out of logs, reprs and error messages."""

import base64
import hmac
from collections.abc import Iterable
from typing import NoReturn
from urllib.parse import quote, quote_plus

REDACTED = "[REDACTED]"


class SecretBytes:
    """Holds secret bytes; the only way out is the explicit `reveal()`."""

    __slots__ = ("_value",)
    _value: bytes
    __hash__ = None  # type: ignore[assignment]  # mutable-style equality; never a dict key

    def __init__(self, value: bytes) -> None:
        if not isinstance(value, bytes | bytearray):
            raise TypeError("SecretBytes wraps bytes")
        object.__setattr__(self, "_value", bytes(value))

    def reveal(self) -> bytes:
        return self._value

    def __repr__(self) -> str:
        return "SecretBytes(****)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return format(repr(self), spec)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretBytes):
            return NotImplemented
        return hmac.compare_digest(self._value, other._value)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("SecretBytes is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("SecretBytes cannot be pickled or copied")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("SecretBytes cannot be pickled or copied")

    def __copy__(self) -> NoReturn:
        raise TypeError("SecretBytes cannot be pickled or copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("SecretBytes cannot be pickled or copied")


def _forms(secret: bytes) -> set[str]:
    out: set[str] = set()
    text = secret.decode("utf-8", errors="replace")
    if "\ufffd" not in text:
        out |= {text, quote(text, safe=""), quote_plus(text), quote(text), quote(text, safe="/")}
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        b64 = enc(secret).decode()
        out |= {b64, b64.rstrip("=")}
    return {f for f in out if f}


def scrub(text: str, secrets: Iterable[bytes | str]) -> str:
    """Replace every secret and its base64 / URL-encoded forms with `[REDACTED]`."""
    needles: set[str] = set()
    for s in secrets:
        raw = s.encode() if isinstance(s, str) else bytes(s)
        if raw:
            needles |= _forms(raw)
    # longest first so a short form never leaves a fragment of a longer one behind
    for needle in sorted(needles, key=len, reverse=True):
        text = text.replace(needle, REDACTED)
    return text
