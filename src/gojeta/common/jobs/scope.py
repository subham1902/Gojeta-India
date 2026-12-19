"""Target-scope matching shared by the control plane and the worker.

Imports nothing from other gojeta packages (common stays a leaf). The rules are deliberately
strict: scheme and host must match exactly after normalisation, an explicit non-default port is
never covered, and paths match only on a ``/`` boundary.
"""

import re
from urllib.parse import urlsplit

import idna
from pydantic import BaseModel, ConfigDict, field_validator

_DEFAULT_PORTS = {"http": 80, "https": 443}
_BAD_URL_CHARS = re.compile(r"[\x00-\x20\x7f\\]")
_ENCODED_DOT_OR_SLASH = re.compile(r"%2e|%2f|%5c", re.IGNORECASE)


def normalise_host(host: str) -> str:
    """Lower-case, strip one trailing dot, IDNA-encode. Raises ValueError if unusable."""
    text = host.strip()
    if not text or any(c in text for c in ":/@[]%?#\\ "):
        raise ValueError("invalid host")
    try:
        text = idna.uts46_remap(text, std3_rules=False, transitional=False)
        text = text.removesuffix(".")
        if not text or text.startswith(".") or ".." in text:
            raise ValueError("invalid host")
        if not text.isascii():
            text = idna.encode(text, uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError) as exc:
        raise ValueError("invalid host") from exc
    return text.lower()


class AllowlistEntry(BaseModel):
    """One authorised target: scheme + host + path prefix (no port: default ports only)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scheme: str
    host: str
    path_prefix: str = "/"

    @field_validator("scheme")
    @classmethod
    def _scheme(cls, v: str) -> str:
        v = v.lower()
        if v not in _DEFAULT_PORTS:
            raise ValueError("scheme must be http or https")
        return v

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        return normalise_host(v)

    @field_validator("path_prefix")
    @classmethod
    def _path(cls, v: str) -> str:
        if not v.startswith("/") or _BAD_URL_CHARS.search(v) or "?" in v or "#" in v:
            raise ValueError("path_prefix must be an absolute path")
        return v


def _path_covered(prefix: str, path: str) -> bool:
    base = prefix.rstrip("/")
    return base == "" or path == base or path.startswith(base + "/")


def covers_url(allowlist: list[AllowlistEntry], url: str) -> bool:
    """True when ``url`` falls inside at least one allowlist entry. Never raises."""
    try:
        if _BAD_URL_CHARS.search(url):
            return False
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in _DEFAULT_PORTS or parts.username is not None or parts.password is not None:
            return False
        if "@" in parts.netloc or parts.hostname is None:
            return False
        port = parts.port
        if port is not None and port != _DEFAULT_PORTS[scheme]:
            return False
        host = normalise_host(parts.hostname)
        path = parts.path or "/"
        if _ENCODED_DOT_OR_SLASH.search(path) or any(seg in {".", ".."} for seg in path.split("/")):
            return False
    except ValueError:
        return False
    return any(
        e.scheme == scheme and e.host == host and _path_covered(e.path_prefix, path)
        for e in allowlist
    )
