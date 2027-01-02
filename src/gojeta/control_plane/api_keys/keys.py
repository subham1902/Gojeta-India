"""API key generation and verification. Pure functions; no I/O.

Key format: ``gjk_{env}_{43 base64url chars}``. The first 16 characters are the lookup
``prefix``; the stored ``secret_hash`` is the hex HMAC-SHA256 of the full key under a pepper.
"""

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from typing import Literal

ALL_SCOPES: frozenset[str] = frozenset(
    {
        "projects:read",
        "projects:write",
        "connectors:read",
        "connectors:write",
        "authorisations:read",
        "authorisations:write",
        "systems:read",
        "systems:write",
        "assessments:read",
        "assessments:write",
        "assessments:approve",
        "findings:read",
        "findings:write",
        "evidence:read",
        "reports:read",
        "reports:write",
        "audit:read",
        "api_keys:admin",
        "members:admin",
        "runners:admin",
        "webhooks:admin",
        "admin:killswitch",
    }
)
KILLSWITCH_SCOPE = "admin:killswitch"

PREFIX_LENGTH = 16
KEY_RE = re.compile(r"gjk_(?:dev|test|live)_[A-Za-z0-9_-]{43}")


@dataclass(frozen=True)
class GeneratedKey:
    full_key: str = field(repr=False)
    prefix: str
    secret_hash: str = field(repr=False)


def hash_api_key(full_key: str, pepper: bytes) -> str:
    return hmac.new(pepper, full_key.encode(), hashlib.sha256).hexdigest()


def generate_api_key(env: Literal["dev", "test", "live"], pepper: bytes) -> GeneratedKey:
    secret = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    full_key = f"gjk_{env}_{secret}"
    return GeneratedKey(
        full_key=full_key,
        prefix=full_key[:PREFIX_LENGTH],
        secret_hash=hash_api_key(full_key, pepper),
    )


def is_well_formed(full_key: str) -> bool:
    return KEY_RE.fullmatch(full_key) is not None


def verify_api_key(full_key: str, secret_hash: str, pepper: bytes) -> bool:
    return hmac.compare_digest(hash_api_key(full_key, pepper), secret_hash)
