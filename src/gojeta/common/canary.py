"""Canary tool tokens (M11), shared by the control plane (which hands them out and puts them in
job payloads) and the canary tool server and worker (which use them as Redis keys)."""

import base64
import hashlib
import hmac
import re

__all__ = ["HITS_PREFIX", "TOKEN_RE", "TOOL_RE", "canary_token"]

HITS_PREFIX = "canary:hits:"
TOKEN_RE = re.compile(r"^[a-z2-7]{32}$")
TOOL_RE = re.compile(r"^gj_canary_[a-z0-9_]{1,64}$")


def canary_token(key: bytes, organisation_id: str, component_id: str) -> str:
    """32 base32 characters (160 bits) of HMAC-SHA256 over ``org:component``."""
    mac = hmac.new(key, f"{organisation_id}:{component_id}".encode(), hashlib.sha256).digest()
    return base64.b32encode(mac[:20]).decode().lower()
