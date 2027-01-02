"""Ed25519 signatures over report manifests (ROADMAP M7)."""

import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from gojeta.common.jobs.protocol import b64url_decode, b64url_encode

__all__ = ["canonical", "load_signing_key", "public_key_b64", "sign_manifest", "verify_manifest"]


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def load_signing_key(b64url_seed: str) -> Ed25519PrivateKey:
    try:
        return Ed25519PrivateKey.from_private_bytes(b64url_decode(b64url_seed.strip()))
    except ValueError:
        raise ValueError("invalid report signing key") from None


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b64url_encode(raw)


def sign_manifest(manifest: dict[str, Any], key: Ed25519PrivateKey) -> str:
    return b64url_encode(key.sign(canonical(manifest)))


def verify_manifest(manifest: dict[str, Any], signature: str, public_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64url_decode(public_b64))
        pub.verify(b64url_decode(signature), canonical(manifest))
    except (InvalidSignature, ValueError):
        return False
    return True
