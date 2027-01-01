"""Ed25519 signing and verification of jobs. The signature covers the raw canonical bytes."""

import json
from collections.abc import Mapping
from datetime import datetime, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import ValidationError

from gojeta.common.jobs.protocol import (
    SUPPORTED_JOB_TYPES,
    JobEnvelope,
    JobRejected,
    SignedJob,
    b64url_decode,
    b64url_encode,
    canonical_json,
)

CLOCK_SKEW = timedelta(seconds=60)
_RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


def sign_job(envelope: JobEnvelope, *, private_key: Ed25519PrivateKey, key_id: str) -> SignedJob:
    raw = canonical_json(envelope)
    return SignedJob(
        envelope_b64=b64url_encode(raw),
        key_id=key_id,
        signature=b64url_encode(private_key.sign(raw)),
    )


def verify_job(
    signed: SignedJob, *, verify_keys: Mapping[str, Ed25519PublicKey], now: datetime
) -> JobEnvelope:
    """Check key, signature (over the decoded bytes), then parse. Raises JobRejected."""
    key = verify_keys.get(signed.key_id)
    if key is None:
        raise JobRejected("unknown_key")
    try:
        raw = b64url_decode(signed.envelope_b64)
        key.verify(b64url_decode(signed.signature), raw)
    except (ValueError, InvalidSignature):
        raise JobRejected("bad_signature") from None
    try:
        doc = json.loads(raw)
    except ValueError:  # includes UnicodeDecodeError
        raise JobRejected("malformed") from None
    if not isinstance(doc, dict):
        raise JobRejected("malformed")
    job_type = doc.get("job_type")
    if isinstance(job_type, str) and job_type not in SUPPORTED_JOB_TYPES:
        raise JobRejected("unsupported_job_type")
    try:
        envelope = JobEnvelope.model_validate_json(raw)
    except ValidationError:
        raise JobRejected("malformed") from None
    if now > envelope.expires_at:
        raise JobRejected("expired")
    if envelope.issued_at - now > CLOCK_SKEW:
        raise JobRejected("malformed")
    return envelope


def load_private_key(b64url: str) -> Ed25519PrivateKey:
    try:
        return Ed25519PrivateKey.from_private_bytes(b64url_decode(b64url.strip()))
    except ValueError:
        raise ValueError("invalid Ed25519 private key") from None


def _load_public(b64url: str) -> Ed25519PublicKey:
    try:
        return Ed25519PublicKey.from_public_bytes(b64url_decode(b64url.strip()))
    except ValueError:
        raise ValueError("invalid Ed25519 public key") from None


def parse_verify_keys(spec: str) -> dict[str, Ed25519PublicKey]:
    """Parse ``kid1=b64url,kid2=b64url``. Empty string gives no keys."""
    keys: dict[str, Ed25519PublicKey] = {}
    for item in (p.strip() for p in spec.split(",")):
        if not item:
            continue
        kid, sep, value = item.partition("=")
        if not sep or not kid.strip() or kid.strip() in keys:
            raise ValueError("invalid verify key list")
        keys[kid.strip()] = _load_public(value)
    return keys


def generate_keypair() -> tuple[str, str]:
    """Return (private, public), both base64url raw 32-byte keys."""
    private = Ed25519PrivateKey.generate()
    raw_private = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return b64url_encode(raw_private), b64url_encode(private.public_key().public_bytes(*_RAW))
