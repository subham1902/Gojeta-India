"""Sealed credential grants: X25519 ECDH to the worker key, HKDF-SHA256, AES-256-GCM.

The job ID is the AEAD associated data, so a grant cannot be replayed under another job.
Single-use enforcement (a second open of the same grant) is the worker's nonce store (Task 2/5).
"""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from gojeta.common.jobs.protocol import CredentialGrant, JobRejected, b64url_decode, b64url_encode
from gojeta.common.secrets_util import SecretBytes

_INFO = b"gojeta-credential-grant-v1"
_RAW_PUB = serialization.Encoding.Raw, serialization.PublicFormat.Raw


def _derive(shared: bytes, ephemeral_public: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=ephemeral_public, info=_INFO).derive(
        shared
    )


def seal_credential(
    plaintext: bytes, *, worker_public_key: X25519PublicKey, job_id: str
) -> CredentialGrant:
    ephemeral = X25519PrivateKey.generate()
    ephemeral_pub = ephemeral.public_key().public_bytes(*_RAW_PUB)
    key = _derive(ephemeral.exchange(worker_public_key), ephemeral_pub)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, job_id.encode())
    return CredentialGrant(
        ephemeral_public_key=b64url_encode(ephemeral_pub),
        nonce=b64url_encode(nonce),
        ciphertext=b64url_encode(ciphertext),
    )


def open_credential(
    grant: CredentialGrant, *, worker_private_key: X25519PrivateKey, job_id: str
) -> SecretBytes:
    """Decrypt a grant. Any failure raises JobRejected("bad_grant") with no detail."""
    try:
        ephemeral_pub = b64url_decode(grant.ephemeral_public_key)
        nonce = b64url_decode(grant.nonce)
        ciphertext = b64url_decode(grant.ciphertext)
        shared = worker_private_key.exchange(X25519PublicKey.from_public_bytes(ephemeral_pub))
        key = _derive(shared, ephemeral_pub)
        return SecretBytes(AESGCM(key).decrypt(nonce, ciphertext, job_id.encode()))
    except (ValueError, InvalidTag):
        raise JobRejected("bad_grant") from None


def generate_x25519_keypair() -> tuple[str, str]:
    """Return (private, public), both base64url raw 32-byte keys."""
    private = X25519PrivateKey.generate()
    raw_private = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return b64url_encode(raw_private), b64url_encode(private.public_key().public_bytes(*_RAW_PUB))


def load_x25519_private_key(b64url: str) -> X25519PrivateKey:
    try:
        return X25519PrivateKey.from_private_bytes(b64url_decode(b64url.strip()))
    except ValueError:
        raise ValueError("invalid X25519 private key") from None


def load_x25519_public_key(b64url: str) -> X25519PublicKey:
    try:
        return X25519PublicKey.from_public_bytes(b64url_decode(b64url.strip()))
    except ValueError:
        raise ValueError("invalid X25519 public key") from None
