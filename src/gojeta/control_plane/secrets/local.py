"""AES-256-GCM secret store keyed by a keyring of KEK versions (G-ADR-023)."""

import base64
import os
import re
from collections.abc import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import Connection, text

from gojeta.common.config import Settings
from gojeta.common.ids import new_id
from gojeta.common.secrets_util import SecretBytes
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.secrets.store import (
    SecretDecryptError,
    SecretNotFound,
    SecretStoreConfigError,
)

_KEY_BYTES = 32
_NONCE_BYTES = 12
_REF_RE = re.compile(r"^sec_[0-9A-HJKMNP-TV-Z]{26}$")
_INVALID_REF_AUDIT_ID = "invalid"


def _aad(org_id: str, secret_id: str) -> bytes:
    return f"{org_id}|{secret_id}".encode()


def _decode_kek(setting: str, value: str | None) -> bytes:
    """base64url (padding optional) to exactly 32 bytes; errors name the setting only."""
    if not value:
        raise SecretStoreConfigError(f"{setting} is missing.")
    try:
        key = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        key = b""
    if len(key) != _KEY_BYTES:
        raise SecretStoreConfigError(f"{setting} must decode to 32 bytes (base64url).")
    return key


class LocalEncryptedSecretStore:
    """Envelope-free AES-256-GCM: one KEK version per row, AAD = `organisation_id|id`."""

    def __init__(self, keyring: Mapping[int, bytes], current_version: int) -> None:
        if os.environ.get("GOJETA_ENV") == "live":
            raise SecretStoreConfigError(
                "The local secret store must not run with GOJETA_ENV=live."
            )
        if current_version not in keyring:
            raise SecretStoreConfigError("The current KEK version is not in the keyring.")
        for version, key in keyring.items():
            if len(key) != _KEY_BYTES:
                raise SecretStoreConfigError(f"The KEK for version {version} must be 32 bytes.")
        self._keys = {int(v): bytes(k) for v, k in keyring.items()}
        self._current = current_version

    @classmethod
    def from_settings(cls, settings: Settings) -> "LocalEncryptedSecretStore":
        if settings.env == "live":
            raise SecretStoreConfigError(
                "The local secret store must not run with GOJETA_ENV=live."
            )
        keyring = {
            settings.secret_kek_version: _decode_kek(
                "GOJETA_SECRET_KEK",
                settings.secret_kek.get_secret_value() if settings.secret_kek else None,
            )
        }
        if settings.secret_kek_old is not None and settings.secret_kek_old.get_secret_value():
            old_version = settings.secret_kek_old_version
            if old_version is None:
                raise SecretStoreConfigError(
                    "GOJETA_SECRET_KEK_OLD_VERSION is required with GOJETA_SECRET_KEK_OLD."
                )
            if old_version == settings.secret_kek_version:
                raise SecretStoreConfigError(
                    "GOJETA_SECRET_KEK_OLD_VERSION must differ from GOJETA_SECRET_KEK_VERSION."
                )
            keyring[old_version] = _decode_kek(
                "GOJETA_SECRET_KEK_OLD", settings.secret_kek_old.get_secret_value()
            )
        return cls(keyring, settings.secret_kek_version)

    @property
    def current_version(self) -> int:
        return self._current

    @property
    def versions(self) -> frozenset[int]:
        return frozenset(self._keys)

    def __repr__(self) -> str:
        return f"LocalEncryptedSecretStore(versions={sorted(self._keys)}, current={self._current})"

    def put(self, conn: Connection, ctx: RequestContext, plaintext: bytes, purpose: str) -> str:
        if not isinstance(plaintext, bytes | bytearray) or not plaintext:
            raise ValueError("plaintext must be non-empty bytes")
        if not purpose:
            raise ValueError("purpose must be non-empty")
        secret_id = new_id("sec")
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = AESGCM(self._keys[self._current]).encrypt(
            nonce, bytes(plaintext), _aad(ctx.organisation_id, secret_id)
        )
        conn.execute(
            text(
                "INSERT INTO secrets (id, organisation_id, purpose, ciphertext, nonce, kek_version)"
                " VALUES (:id, :org, :purpose, :ct, :nonce, :ver)"
            ),
            {
                "id": secret_id,
                "org": ctx.organisation_id,
                "purpose": purpose,
                "ct": ciphertext,
                "nonce": nonce,
                "ver": self._current,
            },
        )
        record_audit(
            conn,
            ctx,
            action="secret.created",
            resource_type="secret",
            resource_id=secret_id,
            details={"purpose": purpose},
        )
        return secret_id

    @staticmethod
    def _reject_malformed(conn: Connection, ctx: RequestContext, ref: str, action: str) -> None:
        """A caller-supplied ref that is not a secret id is never queried or echoed."""
        if _REF_RE.fullmatch(ref):
            return
        record_audit(
            conn,
            ctx,
            action=action,
            resource_type="secret",
            resource_id=_INVALID_REF_AUDIT_ID,
            outcome="error",
        )
        raise SecretNotFound

    def get(self, conn: Connection, ctx: RequestContext, ref: str) -> SecretBytes:
        self._reject_malformed(conn, ctx, ref, "secret.accessed")
        row = conn.execute(
            text(
                "SELECT organisation_id, purpose, ciphertext, nonce, kek_version FROM secrets"
                " WHERE id = :id AND organisation_id = :org"
            ),
            {"id": ref, "org": ctx.organisation_id},
        ).first()
        if row is None:
            # R-T2-2: unknown, other-tenant and deleted ids look identical; audited value-free.
            record_audit(
                conn,
                ctx,
                action="secret.accessed",
                resource_type="secret",
                resource_id=ref,
                outcome="error",
            )
            raise SecretNotFound
        key = self._keys.get(row.kek_version)
        plaintext: bytes | None = None
        if key is not None:
            try:
                plaintext = AESGCM(key).decrypt(
                    bytes(row.nonce), bytes(row.ciphertext), _aad(row.organisation_id, ref)
                )
            except (InvalidTag, ValueError):
                plaintext = None
        record_audit(
            conn,
            ctx,
            action="secret.accessed",
            resource_type="secret",
            resource_id=ref,
            outcome="success" if plaintext is not None else "error",
            details={"purpose": row.purpose},
        )
        if plaintext is None:
            raise SecretDecryptError
        return SecretBytes(plaintext)

    def delete(self, conn: Connection, ctx: RequestContext, ref: str) -> None:
        self._reject_malformed(conn, ctx, ref, "secret.deleted")
        row = conn.execute(
            text("DELETE FROM secrets WHERE id = :id AND organisation_id = :org RETURNING purpose"),
            {"id": ref, "org": ctx.organisation_id},
        ).first()
        if row is None:
            record_audit(
                conn,
                ctx,
                action="secret.deleted",
                resource_type="secret",
                resource_id=ref,
                outcome="error",
            )
            raise SecretNotFound
        record_audit(
            conn,
            ctx,
            action="secret.deleted",
            resource_type="secret",
            resource_id=ref,
            details={"purpose": row.purpose},
        )

    def rotate_kek(self, conn: Connection, from_version: int) -> int:
        """Re-encrypt every row at `from_version` under the current KEK; return the row count.

        Cross-tenant: `conn` must be a `gojeta_owner` connection (owner-only rotation policies).
        Rows already at the current version are untouched, so re-running is idempotent. Any row
        that fails to decrypt aborts the whole transaction (raises `SecretDecryptError`).
        """
        if from_version == self._current:
            return 0
        old_key = self._keys.get(from_version)
        if old_key is None:
            raise SecretDecryptError
        rows = conn.execute(
            text(
                "SELECT id, organisation_id, ciphertext, nonce FROM secrets"
                " WHERE kek_version = :v ORDER BY id FOR UPDATE"
            ),
            {"v": from_version},
        ).all()
        new_key = self._keys[self._current]
        for row in rows:
            aad = _aad(row.organisation_id, row.id)
            try:
                plaintext = AESGCM(old_key).decrypt(bytes(row.nonce), bytes(row.ciphertext), aad)
            except (InvalidTag, ValueError):
                raise SecretDecryptError from None
            nonce = os.urandom(_NONCE_BYTES)
            conn.execute(
                text(
                    "UPDATE secrets SET ciphertext = :ct, nonce = :n, kek_version = :v"
                    " WHERE id = :id"
                ),
                {
                    "ct": AESGCM(new_key).encrypt(nonce, plaintext, aad),
                    "n": nonce,
                    "v": self._current,
                    "id": row.id,
                },
            )
        return len(rows)
