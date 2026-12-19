"""The `SecretStore` protocol and its errors."""

from typing import Protocol

from sqlalchemy import Connection

from gojeta.common.secrets_util import SecretBytes
from gojeta.control_plane.context import RequestContext


class SecretNotFound(Exception):
    """Unknown, other-tenant or deleted id: indistinguishable by design."""

    def __init__(self) -> None:
        super().__init__("Secret not found.")


class SecretDecryptError(Exception):
    """A visible row failed authenticated decryption (wrong or missing KEK, tamper, moved row)."""

    def __init__(self) -> None:
        super().__init__("Secret could not be decrypted.")


class SecretStoreConfigError(Exception):
    """The store cannot be built from its configuration. Messages never contain key material."""


class SecretStore(Protocol):
    """Tenant-scoped secret storage.

    `conn` is the caller's tenant transaction: the store writes its audit row there and never
    commits or opens another connection.

    **Callers must commit the transaction before using or forwarding the plaintext.**
    `get` audits inside `conn`, so if the transaction rolls back the `secret.accessed` row is
    lost; commit first, then use the value. A failed `get` (outcome `error`) is audited the same
    way, so it survives only if the caller commits instead of rolling back after the exception.
    """

    def put(self, conn: Connection, ctx: RequestContext, plaintext: bytes, purpose: str) -> str:
        """Encrypt and store `plaintext`; return the new `sec_` reference. Audited."""
        ...

    def get(self, conn: Connection, ctx: RequestContext, ref: str) -> SecretBytes:
        """Decrypt. Raises `SecretNotFound` or `SecretDecryptError`. Always audited."""
        ...

    def delete(self, conn: Connection, ctx: RequestContext, ref: str) -> None:
        """Delete. Raises `SecretNotFound`. Audited."""
        ...
