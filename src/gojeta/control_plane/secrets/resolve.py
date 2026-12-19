"""Commit-then-use credential reads (closes the M3 open issue on lost failure audits).

`SecretStore.get` writes its `secret.accessed` row on the caller's transaction. This helper owns
that transaction: it commits the audit row whether the read succeeds or fails, and only then
hands back the plaintext (or re-raises). Callers never hold plaintext inside a transaction that
can still roll back.
"""

from gojeta.common.secrets_util import SecretBytes
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction
from gojeta.control_plane.secrets.store import SecretDecryptError, SecretNotFound, SecretStore


def resolve_credential(*, ctx: RequestContext, ref: str, store: SecretStore) -> SecretBytes:
    """Read `ref` for `ctx.organisation_id` in its own committed transaction.

    Raises `SecretNotFound` or `SecretDecryptError` after the error audit row is committed.
    """
    failure: SecretNotFound | SecretDecryptError | None = None
    with tenant_transaction(ctx.organisation_id) as conn:
        try:
            value = store.get(conn, ctx, ref)
        except (SecretNotFound, SecretDecryptError) as e:
            failure = e  # leave the block normally so the audit row commits
    if failure is not None:
        raise failure
    return value
