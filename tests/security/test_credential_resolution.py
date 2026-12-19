"""`resolve_credential` commits its `secret.accessed` audit row even when the read fails."""

from typing import Any

import pytest
from helpers import MintOrg, owner_sql, system_ctx

from gojeta.control_plane.db import tenant_transaction
from gojeta.control_plane.secrets import SecretDecryptError, SecretNotFound
from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore
from gojeta.control_plane.secrets.resolve import resolve_credential

PLAIN = b"sk-resolve-test-value"


def _outcomes(owner_url: str, org: str) -> list[str]:
    rows = owner_sql(
        owner_url,
        org,
        "SELECT outcome FROM audit_events WHERE action = 'secret.accessed' ORDER BY occurred_at",
    )
    return [r[0] for r in rows]


def test_resolve_success_is_committed(mint_org: MintOrg, settings_for_db: Any, kek: bytes) -> None:
    store = LocalEncryptedSecretStore({1: kek}, 1)
    org = mint_org().org_id
    ctx = system_ctx(org)
    with tenant_transaction(org) as conn:
        ref = store.put(conn, ctx, PLAIN, "connector_credential")
    assert resolve_credential(ctx=ctx, ref=ref, store=store).reveal() == PLAIN
    assert _outcomes(settings_for_db.owner_url, org) == ["success"]


def test_failed_credential_read_audit_survives(
    mint_org: MintOrg, settings_for_db: Any, kek: bytes
) -> None:
    store = LocalEncryptedSecretStore({1: kek}, 1)
    org = mint_org().org_id
    ctx = system_ctx(org)
    with tenant_transaction(org) as conn:
        ref = store.put(conn, ctx, PLAIN, "connector_credential")
    owner_sql(
        settings_for_db.owner_url,
        org,
        "UPDATE secrets SET ciphertext = decode('00', 'hex') WHERE id = :r",
        r=ref,
    )
    with pytest.raises(SecretDecryptError):
        resolve_credential(ctx=ctx, ref=ref, store=store)
    with pytest.raises(SecretNotFound):
        resolve_credential(ctx=ctx, ref="sec_01ZZZZZZZZZZZZZZZZZZZZZZZZ", store=store)
    assert _outcomes(settings_for_db.owner_url, org) == ["error", "error"]
