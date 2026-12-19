import base64
import hashlib
import json
import logging
import traceback
from collections.abc import Iterator
from typing import Any

import pytest
from helpers import MintOrg, system_ctx
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import DBAPIError

from gojeta.cli import run_cli
from gojeta.common.config import Settings, get_settings
from gojeta.common.secrets_util import SecretBytes, scrub
from gojeta.control_plane.db import tenant_transaction
from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore
from gojeta.control_plane.secrets.store import (
    SecretDecryptError,
    SecretNotFound,
    SecretStoreConfigError,
)

PLANTED = b"sk-PLANTED-0123456789abcdef"


def _key(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


def _b64(key: bytes) -> str:
    return base64.urlsafe_b64encode(key).decode().rstrip("=")


@pytest.fixture
def store(kek: bytes) -> LocalEncryptedSecretStore:
    return LocalEncryptedSecretStore({1: kek}, 1)


@pytest.fixture
def owner_engine(settings_for_db: Any) -> Iterator[Engine]:
    engine = create_engine(settings_for_db.owner_url)
    yield engine
    engine.dispose()


def _put(store: LocalEncryptedSecretStore, org: str, value: bytes = PLANTED) -> str:
    with tenant_transaction(org) as conn:
        return store.put(conn, system_ctx(org), value, "llm_api_key")


def _raw(engine: Engine, ref: str) -> Any:
    with engine.begin() as c:
        return c.execute(
            text(
                "SELECT organisation_id, ciphertext, nonce, kek_version FROM secrets WHERE id = :i"
            ),
            {"i": ref},
        ).one()


def _audit_rows(conn: Any, ref: str) -> list[Any]:
    return list(
        conn.execute(
            text(
                "SELECT action, outcome, resource_type, details FROM audit_events"
                " WHERE resource_id = :r ORDER BY occurred_at, id"
            ),
            {"r": ref},
        ).all()
    )


def test_put_get_roundtrip_and_ciphertext_is_not_plaintext(
    mint_org: MintOrg, store: LocalEncryptedSecretStore, owner_engine: Engine
) -> None:
    org = mint_org().org_id
    ref = _put(store, org)
    assert ref.startswith("sec_") and len(ref) == 30
    with tenant_transaction(org) as conn:
        got = store.get(conn, system_ctx(org), ref)
    assert isinstance(got, SecretBytes)
    assert got.reveal() == PLANTED
    row = _raw(owner_engine, ref)
    assert PLANTED not in bytes(row.ciphertext)
    assert len(bytes(row.ciphertext)) == len(PLANTED) + 16  # GCM tag
    assert len(bytes(row.nonce)) == 12 and row.kek_version == 1


def test_ciphertext_moved_between_orgs_fails(
    mint_org: MintOrg, store: LocalEncryptedSecretStore, owner_engine: Engine
) -> None:
    a, b = mint_org().org_id, mint_org().org_id
    ref = _put(store, a)
    with owner_engine.begin() as c:
        c.execute(text("UPDATE secrets SET organisation_id = :b WHERE id = :r"), {"b": b, "r": ref})
    with tenant_transaction(b) as conn, pytest.raises(SecretDecryptError) as ei:
        store.get(conn, system_ctx(b), ref)
    assert PLANTED.decode() not in str(ei.value)
    assert str(ei.value) == "Secret could not be decrypted."


def test_get_other_orgs_secret_is_not_found(
    mint_org: MintOrg, store: LocalEncryptedSecretStore
) -> None:
    a, b = mint_org().org_id, mint_org().org_id
    ref = _put(store, a)
    with tenant_transaction(b) as conn:
        with pytest.raises(SecretNotFound) as other:
            store.get(conn, system_ctx(b), ref)
        with pytest.raises(SecretNotFound) as unknown:
            store.get(conn, system_ctx(b), "sec_00000000000000000000000000")
    assert str(other.value) == str(unknown.value) == "Secret not found."
    assert type(other.value) is type(unknown.value)


def test_wrong_kek_fails_closed(mint_org: MintOrg, store: LocalEncryptedSecretStore) -> None:
    org = mint_org().org_id
    ref = _put(store, org)
    wrong = LocalEncryptedSecretStore({1: _key("wrong")}, 1)
    with tenant_transaction(org) as conn:
        with pytest.raises(SecretDecryptError):
            wrong.get(conn, system_ctx(org), ref)
        # R-T2-1: the error audit row is on the caller's connection before the tx ends.
        rows = [r for r in _audit_rows(conn, ref) if r.action == "secret.accessed"]
    assert [r.outcome for r in rows] == ["error"]


def test_unknown_kek_version_fails_closed(mint_org: MintOrg, kek: bytes) -> None:
    org = mint_org().org_id
    ref = _put(LocalEncryptedSecretStore({1: kek}, 1), org)
    other = LocalEncryptedSecretStore({2: _key("v2")}, 2)
    with tenant_transaction(org) as conn:
        with pytest.raises(SecretDecryptError):
            other.get(conn, system_ctx(org), ref)
        rows = [r for r in _audit_rows(conn, ref) if r.action == "secret.accessed"]
    assert [r.outcome for r in rows] == ["error"]


@pytest.mark.parametrize("column", ["ciphertext", "nonce"])
def test_tampered_ciphertext_or_nonce_fails(
    mint_org: MintOrg, store: LocalEncryptedSecretStore, owner_engine: Engine, column: str
) -> None:
    org = mint_org().org_id
    ref = _put(store, org)
    with owner_engine.begin() as c:  # column is a literal from the parametrisation above
        c.execute(
            text(
                f"UPDATE secrets SET {column} = set_byte({column}, 0, get_byte({column}, 0) # 1)"
                " WHERE id = :r"
            ),
            {"r": ref},
        )
    with tenant_transaction(org) as conn:
        with pytest.raises(SecretDecryptError):
            store.get(conn, system_ctx(org), ref)
        rows = [r for r in _audit_rows(conn, ref) if r.action == "secret.accessed"]
    assert [r.outcome for r in rows] == ["error"]


def test_get_audit_row_visible_after_commit(
    mint_org: MintOrg, store: LocalEncryptedSecretStore
) -> None:
    org = mint_org().org_id
    ref = _put(store, org)
    with tenant_transaction(org) as conn:
        store.get(conn, system_ctx(org), ref)
    # a new transaction (after commit) sees the access row
    with tenant_transaction(org) as conn:
        rows = [r for r in _audit_rows(conn, ref) if r.action == "secret.accessed"]
    assert [r.outcome for r in rows] == ["success"]


def test_get_rolled_back_loses_audit_row(
    mint_org: MintOrg, store: LocalEncryptedSecretStore
) -> None:
    """Documents why callers must commit before using the plaintext."""
    org = mint_org().org_id
    ref = _put(store, org)

    class Boom(Exception):
        pass

    with pytest.raises(Boom), tenant_transaction(org) as conn:
        store.get(conn, system_ctx(org), ref)
        raise Boom
    with tenant_transaction(org) as conn:
        assert [r for r in _audit_rows(conn, ref) if r.action == "secret.accessed"] == []


def test_local_store_refuses_live_env(monkeypatch: pytest.MonkeyPatch, kek: bytes) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:y@localhost/z")
    monkeypatch.setenv("MIGRATION_DATABASE_URL", "postgresql+psycopg://x:y@localhost/z")
    monkeypatch.setenv("GOJETA_API_KEY_PEPPER", "pepper")
    monkeypatch.setenv("GOJETA_SECRET_KEK", _b64(kek))
    monkeypatch.setenv("GOJETA_ENV", "live")
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.env == "live"
    with pytest.raises(SecretStoreConfigError, match="live"):
        LocalEncryptedSecretStore.from_settings(settings)
    # direct construction is refused too when the process runs as live
    with pytest.raises(SecretStoreConfigError, match="live"):
        LocalEncryptedSecretStore({1: kek}, 1)


def test_get_writes_audit_event_without_value(
    mint_org: MintOrg, store: LocalEncryptedSecretStore
) -> None:
    org = mint_org().org_id
    ref = _put(store, org)
    with tenant_transaction(org) as conn:
        store.get(conn, system_ctx(org), ref)
    with tenant_transaction(org) as conn:
        rows = [r for r in _audit_rows(conn, ref) if r.action == "secret.accessed"]
    assert len(rows) == 1
    assert rows[0].resource_type == "secret" and rows[0].outcome == "success"
    assert rows[0].details == {"purpose": "llm_api_key"}
    assert PLANTED.decode() not in json.dumps(rows[0].details)


def test_put_and_delete_audited(mint_org: MintOrg, store: LocalEncryptedSecretStore) -> None:
    org = mint_org().org_id
    ref = _put(store, org)
    with tenant_transaction(org) as conn:
        store.delete(conn, system_ctx(org), ref)
    with tenant_transaction(org) as conn:
        rows = _audit_rows(conn, ref)
        with pytest.raises(SecretNotFound):
            store.get(conn, system_ctx(org), ref)
        with pytest.raises(SecretNotFound):
            store.delete(conn, system_ctx(org), ref)
    assert [r.action for r in rows] == ["secret.created", "secret.deleted"]
    assert all(r.details == {"purpose": "llm_api_key"} for r in rows)


def test_plaintext_never_in_caplog_repr_or_exception(
    mint_org: MintOrg,
    store: LocalEncryptedSecretStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    org = mint_org().org_id
    ref = _put(store, org)
    with tenant_transaction(org) as conn:
        got = store.get(conn, system_ctx(org), ref)
    wrong = LocalEncryptedSecretStore({1: _key("wrong")}, 1)
    with tenant_transaction(org) as conn, pytest.raises(SecretDecryptError) as ei:
        wrong.get(conn, system_ctx(org), ref)
    planted = PLANTED.decode()
    rendered = "".join(traceback.format_exception(ei.value))
    surfaces = [
        caplog.text,
        repr(got),
        str(got),
        f"{got!r:>40}",
        repr(store),
        repr(wrong),
        str(store),
        repr(ei.value),
        rendered,
    ]
    for s in surfaces:
        assert planted not in s
        assert _b64(PLANTED) not in s
    assert repr(got) == "SecretBytes(****)" and str(got) == "SecretBytes(****)"
    # no key material either
    assert _b64(_key("wrong")) not in repr(wrong)
    # audit_events is FORCE RLS: read it as the tenant, and prove the rows exist first
    with tenant_transaction(org) as conn:
        rows = _audit_rows(conn, ref)
    assert [r.outcome for r in rows if r.action == "secret.accessed"] == ["success", "error"]
    audit_text = str([(r.action, r.outcome, r.resource_type, r.details) for r in rows])
    assert planted not in audit_text


@pytest.mark.parametrize("op", ["get", "delete"])
def test_malformed_ref_is_never_echoed_into_audit(
    mint_org: MintOrg, store: LocalEncryptedSecretStore, op: str
) -> None:
    org = mint_org().org_id
    pasted = PLANTED.decode()
    with tenant_transaction(org) as conn, pytest.raises(SecretNotFound):
        if op == "get":
            store.get(conn, system_ctx(org), pasted)
        else:
            store.delete(conn, system_ctx(org), pasted)
    with tenant_transaction(org) as conn:
        rows = list(
            conn.execute(
                text("SELECT resource_id, details FROM audit_events WHERE action LIKE 'secret.%'")
            ).all()
        )
    assert [r.resource_id for r in rows] == ["invalid"]
    assert pasted not in str(rows) and pasted[:8] not in str(rows)


def test_gojeta_app_cannot_update_secrets(
    mint_org: MintOrg, store: LocalEncryptedSecretStore
) -> None:
    org = mint_org().org_id
    ref = _put(store, org)
    with pytest.raises(DBAPIError, match="permission denied"), tenant_transaction(org) as conn:
        conn.execute(text("UPDATE secrets SET purpose = 'x' WHERE id = :r"), {"r": ref})


def test_nonce_is_unique_per_put(
    mint_org: MintOrg, store: LocalEncryptedSecretStore, owner_engine: Engine
) -> None:
    org = mint_org().org_id
    refs = [_put(store, org) for _ in range(20)]
    rows = [_raw(owner_engine, r) for r in refs]
    assert len({bytes(r.nonce) for r in rows}) == 20
    assert len({bytes(r.ciphertext) for r in rows}) == 20  # same plaintext, different output


def test_missing_or_short_kek_is_a_clear_error_without_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:y@localhost/z")
    monkeypatch.setenv("MIGRATION_DATABASE_URL", "postgresql+psycopg://x:y@localhost/z")
    monkeypatch.setenv("GOJETA_API_KEY_PEPPER", "pepper")
    monkeypatch.delenv("GOJETA_SECRET_KEK", raising=False)
    monkeypatch.delenv("GOJETA_SECRET_KEK_OLD", raising=False)
    monkeypatch.setenv("GOJETA_ENV", "dev")
    with pytest.raises(SecretStoreConfigError, match="GOJETA_SECRET_KEK is missing"):
        LocalEncryptedSecretStore.from_settings(Settings(_env_file=None))  # type: ignore[call-arg]
    for bad in ("c2hvcnQ", "!!!not-base64!!!", _b64(b"x" * 33)):
        monkeypatch.setenv("GOJETA_SECRET_KEK", bad)
        with pytest.raises(SecretStoreConfigError) as ei:
            LocalEncryptedSecretStore.from_settings(Settings(_env_file=None))  # type: ignore[call-arg]
        assert "GOJETA_SECRET_KEK must decode to 32 bytes" in str(ei.value)
        assert bad not in str(ei.value) and bad not in repr(ei.value)
    # an old key without its version is refused with the setting named
    monkeypatch.setenv("GOJETA_SECRET_KEK", _b64(_key("a")))
    monkeypatch.setenv("GOJETA_SECRET_KEK_OLD", _b64(_key("b")))
    with pytest.raises(SecretStoreConfigError, match="GOJETA_SECRET_KEK_OLD_VERSION"):
        LocalEncryptedSecretStore.from_settings(Settings(_env_file=None))  # type: ignore[call-arg]


def test_from_settings_builds_keyring_and_accepts_unpadded_base64(
    monkeypatch: pytest.MonkeyPatch, kek: bytes
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:y@localhost/z")
    monkeypatch.setenv("MIGRATION_DATABASE_URL", "postgresql+psycopg://x:y@localhost/z")
    monkeypatch.setenv("GOJETA_API_KEY_PEPPER", "pepper")
    monkeypatch.setenv("GOJETA_ENV", "dev")
    monkeypatch.setenv("GOJETA_SECRET_KEK", _b64(kek))  # unpadded
    monkeypatch.setenv("GOJETA_SECRET_KEK_VERSION", "2")
    monkeypatch.setenv("GOJETA_SECRET_KEK_OLD", base64.urlsafe_b64encode(_key("o")).decode())
    monkeypatch.setenv("GOJETA_SECRET_KEK_OLD_VERSION", "1")
    s = Settings(_env_file=None)  # type: ignore[call-arg]
    assert isinstance(s.secret_kek, SecretStr)
    built = LocalEncryptedSecretStore.from_settings(s)
    assert built.current_version == 2 and built.versions == frozenset({1, 2})


def _rot_store(old: tuple[int, bytes], new: tuple[int, bytes]) -> LocalEncryptedSecretStore:
    return LocalEncryptedSecretStore({old[0]: old[1], new[0]: new[1]}, new[0])


def test_rotate_kek_reencrypts_all_orgs(mint_org: MintOrg, owner_engine: Engine) -> None:
    k7, k8 = _key("k7"), _key("k8")
    old_only = LocalEncryptedSecretStore({7: k7}, 7)
    both = _rot_store((7, k7), (8, k8))
    a, b = mint_org().org_id, mint_org().org_id
    ref_a, ref_b = _put(old_only, a), _put(old_only, b, b"another-planted-value")
    before = _raw(owner_engine, ref_a)
    with owner_engine.begin() as c:
        assert both.rotate_kek(c, from_version=7) == 2
    after = _raw(owner_engine, ref_a)
    assert after.kek_version == 8 and _raw(owner_engine, ref_b).kek_version == 8
    assert bytes(after.nonce) != bytes(before.nonce)
    assert bytes(after.ciphertext) != bytes(before.ciphertext)
    # the old KEK alone can no longer read; the new keyring reads both orgs
    with tenant_transaction(a) as conn, pytest.raises(SecretDecryptError):
        old_only.get(conn, system_ctx(a), ref_a)
    with tenant_transaction(a) as conn:
        assert both.get(conn, system_ctx(a), ref_a).reveal() == PLANTED
    with tenant_transaction(b) as conn:
        assert both.get(conn, system_ctx(b), ref_b).reveal() == b"another-planted-value"
    # a store with only the new KEK also reads
    with tenant_transaction(b) as conn:
        only_new = LocalEncryptedSecretStore({8: k8}, 8)
        assert only_new.get(conn, system_ctx(b), ref_b).reveal() == b"another-planted-value"


def test_rotate_kek_is_idempotent_and_skips_new_rows(
    mint_org: MintOrg, owner_engine: Engine
) -> None:
    k9, k10 = _key("k9"), _key("k10")
    both = _rot_store((9, k9), (10, k10))
    org = mint_org().org_id
    _put(LocalEncryptedSecretStore({9: k9}, 9), org)
    _put(LocalEncryptedSecretStore({9: k9}, 9), org)
    with owner_engine.begin() as c:
        assert both.rotate_kek(c, from_version=9) == 2
    fresh = _put(both, org)  # already at the new version
    snap = _raw(owner_engine, fresh)
    with owner_engine.begin() as c:
        assert both.rotate_kek(c, from_version=9) == 0
    again = _raw(owner_engine, fresh)
    assert (bytes(again.nonce), bytes(again.ciphertext)) == (
        bytes(snap.nonce),
        bytes(snap.ciphertext),
    )
    with tenant_transaction(org) as conn:
        assert both.get(conn, system_ctx(org), fresh).reveal() == PLANTED


def test_rotate_kek_cli_uses_settings_and_prints_only_the_count(
    mint_org: MintOrg,
    owner_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    k11, k12 = _key("k11"), _key("k12")
    org = mint_org().org_id
    ref = _put(LocalEncryptedSecretStore({11: k11}, 11), org)
    monkeypatch.setenv("GOJETA_ENV", "dev")
    monkeypatch.setenv("GOJETA_SECRET_KEK", _b64(k12))
    monkeypatch.setenv("GOJETA_SECRET_KEK_VERSION", "12")
    monkeypatch.setenv("GOJETA_SECRET_KEK_OLD", _b64(k11))
    monkeypatch.setenv("GOJETA_SECRET_KEK_OLD_VERSION", "11")
    get_settings.cache_clear()
    try:
        assert run_cli(["rotate-kek"]) == 0
    finally:
        get_settings.cache_clear()
    out = capsys.readouterr().out
    assert out.strip() == "rotate-kek: re-encrypted 1"
    assert _b64(k11) not in out and _b64(k12) not in out
    assert _raw(owner_engine, ref).kek_version == 12


def test_secret_bytes_hides_value_and_refuses_pickling() -> None:
    import copy
    import pickle

    s = SecretBytes(PLANTED)
    assert repr(s) == "SecretBytes(****)" == str(s) == f"{s}"
    assert s.reveal() == PLANTED
    assert s == SecretBytes(PLANTED) and s != SecretBytes(b"other")
    assert s != PLANTED  # no accidental comparison to raw bytes
    with pytest.raises(TypeError):
        pickle.dumps(s)
    with pytest.raises(TypeError):
        copy.deepcopy(s)
    with pytest.raises(TypeError):
        hash(s)


def test_scrub_removes_value_and_encoded_forms() -> None:
    from urllib.parse import quote, quote_plus

    secret = "sk-PLANTED/+value=="
    std = base64.b64encode(secret.encode()).decode()
    url = base64.urlsafe_b64encode(secret.encode()).decode()
    text_ = (
        f"a {secret} b {std} c {url} d {std.rstrip('=')} e {quote(secret, safe='')}"
        f" f {quote_plus(secret)} g {secret}"
    )
    out = scrub(text_, [secret.encode(), "", b""])
    for needle in (secret, std, url, std.rstrip("="), quote(secret, safe=""), quote_plus(secret)):
        assert needle not in out
    assert out.count("[REDACTED]") == 7
    assert scrub("nothing here", [secret]) == "nothing here"
    assert scrub("keep", []) == "keep" and scrub("keep", ["", b""]) == "keep"
