import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
import redis
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from job_factory import NOW, make_envelope, make_limits
from planted import PLANTED

from gojeta.common.jobs.grants import (
    generate_x25519_keypair,
    load_x25519_private_key,
    load_x25519_public_key,
    open_credential,
    seal_credential,
)
from gojeta.common.jobs.protocol import JobRejected, SignedJob, canonical_json
from gojeta.common.jobs.signing import (
    generate_keypair,
    load_private_key,
    parse_verify_keys,
    sign_job,
    verify_job,
)
from gojeta.common.secrets_util import SecretBytes

KID = "k1"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@pytest.fixture
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def keys_for(key: Ed25519PrivateKey, kid: str = KID) -> dict:
    return {kid: key.public_key()}


def resign(env_bytes: bytes, key: Ed25519PrivateKey, kid: str = KID) -> SignedJob:
    return SignedJob(envelope_b64=b64(env_bytes), key_id=kid, signature=b64(key.sign(env_bytes)))


def test_valid_job_verifies(key: Ed25519PrivateKey) -> None:
    env = make_envelope()
    signed = sign_job(env, private_key=key, key_id=KID)
    assert unb64(signed.envelope_b64) == canonical_json(env)
    assert "=" not in signed.envelope_b64 + signed.signature
    assert verify_job(signed, verify_keys=keys_for(key), now=NOW) == env


def test_tampered_payload_is_rejected(key: Ed25519PrivateKey) -> None:
    signed = sign_job(make_envelope(), private_key=key, key_id=KID)
    doc = json.loads(unb64(signed.envelope_b64))
    for mutate in (
        lambda d: d.update(organisation_id="org_01J0000000000000000000000B"),
        lambda d: d["payload"].update(connector_id="con_other"),
        lambda d: d["limits"].update(max_requests=999),
        lambda d: d["limits"]["target_allowlist"][0].update(host="evil.test"),
        lambda d: d.update(expires_at="2026-12-19T10:29:00Z"),
    ):
        d = json.loads(json.dumps(doc))
        mutate(d)
        raw = json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
        forged = signed.model_copy(update={"envelope_b64": b64(raw)})
        with pytest.raises(JobRejected) as exc:
            verify_job(forged, verify_keys=keys_for(key), now=NOW)
        assert exc.value.reason == "bad_signature"


def test_signature_from_other_key_is_rejected(key: Ed25519PrivateKey) -> None:
    signed = sign_job(make_envelope(), private_key=Ed25519PrivateKey.generate(), key_id=KID)
    with pytest.raises(JobRejected) as exc:
        verify_job(signed, verify_keys=keys_for(key), now=NOW)
    assert exc.value.reason == "bad_signature"


def test_garbage_signature_and_envelope_are_bad_signature(key: Ed25519PrivateKey) -> None:
    signed = sign_job(make_envelope(), private_key=key, key_id=KID)
    for upd in ({"signature": "!!!"}, {"signature": "AAAA"}, {"envelope_b64": "!!!"}):
        with pytest.raises(JobRejected) as exc:
            verify_job(signed.model_copy(update=upd), verify_keys=keys_for(key), now=NOW)
        assert exc.value.reason == "bad_signature"


def test_expired_job_is_rejected(key: Ed25519PrivateKey) -> None:
    env = make_envelope()
    signed = sign_job(env, private_key=key, key_id=KID)
    verify_job(signed, verify_keys=keys_for(key), now=env.expires_at)  # boundary still valid
    with pytest.raises(JobRejected) as exc:
        verify_job(signed, verify_keys=keys_for(key), now=env.expires_at + timedelta(seconds=1))
    assert exc.value.reason == "expired"


def test_future_issued_at_is_rejected(key: Ed25519PrivateKey) -> None:
    env = make_envelope()
    signed = sign_job(env, private_key=key, key_id=KID)
    verify_job(signed, verify_keys=keys_for(key), now=env.issued_at - timedelta(seconds=60))
    with pytest.raises(JobRejected) as exc:
        verify_job(signed, verify_keys=keys_for(key), now=env.issued_at - timedelta(seconds=61))
    assert exc.value.reason == "malformed"


def test_unknown_key_is_rejected(key: Ed25519PrivateKey) -> None:
    signed = sign_job(make_envelope(), private_key=key, key_id="other")
    with pytest.raises(JobRejected) as exc:
        verify_job(signed, verify_keys=keys_for(key), now=NOW)
    assert exc.value.reason == "unknown_key"


def test_unsupported_type_is_rejected(key: Ed25519PrivateKey) -> None:
    doc = json.loads(canonical_json(make_envelope()))
    doc["job_type"] = "connector.exfiltrate"
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(JobRejected) as exc:
        verify_job(resign(raw, key), verify_keys=keys_for(key), now=NOW)
    assert exc.value.reason == "unsupported_job_type"


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        b"null",
        b"{}",
        b'{"job_type":"connector.validate"}',
        b"\xff\xfe\x00",
        b'{"job_type":["x"]}',
    ],
)
def test_malformed_envelope_is_rejected_not_crashing(key: Ed25519PrivateKey, raw: bytes) -> None:
    with pytest.raises(JobRejected) as exc:
        verify_job(resign(raw, key), verify_keys=keys_for(key), now=NOW)
    assert exc.value.reason in {"malformed", "unsupported_job_type"}


def test_extra_fields_in_signed_envelope_are_malformed(key: Ed25519PrivateKey) -> None:
    doc = json.loads(canonical_json(make_envelope()))
    doc["surprise"] = 1
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(JobRejected) as exc:
        verify_job(resign(raw, key), verify_keys=keys_for(key), now=NOW)
    assert exc.value.reason == "malformed"


def test_rotation_old_and_new_verify_keys_both_accepted() -> None:
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    keys = {"old": old.public_key(), "new": new.public_key()}
    for k, kid in ((old, "old"), (new, "new")):
        env = make_envelope()
        assert (
            verify_job(sign_job(env, private_key=k, key_id=kid), verify_keys=keys, now=NOW) == env
        )
    # a job signed with the new key but labelled with the old id must fail
    with pytest.raises(JobRejected) as exc:
        verify_job(
            sign_job(make_envelope(), private_key=new, key_id="old"), verify_keys=keys, now=NOW
        )
    assert exc.value.reason == "bad_signature"


def test_key_helpers_roundtrip() -> None:
    priv_b64, pub_b64 = generate_keypair()
    assert "=" not in priv_b64 + pub_b64
    priv = load_private_key(priv_b64)
    keys = parse_verify_keys(f"k1={pub_b64}, k2={generate_keypair()[1]}")
    assert set(keys) == {"k1", "k2"}
    env = make_envelope()
    assert (
        verify_job(sign_job(env, private_key=priv, key_id="k1"), verify_keys=keys, now=NOW) == env
    )
    assert parse_verify_keys("") == {}
    for bad in ("k1", "=abc", f"k1={pub_b64},k1={pub_b64}", "k1=!!!", "k1=AAAA"):
        with pytest.raises(ValueError):
            parse_verify_keys(bad)
    with pytest.raises(ValueError):
        load_private_key("AAAA")


def test_job_rejected_message_has_no_payload(key: Ed25519PrivateKey) -> None:
    signed = sign_job(make_envelope(), private_key=key, key_id="nope")
    with pytest.raises(JobRejected) as exc:
        verify_job(signed, verify_keys=keys_for(key), now=NOW)
    assert str(exc.value) == "unknown_key" == exc.value.reason
    assert PLANTED not in repr(exc.value)
    assert isinstance(exc.value, Exception)
    with pytest.raises(ValueError):
        JobRejected("not_a_reason")  # type: ignore[arg-type]


# ---- grants -------------------------------------------------------------------------------


@pytest.fixture
def worker_key() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def test_grant_roundtrip(worker_key: X25519PrivateKey) -> None:
    grant = seal_credential(
        PLANTED.encode(), worker_public_key=worker_key.public_key(), job_id="job_1"
    )
    opened = open_credential(grant, worker_private_key=worker_key, job_id="job_1")
    assert isinstance(opened, SecretBytes)
    assert opened.reveal() == PLANTED.encode()
    assert PLANTED not in repr(opened)


def test_grants_are_unique_per_seal(worker_key: X25519PrivateKey) -> None:
    pub = worker_key.public_key()
    a = seal_credential(b"x", worker_public_key=pub, job_id="job_1")
    b = seal_credential(b"x", worker_public_key=pub, job_id="job_1")
    assert a.ephemeral_public_key != b.ephemeral_public_key
    assert a.ciphertext != b.ciphertext


def test_grant_bound_to_job_id(worker_key: X25519PrivateKey) -> None:
    grant = seal_credential(b"s3cret", worker_public_key=worker_key.public_key(), job_id="job_1")
    with pytest.raises(JobRejected) as exc:
        open_credential(grant, worker_private_key=worker_key, job_id="job_2")
    assert exc.value.reason == "bad_grant"


def test_grant_wrong_worker_key_fails(worker_key: X25519PrivateKey) -> None:
    grant = seal_credential(b"s3cret", worker_public_key=worker_key.public_key(), job_id="job_1")
    with pytest.raises(JobRejected) as exc:
        open_credential(grant, worker_private_key=X25519PrivateKey.generate(), job_id="job_1")
    assert exc.value.reason == "bad_grant"


def test_tampered_or_malformed_grant_fails_with_constant_message(
    worker_key: X25519PrivateKey,
) -> None:
    grant = seal_credential(b"s3cret", worker_public_key=worker_key.public_key(), job_id="job_1")
    ct = bytearray(unb64(grant.ciphertext))
    ct[0] ^= 1
    variants = [
        grant.model_copy(update={"ciphertext": b64(bytes(ct))}),
        grant.model_copy(update={"nonce": b64(b"\x00" * 12)}),
        grant.model_copy(update={"ephemeral_public_key": b64(b"\x00" * 32)}),  # low-order point
        grant.model_copy(update={"ephemeral_public_key": "!!!"}),
        grant.model_copy(update={"ciphertext": ""}),
    ]
    messages = set()
    for g in variants:
        with pytest.raises(JobRejected) as exc:
            open_credential(g, worker_private_key=worker_key, job_id="job_1")
        assert exc.value.reason == "bad_grant"
        messages.add(str(exc.value))
    assert messages == {"bad_grant"}


def test_grant_never_contains_plaintext(worker_key: X25519PrivateKey) -> None:
    grant = seal_credential(
        PLANTED.encode(), worker_public_key=worker_key.public_key(), job_id="job_1"
    )
    blob = grant.model_dump_json()
    assert PLANTED not in blob
    assert b64(PLANTED.encode()) not in blob
    env = make_envelope(credential_grant=grant, limits=make_limits())
    assert PLANTED.encode() not in canonical_json(env)


def test_x25519_key_helpers() -> None:
    priv_b64, pub_b64 = generate_x25519_keypair()
    assert "=" not in priv_b64 + pub_b64
    grant = seal_credential(
        b"abc", worker_public_key=load_x25519_public_key(pub_b64), job_id="job_1"
    )
    out = open_credential(
        grant, worker_private_key=load_x25519_private_key(priv_b64), job_id="job_1"
    )
    assert out.reveal() == b"abc"
    with pytest.raises(ValueError):
        load_x25519_private_key("AAAA")
    with pytest.raises(ValueError):
        load_x25519_public_key("AAAA")


def test_signed_job_with_grant_verifies(
    key: Ed25519PrivateKey, worker_key: X25519PrivateKey
) -> None:
    grant = seal_credential(b"tok", worker_public_key=worker_key.public_key(), job_id="job_1")
    env = make_envelope(credential_grant=grant)
    out = verify_job(sign_job(env, private_key=key, key_id=KID), verify_keys=keys_for(key), now=NOW)
    assert out.credential_grant == grant
    assert datetime.now(UTC)  # keep import used


def test_job_for_revoked_authorisation_is_rejected(redis_client: "redis.Redis") -> None:
    """Worker side: `revoked:ath:{id}` set by the control plane stops the job before any
    grant is opened or request sent (the dispatch side is covered in Task 6)."""
    import asyncio

    from fixtures.targets.fake_openai import make_app
    from worker_factory import enqueue, envelope, make_env

    app = make_app("echo")
    app.state.requests.clear()
    e = make_env(redis_client, app)
    job = envelope(e)
    redis_client.set(f"revoked:ath:{job.authorisation_id}", "1", ex=60)
    enqueue(e, job)
    res = asyncio.run(e.worker.run_once(block_ms=10))
    assert res is not None and res.status == "failed"
    assert res.error_code == "authorisation_revoked"
    assert app.state.requests == []
    assert redis_client.get(f"grant:{job.job_id}") is None
