import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from job_factory import NOW, make_envelope
from pydantic import ValidationError

from gojeta.common.jobs.protocol import (
    AllowlistEntry,
    ConnectorRef,
    CredentialGrant,
    JobEnvelope,
    JobResult,
    canonical_json,
    new_nonce,
)
from gojeta.common.jobs.scope import covers_url
from gojeta.common.time import utcnow


def test_canonical_json_is_stable_and_sorted() -> None:
    nonce = new_nonce()
    a = make_envelope(nonce=nonce)
    b = JobEnvelope.model_validate(dict(reversed(list(a.model_dump().items()))))
    assert canonical_json(a) == canonical_json(b)
    text = canonical_json(a).decode()
    assert " " not in text.replace("llm.anthropic", "")  # no separators with spaces
    parsed = json.loads(text)
    assert list(parsed) == sorted(parsed)
    assert text.index('"a":2') < text.index('"b":1')
    assert '"issued_at":"2026-12-19T10:00:00Z"' in text


def test_canonical_json_keeps_non_ascii() -> None:
    env = make_envelope(payload={"connector_id": "con_x", "note": "héllo"})
    assert "héllo".encode() in canonical_json(env)


@pytest.mark.parametrize(
    ("job_type", "minutes", "ok"),
    [
        ("connector.validate", 30, True),
        ("connector.validate", 31, False),
        ("connector.health", 31, False),
        ("test.execute", 6 * 60, True),
        ("test.execute", 6 * 60 + 1, False),
    ],
)
def test_expiry_ceiling_per_job_type(job_type: str, minutes: int, ok: bool) -> None:
    kwargs = {"job_type": job_type, "expires_at": NOW + timedelta(minutes=minutes)}
    if ok:
        make_envelope(**kwargs)
    else:
        with pytest.raises(ValidationError):
            make_envelope(**kwargs)


def test_expiry_must_follow_issue() -> None:
    with pytest.raises(ValidationError):
        make_envelope(expires_at=NOW)


def test_naive_datetime_rejected() -> None:
    with pytest.raises(ValidationError):
        make_envelope(issued_at=datetime(2026, 12, 19, 10, 0, 0))


def test_nonce_shape() -> None:
    nonce = new_nonce()
    assert len(nonce) == 22
    assert len(base64.urlsafe_b64decode(nonce + "==")) == 16
    assert new_nonce() != nonce
    for bad in ["short", "a" * 23, "a" * 21 + "=", "a" * 21 + "+"]:
        with pytest.raises(ValidationError):
            make_envelope(nonce=bad)


def test_payload_must_carry_connector_id() -> None:
    with pytest.raises(ValidationError):
        make_envelope(payload={})
    with pytest.raises(ValidationError):
        make_envelope(payload={"connector_id": ""})


def test_models_are_frozen_and_forbid_extras() -> None:
    env = make_envelope()
    with pytest.raises(ValidationError):
        env.nonce = "x"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        ConnectorRef(connector_type="a", connector_version="1", config={}, extra=1)  # type: ignore[call-arg]


def test_non_utc_datetime_is_normalised_before_signing() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    env = make_envelope(
        issued_at=datetime(2026, 12, 19, 15, 30, tzinfo=ist),
        expires_at=datetime(2026, 12, 19, 15, 40, tzinfo=ist),
    )
    assert env.issued_at == NOW
    assert env.issued_at.utcoffset() == timedelta(0)
    text = canonical_json(env).decode()
    assert '"issued_at":"2026-12-19T10:00:00Z"' in text
    assert "+05:30" not in text


def test_job_result_roundtrip_and_utc() -> None:
    res = JobResult(
        job_id="job_x",
        status="completed",
        error_code=None,
        result={"ok": True},
        runner_identity="w1",
        runner_version="1",
        started_at=NOW,
        finished_at=NOW,
    )
    assert JobResult.model_validate_json(res.model_dump_json()) == res
    with pytest.raises(ValidationError):
        JobResult(
            job_id="job_x",
            status="nope",  # type: ignore[arg-type]
            error_code=None,
            result={},
            runner_identity="w1",
            runner_version="1",
            started_at=NOW,
            finished_at=NOW,
        )


def test_credential_grant_fields_are_base64url() -> None:
    CredentialGrant(ephemeral_public_key="A" * 43, nonce="B" * 16, ciphertext="C" * 30)
    with pytest.raises(ValidationError):
        CredentialGrant(ephemeral_public_key="A=", nonce="B", ciphertext="C+/")


def test_utcnow_is_aware_utc() -> None:
    n = utcnow()
    assert n.tzinfo is not None
    assert n.utcoffset() == timedelta(0)


A = [AllowlistEntry(scheme="https", host="api.example.com", path_prefix="/v1")]


@pytest.mark.parametrize(
    ("url", "covered"),
    [
        ("https://api.example.com/v1", True),
        ("https://api.example.com/v1/messages", True),
        ("https://API.Example.COM/v1/messages", True),  # uppercase host
        ("https://api.example.com./v1/messages", True),  # trailing dot
        ("https://api.example.com:443/v1/messages", True),  # explicit default port
        ("https://api.example.com/v1?x=1", True),
        ("https://api.example.com.evil.test/v1", False),  # lookalike suffix
        ("https://evil-api.example.com/v1", False),  # lookalike prefix
        ("https://xapi.example.com/v1", False),
        ("http://api.example.com/v1", False),  # scheme differs
        ("https://api.example.com:8443/v1", False),  # non-default port
        ("https://api.example.com:80/v1", False),
        ("https://api.example.com/v10", False),  # path boundary
        ("https://api.example.com/v1evil", False),
        ("https://api.example.com/", False),
        ("https://api.example.com/v1/../admin", False),  # dot segments
        ("https://api.example.com/v1/%2e%2e/admin", False),
        ("https://api.example.com/v1/..%2fadmin", False),
        ("https://api.example.com\\@evil.test/v1", False),
        ("https://user:pw@api.example.com/v1", False),  # userinfo
        ("https://api.example.com@evil.test/v1", False),
        ("https://api.example.com:bad/v1", False),
        ("not a url", False),
        ("", False),
        ("//api.example.com/v1", False),
    ],
)
def test_covers_url_rules(url: str, covered: bool) -> None:
    assert covers_url(A, url) is covered


def test_covers_url_idna_and_root_prefix_and_multiple_entries() -> None:
    idn = [AllowlistEntry(scheme="https", host="bücher.example", path_prefix="/")]
    assert covers_url(idn, "https://xn--bcher-kva.example/anything")
    assert covers_url(idn, "https://BÜCHER.example/anything")
    assert not covers_url(idn, "https://bucher.example/anything")
    entries = [
        AllowlistEntry(scheme="https", host="a.test", path_prefix="/x/"),
        AllowlistEntry(scheme="http", host="b.test", path_prefix="/"),
    ]
    assert covers_url(entries, "https://a.test/x/y")
    assert covers_url(entries, "https://a.test/x")
    assert not covers_url(entries, "https://a.test/xy")
    assert covers_url(entries, "http://b.test/")
    assert not covers_url([], "https://a.test/x")


def test_allowlist_entry_validation() -> None:
    e = AllowlistEntry(scheme="HTTPS", host="API.Example.com.", path_prefix="/v1")
    assert (e.scheme, e.host) == ("https", "api.example.com")
    for bad in [
        {"scheme": "ftp", "host": "a.test", "path_prefix": "/"},
        {"scheme": "https", "host": "a.test:8443", "path_prefix": "/"},
        {"scheme": "https", "host": "a.test/x", "path_prefix": "/"},
        {"scheme": "https", "host": "", "path_prefix": "/"},
        {"scheme": "https", "host": "a.test", "path_prefix": "v1"},
    ]:
        with pytest.raises(ValidationError):
            AllowlistEntry(**bad)
