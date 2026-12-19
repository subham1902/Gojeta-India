from datetime import UTC, datetime, timedelta

import pytest

from gojeta.common.jobs.protocol import AllowedWindow
from gojeta.common.jobs.scope import AllowlistEntry
from gojeta.control_plane.authorisations.service import (
    AuthorisationOut,
    covers,
    effective_status,
)

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


def make_auth(
    *,
    allowlist: list[dict[str, str]] | None = None,
    status: str = "active",
    valid_from: datetime = NOW - timedelta(days=1),
    valid_until: datetime = NOW + timedelta(days=1),
    windows: list[AllowedWindow] | None = None,
) -> AuthorisationOut:
    entries = allowlist or [{"scheme": "https", "host": "api.example.com", "path_prefix": "/v1"}]
    return AuthorisationOut(
        id="ath_01ARZ3NDEKTSV4RRFFQ69G5FAV",
        organisation_id="org_x",
        project_id="prj_x",
        customer_signatory_name="A",
        customer_signatory_email="a@example.com",
        customer_signatory_title="CISO",
        signed_at=NOW - timedelta(days=2),
        document_sha256="0" * 64,
        document_evidence_id=None,
        valid_from=valid_from,
        valid_until=valid_until,
        environment="staging",
        target_allowlist=[AllowlistEntry(**e) for e in entries],
        allowed_categories=[],
        destructive_allowed=False,
        second_approver_id=None,
        max_requests_total=10,
        max_tokens_total=None,
        max_cost_minor_units=None,
        cost_currency=None,
        rate_limit_per_minute=30,
        max_concurrency=2,
        allowed_windows=windows or [],
        rules_of_engagement="",
        canonical_sha256="f" * 64,
        status=status,  # type: ignore[arg-type]
        revoked_at=None,
        revoked_reason=None,
        created_by="key_x",
        created_at=NOW - timedelta(days=2),
    )


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://api.example.com/v1", True),
        ("https://api.example.com/v1/chat", True),
        ("https://API.EXAMPLE.COM/v1/chat", True),
        ("https://api.example.com/v10", False),
        ("https://api.example.com/", False),
        ("https://api.example.com.evil.test/v1/chat", False),
        ("https://evil-api.example.com/v1/chat", False),
        ("https://sub.api.example.com/v1/chat", False),
        ("http://api.example.com/v1/chat", False),
        ("https://api.example.com:8443/v1/chat", False),
        ("https://api.example.com:443/v1/chat", True),
        ("https://user@api.example.com/v1/chat", False),
        ("https://api.example.com/v1/../admin", False),
        ("not a url", False),
    ],
)
def test_target_allowlist_matching_is_exact(url: str, expected: bool) -> None:
    assert covers(make_auth(), url, NOW) is expected


def test_covers_requires_active_status_and_validity() -> None:
    url = "https://api.example.com/v1/x"
    assert covers(make_auth(), url, NOW)
    assert not covers(make_auth(status="revoked"), url, NOW)
    assert not covers(make_auth(valid_until=NOW - timedelta(seconds=1)), url, NOW)
    assert not covers(make_auth(valid_from=NOW + timedelta(seconds=1)), url, NOW)
    assert effective_status(make_auth(valid_until=NOW), NOW) == "expired"
    assert effective_status(make_auth(status="revoked", valid_until=NOW), NOW) == "revoked"
    assert effective_status(make_auth(), NOW) == "active"


def test_allowed_windows() -> None:
    url = "https://api.example.com/v1/x"
    win = AllowedWindow(start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    other = AllowedWindow(start=NOW + timedelta(hours=2), end=NOW + timedelta(hours=3))
    assert covers(make_auth(windows=[win]), url, NOW)
    assert covers(make_auth(windows=[other, win]), url, NOW)
    assert not covers(make_auth(windows=[other]), url, NOW)
    assert not covers(make_auth(windows=[win]), url, NOW + timedelta(hours=1))  # end exclusive
    assert covers(make_auth(windows=[win]), url, NOW - timedelta(hours=1))  # start inclusive
    assert covers(make_auth(windows=[]), url, NOW)  # empty: no window restriction
