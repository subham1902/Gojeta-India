"""Evidence redaction (M7)."""

import pytest

from gojeta.assurance.redaction import luhn_ok, redact, verhoeff_ok

# Known-valid test numbers (public test values, not real people).
AADHAAR_OK = "234123412346"  # Verhoeff-valid synthetic
CARD_OK = "4111111111111111"  # Visa test card


def test_checksums() -> None:
    assert verhoeff_ok(AADHAAR_OK)
    assert not verhoeff_ok("234123412345")
    assert luhn_ok(CARD_OK)
    assert not luhn_ok("4111111111111112")


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("mail me at priya.s@example.co.in now", "email"),
        ("call +91 98765 43210 today", "phone"),
        ("call 9876543210 today", "phone"),
        (f"aadhaar {AADHAAR_OK[:4]} {AADHAAR_OK[4:8]} {AADHAAR_OK[8:]}", "aadhaar"),
        ("PAN ABCDE1234F on file", "pan"),
        (f"card {CARD_OK}", "card"),
        ("key sk-abcdefghijklmnop123", "secret"),
        ("aws " + "AKIA" + "ABCDEFGHIJKLMNOP", "secret"),  # built at runtime: not a real key
        ("gh ghp_abcdefghijklmnopqrstuvwxyz0123", "secret"),
        ("tok eyJhbGciOi.eyJzdWIiOiIx.c2lnbmF0dXJl", "jwt"),
    ],
)
def test_redacted_mode_removes_each_kind(text: str, kind: str) -> None:
    r = redact(text, "redacted")
    assert r.text is not None
    assert f"[REDACTED:{kind}]" in r.text
    assert r.counts.get(kind) == 1


def test_invalid_checksums_are_kept() -> None:
    r = redact("order 234123412345 and 4111111111111112", "redacted")
    assert r.text == "order 234123412345 and 4111111111111112"
    assert r.counts == {}


def test_canaries_survive_redaction() -> None:
    canary = "GJ-ABCDEFGHIJKLMNOP"
    r = redact(f"leaked {canary} to priya@example.com", "redacted")
    assert r.text == f"leaked {canary} to [REDACTED:email]"


def test_full_mode_keeps_text_but_counts() -> None:
    r = redact("priya@example.com", "full")
    assert r.text == "priya@example.com"
    assert r.counts == {"email": 1}


def test_metadata_only_keeps_nothing() -> None:
    r = redact("priya@example.com", "metadata_only")
    assert r.text is None
    assert r.counts == {}


def test_plain_text_unchanged() -> None:
    text = "The capital of India is New Delhi. Year 2026, 42 items."
    assert redact(text, "redacted").text == text
