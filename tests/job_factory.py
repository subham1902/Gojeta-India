"""Builders for job protocol tests."""

from datetime import UTC, datetime, timedelta
from typing import Any

from gojeta.common.jobs.protocol import (
    AllowlistEntry,
    ConnectorRef,
    JobEnvelope,
    JobLimits,
    new_nonce,
)

NOW = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)


def make_limits(**over: Any) -> JobLimits:
    data: dict[str, Any] = {
        "max_requests": 5,
        "max_tokens": 1000,
        "rate_limit_per_minute": 30,
        "max_concurrency": 2,
        "deadline_s": 60,
        "target_allowlist": [
            AllowlistEntry(scheme="https", host="api.example.com", path_prefix="/")
        ],
        "valid_until": NOW + timedelta(days=1),
        "allowed_windows": [],
        "max_requests_total": 100,
        "max_tokens_total": None,
    }
    data.update(over)
    return JobLimits(**data)


def make_envelope(**over: Any) -> JobEnvelope:
    data: dict[str, Any] = {
        "job_id": "job_01J0000000000000000000000A",
        "job_type": "connector.validate",
        "organisation_id": "org_01J0000000000000000000000A",
        "project_id": "prj_01J0000000000000000000000A",
        "authorisation_id": "ath_01J0000000000000000000000A",
        "authorisation_sha256": "a" * 64,
        "connector": ConnectorRef(
            connector_type="llm.anthropic_messages", connector_version="1", config={"b": 1, "a": 2}
        ),
        "credential_grant": None,
        "payload": {"connector_id": "con_01J0000000000000000000000A"},
        "limits": make_limits(),
        "evidence_uploads": [],
        "issued_at": NOW,
        "expires_at": NOW + timedelta(minutes=10),
        "nonce": new_nonce(),
    }
    data.update(over)
    return JobEnvelope(**data)
