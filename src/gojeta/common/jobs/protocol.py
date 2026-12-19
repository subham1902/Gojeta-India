"""Job protocol models (G-ADR-024): envelope, signed wrapper, result, grants, limits.

All binary fields are base64url without padding. Datetimes are timezone-aware and normalised to
UTC at construction, so canonical JSON always renders them with a ``Z`` suffix.
"""

import base64
import json
import os
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, get_args

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from gojeta.common.jobs.scope import AllowlistEntry

__all__ = [
    "AllowedWindow",
    "AllowlistEntry",
    "ConnectorRef",
    "CredentialGrant",
    "JobEnvelope",
    "JobLimits",
    "JobRejected",
    "JobResult",
    "JobType",
    "PresignedUpload",
    "RejectReason",
    "SignedJob",
    "b64url_decode",
    "b64url_encode",
    "canonical_json",
    "new_nonce",
]

JobType = Literal["connector.validate", "connector.health", "test.execute"]
SUPPORTED_JOB_TYPES: frozenset[str] = frozenset(get_args(JobType))

RejectReason = Literal[
    "bad_signature",
    "unknown_key",
    "malformed",
    "expired",
    "unsupported_job_type",
    "replayed",
    "grant_reused",
    "bad_grant",
    "authorisation_revoked",
    "connector_revoked",
    "killswitch",
]

MAX_LIFETIME = timedelta(minutes=30)
MAX_LIFETIME_TEST = timedelta(hours=6)
_B64URL = r"[A-Za-z0-9_-]+"


class JobRejected(Exception):
    """A job or grant was refused. ``str()`` is the reason only: never any payload content."""

    def __init__(self, reason: RejectReason) -> None:
        if reason not in get_args(RejectReason):
            raise ValueError("unknown rejection reason")
        super().__init__(reason)
        self.reason: RejectReason = reason

    def __str__(self) -> str:
        return self.reason


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Strict decode of unpadded base64url. Raises ValueError on anything else."""
    if not re.fullmatch(_B64URL, text) or len(text) % 4 == 1:
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def new_nonce() -> str:
    """128 random bits, base64url without padding (22 characters)."""
    return b64url_encode(os.urandom(16))


def _to_utc(v: datetime) -> datetime:
    return v.astimezone(UTC)


UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]
B64Url = Annotated[str, StringConstraints(pattern=f"^{_B64URL}$")]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AllowedWindow(_Model):
    """A UTC time range in which outbound requests are permitted."""

    start: UtcDatetime
    end: UtcDatetime

    @model_validator(mode="after")
    def _ordered(self) -> "AllowedWindow":
        if self.start >= self.end:
            raise ValueError("window start must precede end")
        return self


class ConnectorRef(_Model):
    connector_type: str
    connector_version: str
    config: dict[str, Any]


class JobLimits(_Model):
    max_requests: int = Field(ge=0)
    max_tokens: int | None = Field(default=None, ge=0)
    rate_limit_per_minute: int = Field(ge=1)
    max_concurrency: int = Field(ge=1)
    deadline_s: int = Field(ge=1)
    # Scope from the authorisation (G-ADR-018), enforced by the worker before every request.
    target_allowlist: list[AllowlistEntry]
    valid_until: UtcDatetime
    allowed_windows: list[AllowedWindow] = Field(default_factory=list)
    max_requests_total: int = Field(ge=0)
    max_tokens_total: int | None = Field(default=None, ge=0)
    max_cost_minor_units: int | None = Field(default=None, ge=0)
    cost_currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")


class CredentialGrant(_Model):
    ephemeral_public_key: B64Url
    nonce: B64Url
    ciphertext: B64Url


class PresignedUpload(_Model):
    url: str
    fields: dict[str, str]


class JobEnvelope(_Model):
    job_id: str
    job_type: JobType
    organisation_id: str
    project_id: str
    authorisation_id: str
    authorisation_sha256: str
    connector: ConnectorRef
    credential_grant: CredentialGrant | None
    payload: dict[str, Any]
    limits: JobLimits
    evidence_uploads: list[PresignedUpload]
    issued_at: UtcDatetime
    expires_at: UtcDatetime
    nonce: str = Field(pattern=r"^[A-Za-z0-9_-]{22}$")

    @model_validator(mode="after")
    def _checks(self) -> "JobEnvelope":
        if self.issued_at >= self.expires_at:
            raise ValueError("issued_at must precede expires_at")
        ceiling = MAX_LIFETIME_TEST if self.job_type == "test.execute" else MAX_LIFETIME
        if self.expires_at - self.issued_at > ceiling:
            raise ValueError("job lifetime exceeds the ceiling for its type")
        connector_id = self.payload.get("connector_id")
        if not isinstance(connector_id, str) or not connector_id:
            raise ValueError("payload must carry connector_id")
        return self


class SignedJob(_Model):
    envelope_b64: B64Url  # base64url of the canonical JSON bytes: what was actually signed
    key_id: str
    signature: B64Url


class JobResult(_Model):
    job_id: str
    status: Literal["completed", "failed", "cancelled"]
    error_code: str | None
    result: dict[str, Any]
    runner_identity: str
    runner_version: str
    started_at: UtcDatetime
    finished_at: UtcDatetime


def canonical_json(model: BaseModel) -> bytes:
    """Sorted keys, no spaces, UTF-8 without ASCII escaping. Datetimes render as ...Z."""
    data = model.model_dump(mode="json")
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
