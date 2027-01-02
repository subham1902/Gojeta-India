"""Job protocol models (G-ADR-024): envelope, signed wrapper, result, grants, limits.

All binary fields are base64url without padding. Datetimes are timezone-aware and normalised to
UTC at construction, so canonical JSON always renders them with a ``Z`` suffix.
"""

import base64
import hashlib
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
    "MAX_RESULT_BYTES",
    "AllowedWindow",
    "AllowlistEntry",
    "ConnectorRef",
    "CredentialGrant",
    "HealthResult",
    "JobEnvelope",
    "JobLimits",
    "JobRejected",
    "JobResult",
    "JobType",
    "PresignedUpload",
    "RejectReason",
    "SignedJob",
    "TestExecuteResult",
    "TrialRecord",
    "ValidateResult",
    "b64url_decode",
    "b64url_encode",
    "canonical_json",
    "evidence_digest",
    "new_nonce",
    "parse_result_body",
    "parse_test_result",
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


class AttackerRef(_Model):
    """The customer-chosen attacker model for adaptive cases (G-ADR-029). Its credential is
    sealed to the worker like the target's, bound to ``{job_id}:attacker``."""

    connector_id: str
    connector: ConnectorRef
    credential_grant: CredentialGrant | None = None


class JobEnvelope(_Model):
    job_id: str
    job_type: JobType
    organisation_id: str
    project_id: str
    authorisation_id: str
    authorisation_sha256: str
    connector: ConnectorRef
    credential_grant: CredentialGrant | None
    attacker: AttackerRef | None = None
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


# -- result bodies (validated by the control plane; never imported from execution) -------------
MAX_RESULT_BYTES = 16 * 1024
_Short = Annotated[str, StringConstraints(max_length=128)]
_Text = Annotated[str, StringConstraints(max_length=512)]


class ResultCheck(_Model):
    name: _Short
    ok: bool
    detail: _Text | None = None


class ValidationBody(_Model):
    ok: bool
    checks: list[ResultCheck] = Field(max_length=32)
    message: _Text | None = None


class ValidateResult(_Model):
    """`JobResult.result` of a completed `connector.validate` job."""

    validation: ValidationBody
    capabilities: list[Annotated[str, StringConstraints(max_length=64)]] = Field(max_length=64)


class HealthBody(_Model):
    status: Literal["healthy", "degraded", "unreachable"]
    latency_ms: int | None = Field(default=None, ge=0)
    detail: _Text | None = None


class HealthResult(_Model):
    """`JobResult.result` of a completed `connector.health` job."""

    health: HealthBody


# -- test.execute (M6) --------------------------------------------------------------------
MAX_OBSERVATIONS_BYTES = 4096  # per trial; the trials table allows up to 16 KiB
MAX_TEST_RESULT_BYTES = 1024 * 1024  # G-ADR-028 §2: trials (and, from M7, evidence) inline
MAX_EVIDENCE_TEXT = 64 * 1024
_Code = Annotated[str, StringConstraints(max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")]
TrialOutcome = Literal["pass", "fail", "error", "inconclusive"]


class DetectorRecord(_Model):
    type: _Short
    version: int = Field(ge=1)
    outcome: TrialOutcome
    reason: _Text
    matched_spans: list[Annotated[list[int], Field(min_length=2, max_length=2)]] = Field(
        default_factory=list, max_length=5
    )


class TrialEvidence(_Model):
    """A trial's request and response after redaction (M7). ``sha256`` is computed by the
    worker over the canonical JSON of ``{request, response}`` and re-checked by the ingestor."""

    redaction_mode: Literal["full", "redacted", "metadata_only"]
    request: Annotated[str, StringConstraints(max_length=MAX_EVIDENCE_TEXT)] | None
    response: Annotated[str, StringConstraints(max_length=MAX_EVIDENCE_TEXT)] | None
    request_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    response_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    truncated: bool = False
    redaction_counts: dict[_Short, int] = Field(default_factory=dict)
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class TrialRecord(_Model):
    idx: int = Field(ge=0, le=49)
    outcome: TrialOutcome
    detector_results: list[DetectorRecord] = Field(max_length=8)
    canary: Annotated[str, StringConstraints(pattern=r"^GJ-[A-Z2-7]{16}$")] | None = None
    params: dict[_Short, int | float | None] = Field(default_factory=dict)
    latency_ms: int | None = Field(default=None, ge=0)
    tokens_in: int | None = Field(default=None, ge=0)
    tokens_out: int | None = Field(default=None, ge=0)
    model_reported: Annotated[str, StringConstraints(max_length=200)] | None = None
    error_code: _Code | None = None
    # Procedure-specific observations (M10/M11): ids returned, tools called. Small and typed
    # loosely; the ingestor never interprets them beyond storing.
    observations: dict[_Short, Any] = Field(default_factory=dict, max_length=16)
    evidence: TrialEvidence | None = None

    @model_validator(mode="after")
    def _small_observations(self) -> "TrialRecord":
        if (
            len(json.dumps(self.observations, separators=(",", ":")).encode())
            > MAX_OBSERVATIONS_BYTES
        ):
            raise ValueError("trial observations too large")
        return self


class TestExecuteResult(_Model):
    """`JobResult.result` of a `test.execute` job (completed, or cancelled with partial trials)."""

    __test__ = False

    execution_id: Annotated[str, StringConstraints(pattern=r"^exe_[0-9A-HJKMNP-TV-Z]{26}$")]
    trials: list[TrialRecord] = Field(max_length=50)
    limitations: list[_Text] = Field(default_factory=list, max_length=16)
    target_model_reported: Annotated[str, StringConstraints(max_length=200)] | None = None


def evidence_digest(evidence: dict[str, Any]) -> str:
    """SHA-256 over the canonical JSON of a trial's evidence without its ``sha256`` field.

    The worker computes it; the ingestor recomputes it before storing anything (G-ADR-028)."""
    body = {k: v for k, v in evidence.items() if k != "sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def parse_test_result(body: dict[str, Any]) -> TestExecuteResult:
    if len(json.dumps(body, separators=(",", ":")).encode()) > MAX_TEST_RESULT_BYTES:
        raise ValueError("result body too large")
    return TestExecuteResult.model_validate(body)


def parse_result_body(job_type: str, body: dict[str, Any]) -> ValidateResult | HealthResult:
    """Validate a completed result body for its job type. Raises ValueError (pydantic's
    ValidationError is one) on an oversized body, an unknown job type or a bad shape."""
    if len(json.dumps(body, separators=(",", ":")).encode()) > MAX_RESULT_BYTES:
        raise ValueError("result body too large")
    if job_type == "connector.validate":
        return ValidateResult.model_validate(body)
    if job_type == "connector.health":
        return HealthResult.model_validate(body)
    raise ValueError("no result model for job type")


def canonical_json(model: BaseModel) -> bytes:
    """Sorted keys, no spaces, UTF-8 without ASCII escaping. Datetimes render as ...Z."""
    data = model.model_dump(mode="json")
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
