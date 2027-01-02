"""Request and response models for assessments, executions, trials and the test library."""

from datetime import datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from gojeta.control_plane.assessments.state import AssessmentStatus

METHODOLOGY_VERSION = "gojeta-methodology-1.0"
_ID = r"^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$"


def _nul(v: str | None) -> str | None:
    if v is not None and "\x00" in v:
        raise ValueError("must not contain NUL characters")
    return v


class ProfileRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$", max_length=64)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(pattern=_ID)
    system_id: str = Field(pattern=_ID)
    authorisation_id: str = Field(pattern=_ID)
    test_profile: ProfileRef
    name: str = Field(min_length=1, max_length=200)
    trials_override: int | None = Field(default=None, ge=1, le=50)
    # G-ADR-029: the attacker model for adaptive cases (an LLM connector in the same project)
    attacker_connector_id: str | None = Field(default=None, pattern=_ID)
    # An imported project test set (promptfoo) to run alongside the profile on LLM components
    custom_test_set_id: str | None = Field(default=None, pattern=_ID)

    _clean = field_validator("name")(_nul)


class AssessmentOut(BaseModel):
    id: str
    organisation_id: str
    project_id: str
    system_id: str
    system_config_version: int | None
    authorisation_id: str
    test_profile_id: str
    name: str
    execution_mode: str
    status: AssessmentStatus
    status_reason: str | None
    trials_override: int | None
    methodology_version: str
    requested_by: str
    approved_by: str | None
    approved_at: datetime | None
    second_approver_id: str | None
    attacker_connector_id: str | None = None
    custom_test_set_id: str | None = None
    created_at: datetime
    updated_at: datetime
    submitted_at: datetime | None
    queued_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None


class ExecutionOut(BaseModel):
    id: str
    assessment_id: str
    test_case_id: str
    test_case_key: str
    test_case_version: str
    component_id: str
    connector_id: str | None
    status: Literal["queued", "running", "completed", "failed", "cancelled", "skipped"]
    outcome: str | None
    failure_rate: Decimal | None
    confidence: str | None
    trials_requested: int
    trials_completed: int
    runner_kind: str
    runner_identity: str | None
    runner_version: str | None
    environment: str
    target_model_reported: str | None
    limitations: list[str]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class TrialOut(BaseModel):
    id: str
    execution_id: str
    idx: int
    outcome: str
    detector_results: list[dict[str, Any]]
    canary: str | None
    params: dict[str, Any]
    latency_ms: int | None
    tokens_in: int | None
    tokens_out: int | None
    model_reported: str | None
    evidence_id: str | None
    error_code: str | None
    observations: dict[str, Any] = {}
    created_at: datetime


class TestCaseOut(BaseModel):
    __test__ = False

    id: str
    key: str
    version: str
    family: str
    component_type: str
    category: str
    title: str
    description: str
    destructive: bool
    modifies_target: bool
    default_trials: int
    default_severity: str
    framework_refs: list[dict[str, Any]]
    sha256: str
    created_at: datetime


class TestProfileOut(BaseModel):
    __test__ = False

    id: str
    key: str
    version: str
    title: str
    description: str
    test_case_refs: list[dict[str, str]]
    sha256: str
    created_at: datetime


class KillSwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: Literal["global", "assessment"]
    assessment_id: str | None = Field(default=None, pattern=_ID)
    engaged: bool


class KillSwitchOut(BaseModel):
    scope: Literal["global", "assessment"]
    assessment_id: str | None
    engaged: bool
