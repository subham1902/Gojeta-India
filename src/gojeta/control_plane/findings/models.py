from datetime import datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from gojeta.control_plane.findings.state import FindingStatus

Severity = Literal["critical", "high", "medium", "low", "informational"]


class FindingOut(BaseModel):
    id: str
    project_id: str
    system_id: str
    assessment_id: str
    component_id: str
    dedupe_key: str
    previous_finding_id: str | None
    title: str
    description: str
    category: str
    framework_refs: list[dict[str, Any]]
    severity: Severity
    severity_rationale: str
    confidence: str | None
    failure_rate: Decimal | None
    status: FindingStatus
    impact: str
    reproduction_safe: str
    remediation_recommendation: str
    methodology_version: str
    test_case_key: str
    test_case_version: str
    retest_status: str
    accepted_risk_rationale: str | None
    version: int
    execution_ids: list[str]
    evidence_ids: list[str]
    created_at: datetime
    updated_at: datetime


class FindingPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: FindingStatus | None = None
    rationale: str | None = Field(default=None, max_length=4000)
    severity: Severity | None = None
    severity_rationale: str | None = Field(default=None, min_length=1, max_length=2000)
    title: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=20000)
    impact: str | None = Field(default=None, max_length=8000)
    remediation_recommendation: str | None = Field(default=None, max_length=8000)

    @model_validator(mode="after")
    def _severity_needs_rationale(self) -> "FindingPatch":
        if self.severity is not None and not self.severity_rationale:
            raise ValueError("changing severity requires severity_rationale")
        if all(getattr(self, f) is None for f in type(self).model_fields):
            raise ValueError("nothing to change")
        return self


class FindingHistoryOut(BaseModel):
    id: str
    finding_id: str
    from_status: str | None
    to_status: str
    actor_type: str
    actor_id: str
    rationale: str
    created_at: datetime
