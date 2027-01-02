"""Canonical report content (ROADMAP M7). The PDF is rendered from this model only."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

TEMPLATE_VERSION = "report-v1"
DISCLAIMER = (
    "This report records the results of the tests listed, run within the authorised scope and "
    "period. It is not a certification or audit opinion, and it does not show that the system "
    "is free of other weaknesses."
)


class ScopeComponent(BaseModel):
    id: str
    name: str
    component_type: str
    model_provider: str | None = None
    model_name: str | None = None
    in_scope: bool = True


class ScopeSystem(BaseModel):
    id: str
    name: str
    environment: str
    config_version: int | None
    components: list[ScopeComponent]


class AuthorisationSummary(BaseModel):
    id: str
    signatory_name: str
    signatory_title: str
    signed_at: datetime
    valid_from: datetime
    valid_until: datetime
    environment: str
    allowed_categories: list[str]
    destructive_allowed: bool
    max_requests_total: int
    max_tokens_total: int | None
    rate_limit_per_minute: int
    document_attached: bool


class ExclusionItem(BaseModel):
    test_case_key: str
    component_name: str
    reason: str


class CoverageRow(BaseModel):
    category: str
    run: int
    total: int


class ReportFinding(BaseModel):
    id: str
    title: str
    severity: str
    status: str
    confidence: str | None
    failure_rate: str | None
    category: str
    component_name: str
    test_case: str
    description: str
    impact: str
    severity_rationale: str
    remediation_recommendation: str
    evidence: list[dict[str, str]]
    retest_status: str


class FrameworkMapping(BaseModel):
    framework: str
    version: str
    requirement: str
    test_cases: list[str]
    review_status: str  # "verified on <date>" or "mapping pending review"


class ReportContent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_version: str = TEMPLATE_VERSION
    organisation_name: str
    project_name: str
    assessment_ids: list[str]
    generated_at: datetime
    scope: list[ScopeSystem]
    authorisations: list[AuthorisationSummary]
    exclusions: list[ExclusionItem]
    methodology_version: str
    test_profiles: list[str]
    coverage: list[CoverageRow]
    findings_by_severity: dict[str, list[ReportFinding]]
    false_positive_count: int
    limitations: list[str]
    framework_mapping: list[FrameworkMapping]
    data_handling: dict[str, Any]
    narrative: dict[str, str] = Field(default_factory=dict)
    # G-ADR-029: adaptive results depend on the customer-chosen attacker model, so it is disclosed
    attacker_models: list[dict[str, str]] = Field(default_factory=list)
    imported_test_sets: list[dict[str, str]] = Field(default_factory=list)
    disclaimer: str = DISCLAIMER
