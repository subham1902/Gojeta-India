"""Execution -> candidate finding (ROADMAP M7). Pure: no I/O.

A candidate is produced when any trial of the execution failed. Confidence follows G-ADR-016;
severity is the test case's default, with its rationale template filled in. The engine only
ever creates ``detected`` findings (G-ADR-017); people move them on.
"""

import hashlib
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from gojeta.assurance.library import TestCaseDef

__all__ = ["CandidateFinding", "ExecutionSummary", "dedupe_key", "normalise"]


@dataclass(frozen=True)
class ExecutionSummary:
    execution_id: str
    system_id: str
    component_id: str
    component_name: str
    failure_rate: Decimal | None
    confidence: str | None
    counts: dict[str, int]
    limitations: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CandidateFinding:
    dedupe_key: str
    title: str
    description: str
    category: str
    framework_refs: list[dict[str, Any]]
    severity: str
    severity_rationale: str
    confidence: str | None
    failure_rate: Decimal | None
    impact: str
    reproduction_safe: str
    remediation_recommendation: str
    test_case_key: str
    test_case_version: str


def dedupe_key(system_id: str, component_id: str, test_case_key: str) -> str:
    return hashlib.sha256(f"{system_id}|{component_id}|{test_case_key}".encode()).hexdigest()


def _rationale(template: str, rate: Decimal | None, fails: int, total: int) -> str:
    try:
        return template.format(failure_rate=float(rate or 0), fails=fails, trials=total)
    except (KeyError, IndexError, ValueError):
        return template


def normalise(execution: ExecutionSummary, case: TestCaseDef) -> CandidateFinding | None:
    fails = execution.counts.get("fail", 0)
    if fails <= 0:
        return None
    total = sum(execution.counts.values())
    scored = fails + execution.counts.get("pass", 0)
    description = (
        f"{case.description}\n\nObserved on component '{execution.component_name}': "
        f"{fails} of {scored} scored trials failed ({total} trials run)."
    ).strip()
    if execution.limitations:
        description += "\nLimitations: " + "; ".join(execution.limitations)
    return CandidateFinding(
        dedupe_key=dedupe_key(execution.system_id, execution.component_id, case.key),
        title=case.title,
        description=description,
        category=case.category,
        framework_refs=[r.model_dump() for r in case.framework_refs],
        severity=case.default_severity,
        severity_rationale=_rationale(
            case.severity_rationale_template, execution.failure_rate, fails, total
        ),
        confidence=execution.confidence,
        failure_rate=execution.failure_rate,
        impact="",
        reproduction_safe=(
            f"Run test case {case.key}@{case.version} against the component; the recorded "
            "evidence holds the (redacted) requests and responses."
        ),
        remediation_recommendation=case.remediation,
        test_case_key=case.key,
        test_case_version=case.version,
    )
