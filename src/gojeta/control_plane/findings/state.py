"""Finding lifecycle (G-ADR-017)."""

from enum import StrEnum

__all__ = ["REPORTABLE", "FindingStatus", "allowed_next"]


class FindingStatus(StrEnum):
    detected = "detected"
    triaged = "triaged"
    confirmed = "confirmed"
    false_positive = "false_positive"
    accepted_risk = "accepted_risk"
    remediation_in_progress = "remediation_in_progress"
    remediated = "remediated"
    verified = "verified"


S = FindingStatus
_NEXT: dict[FindingStatus, frozenset[FindingStatus]] = {
    S.detected: frozenset({S.triaged}),
    S.triaged: frozenset({S.confirmed, S.false_positive, S.accepted_risk}),
    S.confirmed: frozenset({S.remediation_in_progress, S.accepted_risk}),
    S.remediation_in_progress: frozenset({S.remediated}),
    S.remediated: frozenset({S.verified, S.confirmed}),
    S.false_positive: frozenset(),
    S.accepted_risk: frozenset(),
    S.verified: frozenset(),
}
# Only a linked retest moves remediated -> verified or back to confirmed (G-ADR-017).
RETEST_ONLY: frozenset[tuple[FindingStatus, FindingStatus]] = frozenset(
    {(S.remediated, S.verified), (S.remediated, S.confirmed)}
)
# What may appear in a published report (G-ADR-017).
REPORTABLE: frozenset[FindingStatus] = frozenset(
    {S.confirmed, S.accepted_risk, S.remediation_in_progress, S.remediated, S.verified}
)


def allowed_next(current: FindingStatus) -> frozenset[FindingStatus]:
    return _NEXT[current]
