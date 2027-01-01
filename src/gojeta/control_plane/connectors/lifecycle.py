"""Connector state machine (ROADMAP M4, Task 4 amendments). Pure: no I/O, no API errors.

The table is explicit: every (state, event) cell not listed is invalid. A NOOP cell leaves the
state unchanged (the caller may still reset counters). Two cells need an authorisation instead.
"""

from enum import StrEnum
from typing import Final


class Status(StrEnum):
    draft = "draft"
    pending_authorisation = "pending_authorisation"
    validating = "validating"
    active = "active"
    failed = "failed"
    degraded = "degraded"
    suspended = "suspended"
    revoked = "revoked"


class Event(StrEnum):
    validate_uncovered = "validate_uncovered"
    validate_covered = "validate_covered"
    job_ok = "job_ok"
    job_failed = "job_failed"
    health_failed_third = "health_failed_third"
    health_ok = "health_ok"
    suspend = "suspend"
    revoke = "revoke"


class InvalidTransition(Exception):
    def __init__(self) -> None:
        super().__init__("invalid state transition")


class AuthorisationRequired(Exception):
    def __init__(self) -> None:
        super().__init__("authorisation required")


class _Noop:
    pass


class _NeedsAuth:
    pass


NOOP: Final = _Noop()
NEEDS_AUTH: Final = _NeedsAuth()

S, E = Status, Event

TRANSITIONS: Final[dict[tuple[Status, Event], Status | _Noop | _NeedsAuth]] = {
    (S.draft, E.validate_uncovered): S.pending_authorisation,
    (S.pending_authorisation, E.validate_uncovered): NOOP,
    (S.failed, E.validate_uncovered): NEEDS_AUTH,
    (S.suspended, E.validate_uncovered): NEEDS_AUTH,
    **{
        (s, E.validate_covered): S.validating
        for s in (S.draft, S.pending_authorisation, S.failed, S.suspended)
    },
    (S.validating, E.job_ok): S.active,
    (S.validating, E.job_failed): S.failed,
    (S.active, E.health_failed_third): S.degraded,
    (S.degraded, E.health_failed_third): NOOP,
    (S.degraded, E.health_ok): S.active,
    (S.active, E.health_ok): NOOP,
    (S.active, E.suspend): S.suspended,
    (S.degraded, E.suspend): S.suspended,
    **{(s, E.revoke): S.revoked for s in Status if s is not S.revoked},
}


def next_status(current: Status, event: Event) -> Status:
    """The state after `event`. Raises InvalidTransition or AuthorisationRequired."""
    cell = TRANSITIONS.get((Status(current), Event(event)))
    if cell is None:
        raise InvalidTransition
    if cell is NEEDS_AUTH:
        raise AuthorisationRequired
    if cell is NOOP:
        return Status(current)
    assert isinstance(cell, Status)
    return cell
