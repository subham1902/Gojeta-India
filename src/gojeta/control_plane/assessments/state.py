"""Assessment state machine (ROADMAP M6, baseline §8.4). Pure: no I/O."""

from enum import StrEnum

__all__ = ["TERMINAL", "AssessmentStatus", "Event", "InvalidTransition", "next_status"]


class AssessmentStatus(StrEnum):
    draft = "draft"
    pending_approval = "pending_approval"
    queued = "queued"
    running = "running"
    partially_completed = "partially_completed"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"
    expired = "expired"


class Event(StrEnum):
    submit = "submit"
    approve = "approve"
    execute = "execute"
    all_completed = "all_completed"
    some_completed = "some_completed"
    none_completed = "none_completed"
    cancel = "cancel"
    authorisation_lapsed = "authorisation_lapsed"


class InvalidTransition(Exception):
    pass


S = AssessmentStatus
TERMINAL = frozenset({S.partially_completed, S.completed, S.failed, S.cancelled, S.expired})

_TABLE: dict[tuple[AssessmentStatus, Event], AssessmentStatus] = {
    (S.draft, Event.submit): S.pending_approval,
    (S.pending_approval, Event.approve): S.queued,
    (S.queued, Event.execute): S.running,
    (S.running, Event.all_completed): S.completed,
    (S.running, Event.some_completed): S.partially_completed,
    (S.running, Event.none_completed): S.failed,
    (S.draft, Event.cancel): S.cancelled,
    (S.pending_approval, Event.cancel): S.cancelled,
    (S.queued, Event.cancel): S.cancelled,
    (S.running, Event.cancel): S.cancelled,
    (S.pending_approval, Event.authorisation_lapsed): S.expired,
    (S.queued, Event.authorisation_lapsed): S.expired,
}


def next_status(current: AssessmentStatus, event: Event) -> AssessmentStatus:
    try:
        return _TABLE[(current, event)]
    except KeyError:
        raise InvalidTransition(f"{current.value} --{event.value}-->") from None


def allowed() -> dict[tuple[AssessmentStatus, Event], AssessmentStatus]:
    return dict(_TABLE)
