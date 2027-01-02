import pytest

from gojeta.control_plane.assessments.state import (
    AssessmentStatus,
    Event,
    InvalidTransition,
    allowed,
    next_status,
)

S = AssessmentStatus
EXPECTED = {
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


def test_table_is_exactly_the_roadmap_machine() -> None:
    assert allowed() == EXPECTED


@pytest.mark.parametrize("status", list(S))
@pytest.mark.parametrize("event", list(Event))
def test_every_pair_is_allowed_or_refused(status: S, event: Event) -> None:
    if (status, event) in EXPECTED:
        assert next_status(status, event) is EXPECTED[(status, event)]
    else:
        with pytest.raises(InvalidTransition):
            next_status(status, event)
