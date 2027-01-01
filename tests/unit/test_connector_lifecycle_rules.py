"""Exhaustive check of the connector state machine (ROADMAP M4 plus the Task 4 amendments)."""

import pytest

from gojeta.control_plane.connectors.lifecycle import (
    AuthorisationRequired,
    Event,
    InvalidTransition,
    Status,
    next_status,
)

S, E = Status, Event
NOOP = "noop"
AUTH = "auth_required"

# Every legal cell; anything not listed must raise InvalidTransition.
EXPECTED: dict[tuple[Status, Event], object] = {
    (S.draft, E.validate_uncovered): S.pending_authorisation,
    (S.pending_authorisation, E.validate_uncovered): NOOP,
    (S.failed, E.validate_uncovered): AUTH,
    (S.suspended, E.validate_uncovered): AUTH,
    (S.draft, E.validate_covered): S.validating,
    (S.pending_authorisation, E.validate_covered): S.validating,
    (S.failed, E.validate_covered): S.validating,
    (S.suspended, E.validate_covered): S.validating,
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


def test_enums_have_eight_values() -> None:
    assert len(Status) == 8 and len(Event) == 8


@pytest.mark.parametrize("state", list(Status))
@pytest.mark.parametrize("event", list(Event))
def test_every_listed_transition_and_no_other(state: Status, event: Event) -> None:
    want = EXPECTED.get((state, event))
    if want is None:
        with pytest.raises(InvalidTransition):
            next_status(state, event)
    elif want == AUTH:
        with pytest.raises(AuthorisationRequired):
            next_status(state, event)
    elif want == NOOP:
        assert next_status(state, event) is state
    else:
        assert next_status(state, event) is want


def test_revoked_is_terminal_and_nothing_returns_to_draft() -> None:
    for event in Event:
        with pytest.raises(InvalidTransition):
            next_status(S.revoked, event)
    for state in Status:
        for event in Event:
            try:
                assert next_status(state, event) is not S.draft or state is S.draft
            except (InvalidTransition, AuthorisationRequired):
                pass


def test_exception_messages_are_constant() -> None:
    with pytest.raises(InvalidTransition) as e:
        next_status(S.revoked, E.suspend)
    assert str(e.value) == "invalid state transition"
