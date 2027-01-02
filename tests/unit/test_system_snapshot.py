"""M5 Task 2: snapshot builder. Expected keys are literals here (A10)."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from gojeta.control_plane.systems.models import (
    AiSystemOut,
    AiSystemUpdate,
    ComponentCreate,
    ComponentOut,
    ComponentUpdate,
)
from gojeta.control_plane.systems.snapshot import build_snapshot

SYSTEM_KEYS = {"id", "project_id", "name", "description", "environment", "owner_contact", "status"}
COMPONENT_KEYS = {
    "id", "component_type", "name", "connector_id", "parent_component_id", "model_provider",
    "model_name", "model_version", "config", "in_scope", "execution_location", "runner_id",
}  # fmt: skip

T0 = datetime(2027, 1, 1, tzinfo=UTC)


def _system(**kw: Any) -> AiSystemOut:
    base: dict[str, Any] = {
        "id": "sys_1",
        "organisation_id": "org_1",
        "project_id": "prj_1",
        "name": "S",
        "description": None,
        "environment": "staging",
        "owner_contact": None,
        "status": "active",
        "current_config_version": 3,
        "created_at": T0,
        "updated_at": T0,
    }
    return AiSystemOut(**(base | kw))


def _component(cid: str, **kw: Any) -> ComponentOut:
    base: dict[str, Any] = {
        "id": cid,
        "organisation_id": "org_1",
        "system_id": "sys_1",
        "component_type": "llm",
        "name": cid,
        "connector_id": None,
        "parent_component_id": None,
        "model_provider": "p",
        "model_name": "m",
        "model_version": None,
        "config": {"a": 1},
        "in_scope": True,
        "execution_location": "cloud",
        "runner_id": None,
        "created_at": T0,
        "updated_at": T0,
    }
    return ComponentOut(**(base | kw))


def test_snapshot_keys_are_exactly_the_allow_list() -> None:
    snap = build_snapshot(_system(), [_component("cmp_a"), _component("cmp_b")])
    assert set(snap) == {"schema", "system", "components"}
    assert snap["schema"] == 1
    assert set(snap["system"]) == SYSTEM_KEYS
    assert all(set(c) == COMPONENT_KEYS for c in snap["components"])
    assert "organisation_id" not in str(snap) and "current_config_version" not in str(snap)


def test_snapshot_is_order_independent_and_excludes_timestamps() -> None:
    a, b = _component("cmp_a"), _component("cmp_b")
    s1 = build_snapshot(_system(), [b, a])
    later = T0 + timedelta(days=1)
    s2 = build_snapshot(
        _system(updated_at=later, current_config_version=9),
        [a, _component("cmp_b", updated_at=later, created_at=later)],
    )
    assert s1 == s2
    assert [c["id"] for c in s1["components"]] == ["cmp_a", "cmp_b"]


def test_update_models_need_a_field_and_refuse_nulls_and_type_change() -> None:
    with pytest.raises(ValidationError):
        AiSystemUpdate()
    with pytest.raises(ValidationError):
        AiSystemUpdate(name=None)
    AiSystemUpdate(description=None)  # nullable field may be cleared
    with pytest.raises(ValidationError):
        ComponentUpdate()
    with pytest.raises(ValidationError):
        ComponentUpdate(config=None)
    with pytest.raises(ValidationError):
        ComponentUpdate.model_validate({"component_type": "agent"})
    with pytest.raises(ValidationError):
        ComponentCreate.model_validate({"component_type": "llm", "name": "a\x00"})
    with pytest.raises(ValidationError):
        ComponentCreate.model_validate({"component_type": "planner", "name": "a"})
    with pytest.raises(ValidationError):
        ComponentCreate.model_validate(
            {"component_type": "llm", "name": "a", "organisation_id": "org_x"}
        )
