"""Configuration snapshots (M5 D3). Built from explicit allow-lists, never `model_dump()`, so a
column added later is never snapshotted by accident. Connector config and credential references
are never read here: a component refers to its connector by `connector_id` only."""

from collections.abc import Sequence
from typing import Any

from gojeta.control_plane.systems.models import AiSystemOut, ComponentOut

SNAPSHOT_SCHEMA = 1
SYSTEM_KEYS: tuple[str, ...] = (
    "id",
    "project_id",
    "name",
    "description",
    "environment",
    "owner_contact",
    "status",
)
COMPONENT_KEYS: tuple[str, ...] = (
    "id",
    "component_type",
    "name",
    "connector_id",
    "parent_component_id",
    "model_provider",
    "model_name",
    "model_version",
    "config",
    "in_scope",
    "execution_location",
    "runner_id",
)


def build_snapshot(system: AiSystemOut, components: Sequence[ComponentOut]) -> dict[str, Any]:
    return {
        "schema": SNAPSHOT_SCHEMA,
        "system": {k: getattr(system, k) for k in SYSTEM_KEYS},
        "components": [
            {k: getattr(c, k) for k in COMPONENT_KEYS}
            for c in sorted(components, key=lambda c: c.id)
        ],
    }
