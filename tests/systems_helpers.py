"""Shared helpers for the M5 AI system registry tests."""

from typing import Any

from fastapi.testclient import TestClient
from helpers import auth, owner_sql

SYS_SCOPES = [
    "projects:read",
    "projects:write",
    "connectors:read",
    "connectors:write",
    "systems:read",
    "systems:write",
]
MISSING_SYS = "sys_01ZZZZZZZZZZZZZZZZZZZZZZZZ"
MISSING_CMP = "cmp_01ZZZZZZZZZZZZZZZZZZZZZZZZ"
MISSING_CON = "con_01ZZZZZZZZZZZZZZZZZZZZZZZZ"


def mk_project(api: TestClient, key: str, name: str = "p") -> str:
    r = api.post(
        "/v1/projects", json={"name": name, "engagement_type": "red_team"}, headers=auth(key)
    )
    assert r.status_code == 201, r.text
    return str(r.json()["data"]["id"])


def mk_system(
    api: TestClient, key: str, project_id: str, name: str = "Support bot"
) -> dict[str, Any]:
    r = api.post(
        "/v1/ai-systems",
        json={"project_id": project_id, "name": name, "environment": "staging"},
        headers=auth(key),
    )
    assert r.status_code == 201, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def mk_connector(
    api: TestClient,
    key: str,
    project_id: str,
    *,
    name: str = "c",
    credential: str = "sk-test-not-a-secret",
    base_url: str = "https://api.example.com/v1",
) -> str:
    r = api.post(
        "/v1/connectors",
        json={
            "project_id": project_id,
            "name": name,
            "connector_type": "llm.openai_compatible",
            "config": {"base_url": base_url, "model": "m"},
            "credential": credential,
        },
        headers=auth(key),
    )
    assert r.status_code == 201, r.text
    return str(r.json()["data"]["id"])


def mk_component(api: TestClient, key: str, system_id: str, **body: Any) -> dict[str, Any]:
    r = api.post(f"/v1/ai-systems/{system_id}/components", json=body, headers=auth(key))
    assert r.status_code == 201, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def audit_actions(db: Any, org: str, resource_id: str) -> list[str]:
    rows = owner_sql(
        db.owner_url,
        org,
        "SELECT action FROM audit_events WHERE resource_id = :r ORDER BY occurred_at, id",
        r=resource_id,
    )
    return [r[0] for r in rows]


def system_audit_actions(db: Any, org: str, system_id: str) -> list[str]:
    """Audit actions for the system and all of its components, oldest first."""
    rows = owner_sql(
        db.owner_url,
        org,
        "SELECT action FROM audit_events WHERE resource_id = :s OR details->>'system_id' = :s"
        " ORDER BY occurred_at, id",
        s=system_id,
    )
    return [r[0] for r in rows]


def version_numbers(db: Any, org: str, system_id: str) -> list[int]:
    rows = owner_sql(
        db.owner_url,
        org,
        "SELECT version FROM system_config_versions WHERE system_id = :s ORDER BY version",
        s=system_id,
    )
    return [int(r[0]) for r in rows]
