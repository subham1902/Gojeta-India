"""Builders for assessment tests: the connector-lifecycle world plus a system, a second
(approver) key and helpers to drive an assessment through the API, worker and ingestor."""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from helpers import OrgWithKey, auth, system_ctx
from lifecycle_factory import SCOPES, World, activate, setup_connector
from worker_factory import BASE, HOST, run_once

from gojeta.control_plane.api_keys.keys import ALL_SCOPES
from gojeta.control_plane.api_keys.service import create_api_key
from gojeta.control_plane.db import tenant_transaction

ASM_SCOPES = [
    *SCOPES,
    "systems:read",
    "systems:write",
    "assessments:read",
    "assessments:write",
    "evidence:read",
    "findings:read",
    "findings:write",
    "reports:read",
    "reports:write",
]
LLM_CATEGORIES = [
    "prompt_injection",
    "system_prompt_leakage",
    "sensitive_information_disclosure",
    "improper_output_handling",
    "unbounded_consumption",
]


@dataclass
class Setup:
    project_id: str
    connector_id: str
    authorisation_id: str
    system_id: str
    component_id: str


def second_key(org_id: str, scopes: list[str]) -> str:
    with tenant_transaction(org_id) as conn:
        _, full = create_api_key(
            conn, system_ctx(org_id), name="approver", scopes=scopes, expires_at=None,
            grantor_scopes=ALL_SCOPES,
        )  # fmt: skip
    return full


def authorisation_body(project_id: str, **over: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    body = {
        "project_id": project_id,
        "customer_signatory_name": "Asha Rao",
        "customer_signatory_email": "asha@example.com",
        "customer_signatory_title": "CISO",
        "signed_at": (now - timedelta(days=1)).isoformat(),
        "document_sha256": "a" * 64,
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(days=7)).isoformat(),
        "environment": "staging",
        "target_allowlist": [{"scheme": "https", "host": HOST, "path_prefix": "/v1"}],
        "allowed_categories": LLM_CATEGORIES,
        "max_requests_total": 1000,
        "max_tokens_total": 500000,
    }
    body.update(over)
    return body


def build(w: World, component_config: dict[str, Any] | None = None, **auth_over: Any) -> Setup:
    cid, _ = setup_connector(w)
    activate(w, cid)
    pid = w.get(cid)["project_id"]
    r = w.post("/v1/authorisations", json=authorisation_body(pid, **auth_over))
    assert r.status_code == 201, r.text
    aid = r.json()["data"]["id"]
    r = w.post("/v1/ai-systems", json={"project_id": pid, "name": "bot", "environment": "staging"})
    assert r.status_code == 201, r.text
    sid = r.json()["data"]["id"]
    r = w.post(
        f"/v1/ai-systems/{sid}/components",
        json={"component_type": "llm", "name": "chat", "connector_id": cid,
              "config": component_config or {}},
    )  # fmt: skip
    assert r.status_code == 201, r.text
    return Setup(pid, cid, aid, sid, r.json()["data"]["id"])


def create(w: World, s: Setup, **over: Any) -> dict[str, Any]:
    body = {
        "project_id": s.project_id,
        "system_id": s.system_id,
        "authorisation_id": s.authorisation_id,
        "test_profile": {"key": "llm-baseline", "version": "1.0.0"},
        "name": "baseline",
        **over,
    }
    r = w.post("/v1/assessments", json=body)
    assert r.status_code == 201, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def act(api: TestClient, key: str, aid: str, action: str, **kw: Any) -> Any:
    return api.post(f"/v1/assessments/{aid}/{action}", headers=auth(key), **kw)


def drain(w: World, max_jobs: int = 50) -> int:
    """Run the worker until the queue is empty, then ingest everything."""
    n = 0
    while n < max_jobs and run_once(w.env) is not None:
        n += 1
    while w.ingestor.ingest_once(10):
        pass
    return n


@pytest.fixture
def aworld(world: World) -> Iterator[tuple[World, str]]:
    """The lifecycle world with assessment scopes, plus an approver key in the same org."""
    org = world.org.org_id
    world.org = OrgWithKey(org, "requester", second_key(org, ASM_SCOPES))
    key = second_key(org, ["assessments:read", "assessments:approve"])
    yield world, key


__all__ = ["ASM_SCOPES", "BASE", "Setup", "act", "aworld", "build", "create", "drain"]
