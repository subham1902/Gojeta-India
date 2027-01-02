"""Builders for connector lifecycle tests: API + real dispatcher + in-process worker + ingestor."""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import redis
from fastapi.testclient import TestClient
from fixtures.targets.fake_openai import DEFAULT_KEY
from helpers import MintOrg, OrgWithKey, auth, owner_sql
from starlette.applications import Starlette
from worker_factory import BASE, HOST, Env, make_env, run_once

from gojeta.api.deps import get_dispatcher, get_redis, get_secret_store
from gojeta.common.ids import new_id
from gojeta.common.jobs.protocol import JobResult
from gojeta.common.jobs.queue import RESULTS_STREAM
from gojeta.control_plane.jobs.dispatcher import Dispatcher
from gojeta.control_plane.jobs.ingestor import ResultIngestor
from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore

SCOPES = [
    "projects:read",
    "projects:write",
    "authorisations:read",
    "authorisations:write",
    "connectors:read",
    "connectors:write",
]


@dataclass
class World:
    api: TestClient
    env: Env
    org: OrgWithKey
    owner_url: str
    ingestor: ResultIngestor
    dispatcher: Dispatcher

    def get(self, cid: str) -> dict[str, Any]:
        r = self.api.get(f"/v1/connectors/{cid}", headers=auth(self.org.key))
        assert r.status_code == 200, r.text
        return r.json()["data"]  # type: ignore[no-any-return]

    def post(self, path: str, **kw: Any) -> Any:
        return self.api.post(path, headers=auth(self.org.key), **kw)

    def sql(self, q: str, **params: Any) -> list[Any]:
        return owner_sql(self.owner_url, self.org.org_id, q, **params)

    def jobs(self, cid: str) -> list[Any]:
        return self.sql(
            "SELECT id, job_type, status, error_code FROM connector_jobs"
            " WHERE connector_id = :c ORDER BY issued_at, id",
            c=cid,
        )


@pytest.fixture
def world(
    api: TestClient,
    redis_client: redis.Redis,
    fake_openai_app: Starlette,
    kek: bytes,
    mint_org: MintOrg,
    settings_for_db: Any,
) -> Iterator[World]:
    env = make_env(redis_client, fake_openai_app)
    store = LocalEncryptedSecretStore({1: kek}, 1)
    dispatcher = Dispatcher(
        queue=env.queue,
        store=store,
        redis=redis_client,
        signing_key=env.signing,
        key_id="k1",
        worker_public_key=env.worker_public,
    )
    overrides = api.app.dependency_overrides  # type: ignore[attr-defined]
    overrides[get_redis] = lambda: redis_client
    overrides[get_secret_store] = lambda: store
    overrides[get_dispatcher] = lambda: lambda _store: dispatcher
    org = mint_org(scopes=SCOPES)
    yield World(api, env, org, settings_for_db.owner_url, ResultIngestor(env.queue), dispatcher)
    overrides.clear()


def setup_connector(w: World, credential: str = DEFAULT_KEY) -> tuple[str, str]:
    r = w.post("/v1/projects", json={"name": "p", "engagement_type": "red_team"})
    assert r.status_code == 201, r.text
    pid = r.json()["data"]["id"]
    now = datetime.now(UTC)
    body = {
        "project_id": pid,
        "customer_signatory_name": "Asha Rao",
        "customer_signatory_email": "asha@example.com",
        "customer_signatory_title": "CISO",
        "signed_at": (now - timedelta(days=1)).isoformat(),
        "document_sha256": "a" * 64,
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(days=7)).isoformat(),
        "environment": "staging",
        "target_allowlist": [{"scheme": "https", "host": HOST, "path_prefix": "/v1"}],
        "max_requests_total": 1000,
        "max_tokens_total": 50000,
    }
    r = w.post("/v1/authorisations", json=body)
    assert r.status_code == 201, r.text
    aid = r.json()["data"]["id"]
    r = w.post(
        "/v1/connectors",
        json={
            "project_id": pid,
            "name": "chat",
            "connector_type": "llm.openai_compatible",
            "config": {"base_url": BASE, "model": "fake-model"},
            "credential": credential,
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["data"]["id"], aid


def validate(w: World, cid: str) -> None:
    r = w.post(f"/v1/connectors/{cid}/validate")
    assert r.status_code in (200, 202), r.text
    assert r.json()["data"]["status"] == "validating"


def activate(w: World, cid: str) -> None:
    validate(w, cid)
    assert run_once(w.env) is not None
    assert w.ingestor.ingest_once(10) == 1
    assert w.get(cid)["status"] == "active", w.get(cid)


def stream_results(w: World) -> list[tuple[str, dict[str, str]]]:
    return list(w.env.r.xrange(RESULTS_STREAM))


def post_result(
    w: World, job_id: str, job_type: str, *, org: str | None = None, **over: Any
) -> None:
    now = datetime.now(UTC)
    data: dict[str, Any] = {
        "job_id": job_id,
        "status": "completed",
        "error_code": None,
        "result": {},
        "runner_identity": "w-test",
        "runner_version": "test",
        "started_at": now,
        "finished_at": now,
    }
    data.update(over)
    w.env.queue.post_result(
        JobResult(**data),
        organisation_id=org or w.org.org_id,
        job_type=job_type,  # type: ignore[arg-type]
    )


def healthy() -> dict[str, Any]:
    return {"health": {"status": "healthy", "latency_ms": 5, "detail": None}}


def unreachable() -> dict[str, Any]:
    return {"health": {"status": "unreachable", "latency_ms": None, "detail": "request failed"}}


def issue_health_job(w: World, cid: str, aid: str) -> str:
    """Record an `issued` health job directly (the scheduler path is tested separately)."""
    job_id = new_id("job")
    sha = w.sql("SELECT canonical_sha256 FROM authorisations WHERE id = :a", a=aid)
    w.sql(
        "INSERT INTO connector_jobs (id, organisation_id, connector_id, job_type,"
        " authorisation_id, authorisation_sha256, status, issued_at, expires_at)"
        " VALUES (:id, :o, :c, 'connector.health', :a, :sha, 'issued', now(),"
        " now() + interval '10 minutes')",
        id=job_id,
        o=w.org.org_id,
        c=cid,
        a=aid,
        sha=sha[0][0] if sha and sha[0][0] else "a" * 64,
    )
    return job_id
