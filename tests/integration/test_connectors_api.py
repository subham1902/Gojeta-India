"""Connectors API: CRUD, lifecycle, validation dispatch (signed job, sealed grant), revoke."""

import logging
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import redis
from fastapi.testclient import TestClient
from helpers import MintOrg, OrgWithKey, auth, owner_sql
from planted import PLANTED, assert_not_leaked

from gojeta.api.deps import get_dispatcher, get_redis, get_secret_store
from gojeta.common.config import get_settings
from gojeta.common.jobs.grants import (
    generate_x25519_keypair,
    load_x25519_private_key,
    load_x25519_public_key,
    open_credential,
)
from gojeta.common.jobs.protocol import JobType, SignedJob
from gojeta.common.jobs.signing import generate_keypair, load_private_key, verify_job
from gojeta.control_plane.jobs.dispatcher import Dispatcher
from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore

SCOPES = [
    "projects:read",
    "projects:write",
    "authorisations:read",
    "authorisations:write",
    "connectors:read",
    "connectors:write",
]
BASE = "https://api.example.com/v1"


class FakeQueue:
    def __init__(self) -> None:
        self.jobs: list[tuple[SignedJob, dict[str, str]]] = []
        self.fail = False

    def enqueue(
        self, signed: SignedJob, *, job_id: str, job_type: JobType, organisation_id: str
    ) -> str:
        if self.fail:
            raise redis.ConnectionError("queue down")
        self.jobs.append(
            (signed, {"job_id": job_id, "job_type": job_type, "organisation_id": organisation_id})
        )
        return f"{len(self.jobs)}-0"


class Keys:
    def __init__(self) -> None:
        sk, pk = generate_keypair()
        wsk, wpk = generate_x25519_keypair()
        self.signing = load_private_key(sk)
        self.verify = {"k1": self.signing.public_key()}
        self.worker_private = load_x25519_private_key(wsk)
        self.worker_public = load_x25519_public_key(wpk)
        del pk


@pytest.fixture
def store(kek: bytes) -> LocalEncryptedSecretStore:
    return LocalEncryptedSecretStore({1: kek}, 1)


@pytest.fixture
def queue() -> FakeQueue:
    return FakeQueue()


@pytest.fixture
def keys() -> Keys:
    return Keys()


@pytest.fixture
def api_c(
    api: TestClient,
    redis_client: redis.Redis,
    store: LocalEncryptedSecretStore,
    queue: FakeQueue,
    keys: Keys,
) -> Iterator[TestClient]:
    dispatcher = Dispatcher(
        queue=queue,
        store=store,
        redis=redis_client,
        signing_key=keys.signing,
        key_id="k1",
        worker_public_key=keys.worker_public,
    )
    overrides = api.app.dependency_overrides  # type: ignore[attr-defined]
    overrides[get_redis] = lambda: redis_client
    overrides[get_secret_store] = lambda: store
    overrides[get_dispatcher] = lambda: lambda _store: dispatcher
    yield api
    overrides.clear()


@pytest.fixture
def org(mint_org: MintOrg) -> OrgWithKey:
    return mint_org(scopes=SCOPES)


def project(api: TestClient, org: OrgWithKey) -> str:
    r = api.post(
        "/v1/projects", json={"name": "p", "engagement_type": "red_team"}, headers=auth(org.key)
    )
    assert r.status_code == 201, r.text
    return str(r.json()["data"]["id"])


def authorise(api: TestClient, org: OrgWithKey, pid: str, path_prefix: str = "/v1") -> str:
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
        "target_allowlist": [
            {"scheme": "https", "host": "api.example.com", "path_prefix": path_prefix}
        ],
        "max_requests_total": 1000,
        "max_tokens_total": 50000,
    }
    r = api.post("/v1/authorisations", json=body, headers=auth(org.key))
    assert r.status_code == 201, r.text
    return str(r.json()["data"]["id"])


def conn_body(pid: str, **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "project_id": pid,
        "name": "chat",
        "connector_type": "llm.openai_compatible",
        "config": {"base_url": BASE, "model": "m-1"},
        "credential": PLANTED,
    }
    return base | over


def create(api: TestClient, org: OrgWithKey, pid: str | None = None, **over: Any) -> dict[str, Any]:
    pid = pid or project(api, org)
    r = api.post("/v1/connectors", json=conn_body(pid, **over), headers=auth(org.key))
    assert r.status_code == 201, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def post(api: TestClient, org: OrgWithKey, cid: str, action: str, **kw: Any) -> Any:
    return api.post(f"/v1/connectors/{cid}/{action}", headers=auth(org.key), **kw)


def audit_actions(owner_url: str, org_id: str, resource_id: str) -> list[str]:
    rows = owner_sql(
        owner_url,
        org_id,
        "SELECT action FROM audit_events WHERE resource_id = :r ORDER BY occurred_at, id",
        r=resource_id,
    )
    return [r[0] for r in rows]


# ---------------------------------------------------------------- create / read


def test_create_returns_credential_configured_never_credential(
    api_c: TestClient, org: OrgWithKey, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    assert c["id"].startswith("con_") and c["status"] == "draft"
    assert c["credential_configured"] is True and "credential_ref" not in c
    assert "credential" not in c
    assert c["family"] == "llm" and c["connector_version"] == "1.0.0"
    assert c["config"]["model"] == "m-1"
    h = auth(org.key)
    got = api_c.get(f"/v1/connectors/{c['id']}", headers=h).json()["data"]
    assert got == c
    listed = api_c.get("/v1/connectors", headers=h).json()["data"]
    assert [x["id"] for x in listed] == [c["id"]]
    other = project(api_c, org)
    assert api_c.get("/v1/connectors", params={"project_id": other}, headers=h).json()["data"] == []
    keyless = create(api_c, org, pid=c["project_id"], name="n2", credential=None)
    assert keyless["credential_configured"] is False
    assert "connector.created" in audit_actions(settings_for_db.owner_url, org.org_id, c["id"])


def test_idempotency_hash_never_covers_raw_credential(
    api_c: TestClient,
    bare_api: TestClient,
    org: OrgWithKey,
    settings_for_db: Any,
    store: LocalEncryptedSecretStore,
) -> None:
    import hashlib
    import json

    bare_api.app.dependency_overrides[get_secret_store] = lambda: store  # type: ignore[attr-defined]
    pid = project(api_c, org)
    raw = json.dumps(conn_body(pid), separators=(",", ":")).encode()
    h = auth(org.key) | {"Idempotency-Key": "c-1", "Content-Type": "application/json"}
    r1 = bare_api.post("/v1/connectors", content=raw, headers=h)
    r2 = bare_api.post("/v1/connectors", content=raw, headers=h)
    assert r1.status_code == r2.status_code == 201
    assert r2.headers.get("Idempotent-Replayed") == "true"
    other = json.dumps(conn_body(pid, credential="sk-different"), separators=(",", ":"))
    r3 = bare_api.post("/v1/connectors", content=other.encode(), headers=h)
    assert r3.status_code == 409 and r3.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"
    stored = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT request_hash FROM idempotency_keys WHERE key = 'c-1'",
    )[0][0]
    naive = hashlib.sha256(b"POST|/v1/connectors|" + raw).hexdigest()
    assert stored != naive


def test_connector_types_listed_for_any_key(api_c: TestClient, mint_org: MintOrg) -> None:
    bare = mint_org(scopes=[])
    r = api_c.get("/v1/connector-types", headers=auth(bare.key))
    assert r.status_code == 200, r.text
    types = {t["connector_type"]: t for t in r.json()["data"]}
    t = types["llm.openai_compatible"]
    assert t["target_field"] == "base_url" and t["required_capabilities"] == ["chat"]
    assert api_c.get("/v1/connector-types").status_code == 401


@pytest.mark.parametrize(
    "over",
    [
        {"connector_type": "llm.nope"},
        {"connector_version": "9.9.9"},
        {"config": {"base_url": "http://api.example.com/v1", "model": PLANTED}},
        {"config": {"base_url": BASE, "model": "m", "extra": PLANTED}},
        {"config": {"base_url": f"https://u:{PLANTED}@api.example.com/v1", "model": "m"}},
        {"config": {"base_url": BASE, "model": "m\u0000x"}},
    ],
)
def test_unknown_type_and_bad_config_are_422_without_echo(
    api_c: TestClient, org: OrgWithKey, over: dict[str, Any]
) -> None:
    pid = project(api_c, org)
    r = api_c.post("/v1/connectors", json=conn_body(pid, **over), headers=auth(org.key))
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "VALIDATION_FAILED"
    assert PLANTED not in r.text
    assert r.json()["error"]["details"]["errors"][0]["loc"][0] == "body"


def test_connector_with_other_tenants_project_is_404(api_c: TestClient, mint_org: MintOrg) -> None:
    a, b = mint_org(scopes=SCOPES), mint_org(scopes=SCOPES)
    pid_b = project(api_c, b)
    r = api_c.post("/v1/connectors", json=conn_body(pid_b), headers=auth(a.key))
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"


def test_duplicate_live_name_is_409(api_c: TestClient, org: OrgWithKey) -> None:
    c = create(api_c, org)
    r = api_c.post("/v1/connectors", json=conn_body(c["project_id"]), headers=auth(org.key))
    assert r.status_code == 409


def test_scopes_are_enforced(api_c: TestClient, mint_org: MintOrg, org: OrgWithKey) -> None:
    c = create(api_c, org)
    reader = mint_org(scopes=["connectors:read"])
    r = api_c.post(
        "/v1/connectors", json=conn_body(c["project_id"], name="x"), headers=auth(reader.key)
    )
    assert r.status_code == 403
    nobody = mint_org(scopes=[])
    assert api_c.get("/v1/connectors", headers=auth(nobody.key)).status_code == 403


# ---------------------------------------------------------------- validate


def test_validate_without_authorisation_is_pending(
    api_c: TestClient, org: OrgWithKey, queue: FakeQueue
) -> None:
    c = create(api_c, org)
    r = post(api_c, org, c["id"], "validate")
    assert r.status_code == 202, r.text
    assert r.json()["data"]["status"] == "pending_authorisation"
    again = post(api_c, org, c["id"], "validate")
    assert again.status_code == 202 and again.json()["data"]["status"] == "pending_authorisation"
    assert queue.jobs == []


def test_validate_with_partial_coverage_is_pending(
    api_c: TestClient, org: OrgWithKey, queue: FakeQueue
) -> None:
    c = create(api_c, org)
    # Covers /v1/chat... but not /v1/models: every required URL must be covered.
    authorise(api_c, org, c["project_id"], path_prefix="/v1/chat")
    r = post(api_c, org, c["id"], "validate")
    assert r.json()["data"]["status"] == "pending_authorisation" and queue.jobs == []


def test_validate_with_authorisation_enqueues_signed_job(
    api_c: TestClient, org: OrgWithKey, queue: FakeQueue, keys: Keys, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    ath = authorise(api_c, org, c["project_id"])
    r = post(api_c, org, c["id"], "validate")
    assert r.status_code == 202, r.text
    assert r.json()["data"]["status"] == "validating"
    assert len(queue.jobs) == 1
    signed, routing = queue.jobs[0]
    env = verify_job(signed, verify_keys=keys.verify, now=datetime.now(UTC))
    assert routing == {
        "job_id": env.job_id,
        "job_type": "connector.validate",
        "organisation_id": org.org_id,
    }
    assert env.organisation_id == org.org_id and env.project_id == c["project_id"]
    assert env.authorisation_id == ath and env.payload == {"connector_id": c["id"]}
    a = api_c.get(f"/v1/authorisations/{ath}", headers=auth(org.key)).json()["data"]
    assert env.authorisation_sha256 == a["canonical_sha256"]
    assert env.connector.connector_type == "llm.openai_compatible"
    assert env.connector.config == c["config"]
    assert env.limits.max_requests == 10 and env.limits.deadline_s == 120
    assert env.limits.max_requests_total == 1000 and env.limits.max_tokens_total == 50000
    assert [e.host for e in env.limits.target_allowlist] == ["api.example.com"]
    assert env.expires_at - env.issued_at <= timedelta(minutes=30)
    assert env.credential_grant is not None
    opened = open_credential(
        env.credential_grant, worker_private_key=keys.worker_private, job_id=env.job_id
    )
    assert opened.reveal() == PLANTED.encode()
    assert PLANTED not in signed.model_dump_json()
    jobs = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT id, status, authorisation_id, job_type FROM connector_jobs WHERE connector_id = :c",
        c=c["id"],
    )
    assert [tuple(j) for j in jobs] == [(env.job_id, "issued", ath, "connector.validate")]
    actions = audit_actions(settings_for_db.owner_url, org.org_id, c["id"])
    assert "connector.validate_requested" in actions
    # The credential read is audited (and committed) as secret.accessed.
    accessed = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT outcome FROM audit_events WHERE action = 'secret.accessed'",
    )
    assert [r[0] for r in accessed] == ["success"]


def test_validate_without_job_keys_is_503_and_unchanged(
    api_c: TestClient, org: OrgWithKey, queue: FakeQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GOJETA_JOB_SIGNING_KEY", "")
    get_settings.cache_clear()
    c = create(api_c, org)
    authorise(api_c, org, c["project_id"])
    del api_c.app.dependency_overrides[get_dispatcher]  # type: ignore[attr-defined]
    r = post(api_c, org, c["id"], "validate")
    assert r.status_code == 503 and r.json()["error"]["code"] == "SERVICE_UNAVAILABLE"
    got = api_c.get(f"/v1/connectors/{c['id']}", headers=auth(org.key)).json()["data"]
    assert got["status"] == "draft" and queue.jobs == []


def test_validate_while_validating_or_active_is_409(api_c: TestClient, org: OrgWithKey) -> None:
    c = create(api_c, org)
    authorise(api_c, org, c["project_id"])
    assert post(api_c, org, c["id"], "validate").json()["data"]["status"] == "validating"
    r = post(api_c, org, c["id"], "validate")
    assert r.status_code == 409 and r.json()["error"]["code"] == "INVALID_STATE_TRANSITION"


def test_idempotent_validate_replay_does_not_redispatch(
    api_c: TestClient, org: OrgWithKey, queue: FakeQueue
) -> None:
    c = create(api_c, org)
    authorise(api_c, org, c["project_id"])
    h = auth(org.key) | {"Idempotency-Key": "v-1"}
    r1 = api_c.post(f"/v1/connectors/{c['id']}/validate", headers=h)
    r2 = api_c.post(f"/v1/connectors/{c['id']}/validate", headers=h)
    assert r1.status_code == r2.status_code == 202
    assert r2.headers.get("Idempotent-Replayed") == "true"
    assert len(queue.jobs) == 1


def test_enqueue_failure_marks_job_and_connector_failed(
    api_c: TestClient, org: OrgWithKey, queue: FakeQueue, settings_for_db: Any
) -> None:
    queue.fail = True
    c = create(api_c, org)
    authorise(api_c, org, c["project_id"])
    assert post(api_c, org, c["id"], "validate").status_code == 202
    got = api_c.get(f"/v1/connectors/{c['id']}", headers=auth(org.key)).json()["data"]
    assert got["status"] == "failed" and got["status_reason"] == "enqueue_failed"
    jobs = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT status, error_code FROM connector_jobs WHERE connector_id = :c",
        c=c["id"],
    )
    assert [tuple(j) for j in jobs] == [("failed", "enqueue_failed")]
    assert "connector.validation_failed" in audit_actions(
        settings_for_db.owner_url, org.org_id, c["id"]
    )


def test_credential_resolution_failure_marks_failed(
    api_c: TestClient, org: OrgWithKey, queue: FakeQueue, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    authorise(api_c, org, c["project_id"])
    owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "UPDATE secrets SET ciphertext = decode('00', 'hex') WHERE organisation_id = :o",
        o=org.org_id,
    )
    assert post(api_c, org, c["id"], "validate").status_code == 202
    got = api_c.get(f"/v1/connectors/{c['id']}", headers=auth(org.key)).json()["data"]
    assert got["status"] == "failed" and got["status_reason"] == "credential_unreadable"
    assert queue.jobs == []
    accessed = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT outcome FROM audit_events WHERE action = 'secret.accessed'",
    )
    assert [r[0] for r in accessed] == ["error"]


def test_failed_connector_needs_authorisation_to_revalidate(
    api_c: TestClient, org: OrgWithKey, queue: FakeQueue
) -> None:
    queue.fail = True
    c = create(api_c, org)
    ath = authorise(api_c, org, c["project_id"])
    post(api_c, org, c["id"], "validate")
    r = api_c.post(
        f"/v1/authorisations/{ath}/revoke", json={"reason": "done"}, headers=auth(org.key)
    )
    assert r.status_code == 200, r.text
    r = post(api_c, org, c["id"], "validate")
    assert r.status_code == 403 and r.json()["error"]["code"] == "AUTHORISATION_REQUIRED"


# ---------------------------------------------------------------- update


def test_update_in_active_is_409(api_c: TestClient, org: OrgWithKey, settings_for_db: Any) -> None:
    c = create(api_c, org)
    owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "UPDATE connectors SET status = 'active' WHERE id = :c",
        c=c["id"],
    )
    r = api_c.patch(f"/v1/connectors/{c['id']}", json={"name": "z"}, headers=auth(org.key))
    assert r.status_code == 409 and r.json()["error"]["code"] == "INVALID_STATE_TRANSITION"


def test_config_change_keeps_status_and_clears_validation_state(
    api_c: TestClient, org: OrgWithKey, settings_for_db: Any
) -> None:
    """Amended rule: a config change keeps the status and clears what validation learned."""
    c = create(api_c, org)
    owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "UPDATE connectors SET status = 'failed', capabilities = '{\"chat\": true}'::jsonb,"
        " last_validated_at = now(), last_health = '{}'::jsonb WHERE id = :c",
        c=c["id"],
    )
    r = api_c.patch(
        f"/v1/connectors/{c['id']}",
        json={"config": {"base_url": BASE, "model": "m-2"}},
        headers=auth(org.key),
    )
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert d["status"] == "failed" and d["config"]["model"] == "m-2"
    assert d["capabilities"] == {} and d["last_validated_at"] is None and d["last_health"] is None
    bad = api_c.patch(
        f"/v1/connectors/{c['id']}",
        json={"config": {"base_url": BASE, "model": "m", "x": PLANTED}},
        headers=auth(org.key),
    )
    assert bad.status_code == 422 and PLANTED not in bad.text
    assert (
        api_c.patch(f"/v1/connectors/{c['id']}", json={}, headers=auth(org.key)).status_code == 422
    )
    assert "connector.updated" in audit_actions(settings_for_db.owner_url, org.org_id, c["id"])


def test_replacing_credential_deletes_old_secret(
    api_c: TestClient, org: OrgWithKey, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    before = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT credential_ref FROM connectors WHERE organisation_id = :o",
        o=org.org_id,
    )[0][0]
    r = api_c.patch(
        f"/v1/connectors/{c['id']}", json={"credential": "sk-new-value"}, headers=auth(org.key)
    )
    assert r.status_code == 200 and r.json()["data"]["credential_configured"] is True
    secrets = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT id FROM secrets WHERE organisation_id = :o",
        o=org.org_id,
    )
    after = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT credential_ref FROM connectors WHERE organisation_id = :o",
        o=org.org_id,
    )[0][0]
    assert [s[0] for s in secrets] == [after] and after != before


# ---------------------------------------------------------------- suspend / revoke


def test_suspend_sets_killswitch_and_only_from_active(
    api_c: TestClient, org: OrgWithKey, redis_client: redis.Redis, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    r = post(api_c, org, c["id"], "suspend")
    assert r.status_code == 409
    owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "UPDATE connectors SET status = 'active' WHERE id = :c",
        c=c["id"],
    )
    r = post(api_c, org, c["id"], "suspend")
    assert r.status_code == 200 and r.json()["data"]["status"] == "suspended"
    assert redis_client.get(f"killswitch:connector:{c['id']}") == "suspended"
    assert "connector.suspended" in audit_actions(settings_for_db.owner_url, org.org_id, c["id"])


def test_validate_from_suspended_clears_suspend_killswitch(
    api_c: TestClient, org: OrgWithKey, redis_client: redis.Redis, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    authorise(api_c, org, c["project_id"])
    owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "UPDATE connectors SET status = 'active' WHERE id = :c",
        c=c["id"],
    )
    post(api_c, org, c["id"], "suspend")
    r = post(api_c, org, c["id"], "validate")
    assert r.json()["data"]["status"] == "validating"
    assert redis_client.get(f"killswitch:connector:{c['id']}") is None


def test_revoke_deletes_secret_and_is_terminal(
    api_c: TestClient, org: OrgWithKey, redis_client: redis.Redis, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    r = post(api_c, org, c["id"], "revoke")
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert d["status"] == "revoked" and d["credential_configured"] is False
    assert (
        owner_sql(
            settings_for_db.owner_url,
            org.org_id,
            "SELECT id FROM secrets WHERE organisation_id = :o",
            o=org.org_id,
        )
        == []
    )
    assert redis_client.get(f"killswitch:connector:{c['id']}") == "revoked"
    assert redis_client.ttl(f"killswitch:connector:{c['id']}") == -1
    for action in ("revoke", "validate", "suspend"):
        again = post(api_c, org, c["id"], action)
        assert again.status_code == 409, action
    p = api_c.patch(f"/v1/connectors/{c['id']}", json={"name": "q"}, headers=auth(org.key))
    assert p.status_code == 409
    assert "connector.revoked" in audit_actions(settings_for_db.owner_url, org.org_id, c["id"])
    # The name is free again once the connector is revoked.
    create(api_c, org, pid=c["project_id"])


def test_revoke_with_missing_secret_still_revokes(
    api_c: TestClient, org: OrgWithKey, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "DELETE FROM secrets WHERE organisation_id = :o",
        o=org.org_id,
    )
    d = post(api_c, org, c["id"], "revoke").json()["data"]
    assert d["status"] == "revoked" and d["credential_configured"] is False


def test_stale_suspend_marker_cleared_even_when_dispatch_fails(
    api_c: TestClient, org: OrgWithKey, redis_client: redis.Redis, settings_for_db: Any
) -> None:
    c = create(api_c, org)
    authorise(api_c, org, c["project_id"])
    owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "UPDATE connectors SET status = 'active' WHERE id = :c",
        c=c["id"],
    )
    post(api_c, org, c["id"], "suspend")
    owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "UPDATE secrets SET ciphertext = decode('00', 'hex') WHERE organisation_id = :o",
        o=org.org_id,
    )
    assert post(api_c, org, c["id"], "validate").status_code == 202
    got = api_c.get(f"/v1/connectors/{c['id']}", headers=auth(org.key)).json()["data"]
    assert got["status"] == "failed" and got["status_reason"] == "credential_unreadable"
    assert redis_client.get(f"killswitch:connector:{c['id']}") is None
    # A marker re-planted by a stale state is cleared on the next covered validate too.
    redis_client.set(f"killswitch:connector:{c['id']}", "suspended")
    r = api_c.patch(
        f"/v1/connectors/{c['id']}", json={"credential": "sk-fixed"}, headers=auth(org.key)
    )
    assert r.status_code == 200, r.text
    assert post(api_c, org, c["id"], "validate").json()["data"]["status"] == "validating"
    assert redis_client.get(f"killswitch:connector:{c['id']}") is None


def test_revoke_marker_survives_validate_clear(
    api_c: TestClient, org: OrgWithKey, redis_client: redis.Redis
) -> None:
    c = create(api_c, org)
    post(api_c, org, c["id"], "revoke")
    post(api_c, org, c["id"], "validate")
    assert redis_client.get(f"killswitch:connector:{c['id']}") == "revoked"


def test_record_job_with_expired_authorisation_is_403(
    api_c: TestClient, org: OrgWithKey, settings_for_db: Any
) -> None:
    from sqlalchemy import create_engine

    from gojeta.common.errors import ApiError
    from gojeta.control_plane.authorisations.service import AuthorisationOut
    from gojeta.control_plane.jobs.dispatcher import record_job

    c = create(api_c, org)
    ath_id = authorise(api_c, org, c["project_id"])
    ath = AuthorisationOut.model_validate(
        api_c.get(f"/v1/authorisations/{ath_id}", headers=auth(org.key)).json()["data"]
    )
    now = ath.valid_until + timedelta(seconds=1)
    engine = create_engine(settings_for_db.owner_url)
    try:
        with engine.begin() as conn, pytest.raises(ApiError) as ei:
            record_job(
                conn,
                organisation_id=org.org_id,
                project_id=c["project_id"],
                connector_id=c["id"],
                connector_type=c["connector_type"],
                connector_version=c["connector_version"],
                config=c["config"],
                credential_ref=None,
                authorisation=ath,
                job_type="connector.validate",
                now=now,
            )
    finally:
        engine.dispose()
    assert ei.value.code.value == "AUTHORISATION_REQUIRED"


def test_revoke_without_credential_still_revokes(api_c: TestClient, org: OrgWithKey) -> None:
    c = create(api_c, org, credential=None)
    assert post(api_c, org, c["id"], "revoke").json()["data"]["status"] == "revoked"


def test_health_endpoint(api_c: TestClient, org: OrgWithKey) -> None:
    c = create(api_c, org)
    r = api_c.get(f"/v1/connectors/{c['id']}/health", headers=auth(org.key))
    assert r.status_code == 200
    assert r.json()["data"] == {
        "connector_id": c["id"],
        "status": "draft",
        "last_health": None,
        "consecutive_health_failures": 0,
        "last_validated_at": None,
    }


# ---------------------------------------------------------------- leakage


def test_planted_credential_absent_from_all_responses_and_logs(
    api_c: TestClient,
    org: OrgWithKey,
    queue: FakeQueue,
    caplog: pytest.LogCaptureFixture,
    settings_for_db: Any,
) -> None:
    caplog.set_level(logging.DEBUG)
    bodies: list[str] = []
    c = create(api_c, org)
    authorise(api_c, org, c["project_id"])
    h = auth(org.key)
    for r in (
        api_c.get(f"/v1/connectors/{c['id']}", headers=h),
        api_c.get("/v1/connectors", headers=h),
        post(api_c, org, c["id"], "validate"),
        api_c.get(f"/v1/connectors/{c['id']}/health", headers=h),
        post(api_c, org, c["id"], "revoke"),
    ):
        bodies.append(r.text)
    stored = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT coalesce(response_body::text, '') FROM idempotency_keys",
    )
    audit = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT coalesce(details::text, '') FROM audit_events",
    )
    jobs = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT to_jsonb(j)::text FROM connector_jobs j WHERE organisation_id = :o",
        o=org.org_id,
    )
    assert_not_leaked(
        caplog,
        bodies,
        [s[0] for s in stored],
        [a[0] for a in audit],
        [j[0] for j in jobs],
        [s.model_dump_json() for s, _ in queue.jobs],
    )
