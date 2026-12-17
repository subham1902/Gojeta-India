import json
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql

from gojeta.api.app import create_app
from gojeta.cli import run_cli
from gojeta.control_plane.idempotency.service import request_hash
from gojeta.control_plane.projects import service as projects_service

RW = ["projects:read", "projects:write"]
BODY = {"name": "Acme red team", "engagement_type": "red_team"}


def _post(client: TestClient, key: str, body: dict[str, Any], idem: str | None) -> Any:
    headers = auth(key)
    if idem is not None:
        headers["Idempotency-Key"] = idem
    return client.post("/v1/projects", json=body, headers=headers)


def _count(db: Any, org: str, name: str | None = None) -> int:
    if name is None:
        return int(owner_sql(db.owner_url, org, "SELECT count(*) FROM projects")[0][0])
    rows = owner_sql(db.owner_url, org, "SELECT count(*) FROM projects WHERE name = :n", n=name)
    return int(rows[0][0])


def test_same_key_same_body_replays(
    bare_api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=RW)
    first = _post(bare_api, o.key, BODY, "key-replay-1")
    second = _post(bare_api, o.key, BODY, "key-replay-1")
    assert first.status_code == 201 and second.status_code == 201
    assert second.json()["data"] == first.json()["data"]
    assert second.json()["meta"]["request_id"] == second.headers["X-Request-Id"]
    assert second.json()["meta"]["request_id"] != first.json()["meta"]["request_id"]
    assert second.headers["Idempotent-Replayed"] == "true"
    assert "Idempotent-Replayed" not in first.headers
    assert _count(settings_for_db, o.org_id) == 1


def test_same_key_different_body_is_409_reused(bare_api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    assert _post(bare_api, o.key, BODY, "key-reuse-1").status_code == 201
    r = _post(bare_api, o.key, {**BODY, "name": "Other"}, "key-reuse-1")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"


def test_missing_or_empty_header_is_400(bare_api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    for idem in (None, ""):
        r = _post(bare_api, o.key, BODY, idem)
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "BAD_REQUEST"
        assert r.json()["error"]["details"] == {"header": "Idempotency-Key"}


def test_key_longer_than_128_is_422(bare_api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    assert _post(bare_api, o.key, BODY, "k" * 129).status_code == 422
    assert _post(bare_api, o.key, BODY, "k" * 128).status_code == 201


def test_keys_are_scoped_per_org(
    bare_api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    a, b = mint_org(scopes=RW), mint_org(scopes=RW)
    ra = _post(bare_api, a.key, BODY, "shared-key-1")
    rb = _post(bare_api, b.key, BODY, "shared-key-1")
    assert ra.status_code == rb.status_code == 201
    assert ra.json()["data"]["id"] != rb.json()["data"]["id"]
    assert _count(settings_for_db, a.org_id) == 1 and _count(settings_for_db, b.org_id) == 1


def test_failed_handler_releases_key(bare_api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    bad = {**BODY, "starts_on": "2026-05-01", "ends_on": "2026-04-01"}
    first = _post(bare_api, o.key, bad, "key-fail-1")
    assert first.status_code >= 400
    # The same key is usable again with a different (valid) body: placeholder was deleted.
    assert _post(bare_api, o.key, BODY, "key-fail-1").status_code == 201


def test_concurrent_same_idempotency_key_creates_one(
    mint_org: MintOrg, settings_for_db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    o = mint_org(scopes=RW)
    real: Callable[..., Any] = projects_service.create_project

    def slow(*args: Any, **kwargs: Any) -> Any:
        time.sleep(0.2)
        return real(*args, **kwargs)

    monkeypatch.setattr(projects_service, "create_project", slow)
    app = create_app()
    barrier = threading.Barrier(2, timeout=10)
    results: list[Any] = []

    def worker() -> None:
        with TestClient(app) as client:
            barrier.wait()
            results.append(_post(client, o.key, {**BODY, "name": "Racy"}, "key-race-1"))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(results) == 2
    statuses = sorted(r.status_code for r in results)
    assert statuses in ([201, 201], [201, 409])
    for r in results:
        if r.status_code == 409:
            assert r.json()["error"]["code"] == "CONFLICT"
    assert _count(settings_for_db, o.org_id, "Racy") == 1


def _backdate(db: Any, org: str, key: str, interval: str, null_response: bool = False) -> None:
    extra = ", response_status = NULL, response_body = NULL" if null_response else ""
    owner_sql(
        db.owner_url,
        org,
        f"UPDATE idempotency_keys SET created_at = now() - interval '{interval}'{extra} "
        "WHERE key = :k",
        k=key,
    )


def test_expired_row_is_taken_over(
    bare_api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=RW)
    first = _post(bare_api, o.key, BODY, "key-old-1")
    _backdate(settings_for_db, o.org_id, "key-old-1", "25 hours")
    again = _post(bare_api, o.key, BODY, "key-old-1")
    assert again.status_code == 201
    assert "Idempotent-Replayed" not in again.headers  # executed afresh, not replayed
    assert again.json()["data"]["id"] != first.json()["data"]["id"]
    assert _count(settings_for_db, o.org_id) == 2


def test_stale_in_progress_row_is_taken_over(
    bare_api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=RW)
    owner_sql(
        settings_for_db.owner_url,
        o.org_id,
        "INSERT INTO idempotency_keys (organisation_id, key, request_hash) VALUES (:o, :k, 'x')",
        o=o.org_id,
        k="key-stuck-1",
    )
    # Fresh placeholder with a different hash: the key is already tied to another request.
    r = _post(bare_api, o.key, BODY, "key-stuck-1")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"
    # Once stale (crashed worker), it is taken over regardless of the stored hash.
    _backdate(settings_for_db, o.org_id, "key-stuck-1", "6 minutes", null_response=True)
    again = _post(bare_api, o.key, BODY, "key-stuck-1")
    assert again.status_code == 201
    assert _count(settings_for_db, o.org_id) == 1


def test_in_progress_same_request_is_409_conflict(
    bare_api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=RW)
    digest = request_hash("POST", "/v1/projects", json.dumps(BODY, separators=(",", ":")).encode())
    owner_sql(
        settings_for_db.owner_url,
        o.org_id,
        "INSERT INTO idempotency_keys (organisation_id, key, request_hash) VALUES (:o, :k, :h)",
        o=o.org_id,
        k="key-inflight-1",
        h=digest,
    )
    r = _post(bare_api, o.key, BODY, "key-inflight-1")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "CONFLICT"
    assert _count(settings_for_db, o.org_id) == 0


def test_complete_after_claim_was_taken_over_conflicts_and_rolls_back(
    mint_org: MintOrg, settings_for_db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the claim changed hands before complete(), the business write must not commit."""
    o = mint_org(scopes=RW)
    real: Callable[..., Any] = projects_service.create_project

    def steal_then_create(*args: Any, **kwargs: Any) -> Any:
        owner_sql(
            settings_for_db.owner_url,
            o.org_id,
            "UPDATE idempotency_keys SET request_hash = 'other' WHERE key = :k",
            k="key-stolen-1",
        )
        return real(*args, **kwargs)

    monkeypatch.setattr(projects_service, "create_project", steal_then_create)
    with TestClient(create_app()) as client:
        r = _post(client, o.key, BODY, "key-stolen-1")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "CONFLICT"
    assert _count(settings_for_db, o.org_id) == 0


def test_purge_idempotency_removes_only_expired(
    settings_for_db: Any, mint_org: MintOrg, capsys: pytest.CaptureFixture[str]
) -> None:
    o = mint_org(scopes=RW)
    for k in ("purge-old", "purge-new"):
        owner_sql(
            settings_for_db.owner_url,
            o.org_id,
            "INSERT INTO idempotency_keys (organisation_id, key, request_hash, response_status)"
            " VALUES (:o, :k, 'h', 201)",
            o=o.org_id,
            k=k,
        )
    _backdate(settings_for_db, o.org_id, "purge-old", "25 hours")
    assert run_cli(["purge-idempotency"]) == 0
    assert int(capsys.readouterr().out.strip().split()[-1]) >= 1
    left = owner_sql(settings_for_db.owner_url, o.org_id, "SELECT key FROM idempotency_keys")
    assert [r[0] for r in left] == ["purge-new"]


def test_single_connection_pool_does_not_deadlock(
    mint_org: MintOrg, settings_for_db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The claim must not hold a second pooled connection while Tx holds one (R15)."""
    from sqlalchemy import create_engine

    from gojeta.control_plane import db

    o = mint_org(scopes=RW)
    tiny = create_engine(settings_for_db.app_url, pool_size=1, max_overflow=0, pool_timeout=2)
    monkeypatch.setattr(db, "app_engine", lambda: tiny)
    try:
        with TestClient(create_app()) as client:
            first = _post(client, o.key, BODY, "key-pool-1")
            again = _post(client, o.key, BODY, "key-pool-1")
    finally:
        tiny.dispose()
    assert first.status_code == 201
    assert again.status_code == 201 and again.headers["Idempotent-Replayed"] == "true"
    assert again.json()["data"] == first.json()["data"]
