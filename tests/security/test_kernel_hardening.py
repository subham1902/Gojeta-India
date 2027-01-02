"""Final-review hardening: privilege limits, revoke lock-out guard, audit gaps (R21-R23)."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from gojeta.control_plane.api_keys.service import revoke_api_key
from gojeta.control_plane.db import tenant_transaction

FULL = ["api_keys:admin", "audit:read", "projects:read", "projects:write"]


def test_app_role_cannot_rewrite_org_kind(mint_org: MintOrg) -> None:
    o = mint_org()
    with pytest.raises(DBAPIError, match="permission denied"), tenant_transaction(o.org_id) as conn:
        conn.execute(text("UPDATE organisations SET kind = 'gojeta'"))
    with pytest.raises(DBAPIError, match="permission denied"), tenant_transaction(o.org_id) as conn:
        conn.execute(text("DELETE FROM organisations"))
    with tenant_transaction(o.org_id) as conn:
        conn.execute(text("UPDATE organisations SET name = 'renamed'"))
        assert conn.execute(text("SELECT kind FROM organisations")).scalar_one() == "customer"


def test_app_role_cannot_read_alembic_version(mint_org: MintOrg) -> None:
    o = mint_org()
    with pytest.raises(DBAPIError, match="permission denied"), tenant_transaction(o.org_id) as conn:
        conn.execute(text("SELECT * FROM alembic_version"))


def test_low_scope_admin_key_cannot_revoke_more_privileged_key(
    api: TestClient, mint_org: MintOrg
) -> None:
    o = mint_org(scopes=FULL)
    low = api.post(
        "/v1/api-keys",
        json={"name": "low", "scopes": ["api_keys:admin"]},
        headers=auth(o.key),
    ).json()["data"]
    r = api.post(f"/v1/api-keys/{o.key_id}/revoke", headers=auth(low["api_key"]))
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
    assert api.get("/v1/projects", headers=auth(o.key)).status_code == 200
    # the reverse direction (target scopes subset of caller's) still works
    assert api.post(f"/v1/api-keys/{low['id']}/revoke", headers=auth(o.key)).status_code == 200


def test_revoke_check_order(api: TestClient, mint_org: MintOrg) -> None:
    o, other = mint_org(scopes=FULL), mint_org(scopes=FULL)
    h = auth(o.key)
    assert api.post(f"/v1/api-keys/{other.key_id}/revoke", headers=h).status_code == 404
    assert api.post(f"/v1/api-keys/{o.key_id}/revoke", headers=h).status_code == 409
    low = api.post(
        "/v1/api-keys", json={"name": "l", "scopes": ["api_keys:admin"]}, headers=h
    ).json()["data"]
    # already-revoked wins over the subset rule
    assert api.post(f"/v1/api-keys/{low['id']}/revoke", headers=h).status_code == 200
    r = api.post(f"/v1/api-keys/{low['id']}/revoke", headers=h)
    assert r.status_code == 409 and r.json()["error"]["code"] == "INVALID_STATE_TRANSITION"


def _audit(db: Any, org: str, rid: str, action: str) -> list[Any]:
    return owner_sql(
        db.owner_url,
        org,
        "SELECT outcome, resource_type, resource_id, details, actor_id FROM audit_events"
        " WHERE action = :a AND request_id = :r",
        a=action,
        r=rid,
    )


def test_revoked_key_is_audited(api: TestClient, mint_org: MintOrg, settings_for_db: Any) -> None:
    o = mint_org(scopes=FULL)
    with tenant_transaction(o.org_id) as conn:
        conn.execute(text("UPDATE api_keys SET revoked_at = now() WHERE id = :i"), {"i": o.key_id})
    r = api.get("/v1/projects", headers=auth(o.key))
    assert r.status_code == 401
    assert r.json()["error"]["message"] == "Authentication required."
    rows = _audit(settings_for_db, o.org_id, r.json()["meta"]["request_id"], "api_key.auth_failed")
    assert [tuple(x) for x in rows] == [
        ("denied", "api_key", o.key_id, {"reason": "revoked"}, o.key_id)
    ]


def test_expired_key_is_audited(api: TestClient, mint_org: MintOrg, settings_for_db: Any) -> None:
    o = mint_org(scopes=FULL, expires_at=datetime.now(UTC) + timedelta(days=1))
    owner_sql(
        settings_for_db.owner_url,
        o.org_id,
        "UPDATE api_keys SET expires_at = now() - interval '1 minute' WHERE id = :i",
        i=o.key_id,
    )
    r = api.get("/v1/projects", headers=auth(o.key))
    assert r.status_code == 401
    rows = _audit(settings_for_db, o.org_id, r.json()["meta"]["request_id"], "api_key.auth_failed")
    assert [tuple(x[:4]) for x in rows] == [("denied", "api_key", o.key_id, {"reason": "expired"})]


def test_insufficient_scope_is_audited(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=["projects:read"])
    r = api.post(
        "/v1/projects",
        json={"name": "x", "engagement_type": "red_team"},
        headers={**auth(o.key), "Idempotency-Key": "k-denied-1"},
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
    assert r.json()["error"]["details"] == {"required": ["projects:write"]}
    rows = _audit(settings_for_db, o.org_id, r.json()["meta"]["request_id"], "authz.denied")
    assert [tuple(x) for x in rows] == [
        (
            "denied",
            "api",
            "/v1/projects",
            {"required_scopes": ["projects:write"]},
            o.key_id,
        )
    ]
    assert o.key not in str(rows)


def test_revoke_api_key_service_subset_rule(mint_org: MintOrg) -> None:
    """Service-level guard does not depend on the route layer."""
    from helpers import system_ctx

    from gojeta.common.errors import ApiError, ErrorCode

    o = mint_org(scopes=FULL)
    ctx = system_ctx(o.org_id)  # actor_id "test", scopes empty: cannot cover the target
    with pytest.raises(ApiError) as e, tenant_transaction(o.org_id) as conn:
        revoke_api_key(conn, ctx, o.key_id)
    assert e.value.code is ErrorCode.INSUFFICIENT_SCOPE


def test_app_role_cannot_write_the_test_library(settings_for_db: Any) -> None:
    """M6: library rows are written by the owner (sync-library) only."""
    import sqlalchemy as sa

    engine = sa.create_engine(settings_for_db.app_url)
    try:
        for stmt in (
            (
                "INSERT INTO test_profiles (id, key, version, title, test_case_refs, sha256)"
                " VALUES ('tp_x', 'evil', '9.9.9', 't', '[]', 'x')"
            ),
            "UPDATE test_cases SET title = 'x'",
            "DELETE FROM test_profiles",
        ):
            with engine.connect() as c, pytest.raises(sa.exc.ProgrammingError):
                c.execute(sa.text(stmt))
    finally:
        engine.dispose()


def test_app_role_cannot_rewrite_evidence_or_history(settings_for_db: Any) -> None:
    """M7: evidence metadata and finding status history are append-only for the app role."""
    import sqlalchemy as sa

    engine = sa.create_engine(settings_for_db.app_url)
    try:
        for stmt in (
            "UPDATE evidence_artifacts SET sha256 = repeat('0', 64)",
            "DELETE FROM evidence_artifacts",
            "UPDATE finding_status_history SET rationale = 'x'",
            "DELETE FROM finding_status_history",
            "DELETE FROM findings",
            "DELETE FROM reports",
            "UPDATE authorisations SET document_sha256 = 'x'",
        ):
            with engine.connect() as c, pytest.raises(sa.exc.ProgrammingError):
                c.execute(sa.text(stmt))
    finally:
        engine.dispose()
