from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql

ADMIN = ["api_keys:admin", "audit:read", "projects:read", "projects:write"]
FUTURE = (datetime.now(UTC) + timedelta(days=30)).isoformat()


def _create(api: TestClient, key: str, **over: Any) -> Any:
    body = {"name": "ci", "scopes": ["projects:read"], **over}
    return api.post("/v1/api-keys", json=body, headers=auth(key))


def test_create_key_works_immediately_then_401_after_revoke(
    api: TestClient, mint_org: MintOrg
) -> None:
    o = mint_org(scopes=ADMIN)
    r = _create(api, o.key, expires_at=FUTURE)
    assert r.status_code == 201
    d = r.json()["data"]
    assert set(d) == {"id", "name", "prefix", "scopes", "expires_at", "created_at", "api_key"}
    assert d["id"].startswith("key_") and d["api_key"].startswith("gjk_")
    assert d["api_key"].startswith(d["prefix"]) and len(d["prefix"]) == 16
    assert api.get("/v1/projects", headers=auth(d["api_key"])).status_code == 200

    rv = api.post(f"/v1/api-keys/{d['id']}/revoke", headers=auth(o.key))
    assert rv.status_code == 200
    item = rv.json()["data"]
    assert item["id"] == d["id"] and item["revoked_at"] is not None
    assert api.get("/v1/projects", headers=auth(d["api_key"])).status_code == 401


def test_list_never_exposes_secrets(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=ADMIN)
    created = _create(api, o.key).json()["data"]
    r = api.get("/v1/api-keys", headers=auth(o.key))
    assert r.status_code == 200
    text = r.text
    assert "secret_hash" not in text and '"api_key"' not in text
    assert "gjk_" not in text.replace(created["prefix"], "").replace(o.key[:16], "")
    assert created["api_key"] not in text and o.key not in text
    items = r.json()["data"]
    assert {i["id"] for i in items} == {o.key_id, created["id"]}
    assert set(items[0]) == {
        "id", "name", "prefix", "scopes", "expires_at", "last_used_at", "revoked_at", "created_at",
    }  # fmt: skip
    assert r.json()["meta"]["next_cursor"] is None


def test_scope_subset_enforced(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=["api_keys:admin", "projects:read"])
    r = _create(api, o.key, scopes=["projects:read", "projects:write"])
    assert r.status_code == 403 and r.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
    assert _create(api, o.key, scopes=["projects:read"]).status_code == 201
    # unknown scope is a 422, checked before the subset rule
    u = _create(api, o.key, scopes=["nope:nope"])
    assert u.status_code == 422 and u.json()["error"]["code"] == "VALIDATION_FAILED"


def test_endpoints_require_scopes(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=["projects:read"])
    assert api.get("/v1/api-keys", headers=auth(o.key)).status_code == 403
    assert _create(api, o.key).status_code == 403
    assert api.post(f"/v1/api-keys/{o.key_id}/revoke", headers=auth(o.key)).status_code == 403
    assert api.get("/v1/audit-events", headers=auth(o.key)).status_code == 403


def test_revoke_twice_is_409_invalid_state(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=ADMIN)
    k = _create(api, o.key).json()["data"]["id"]
    assert api.post(f"/v1/api-keys/{k}/revoke", headers=auth(o.key)).status_code == 200
    r = api.post(f"/v1/api-keys/{k}/revoke", headers=auth(o.key))
    assert r.status_code == 409 and r.json()["error"]["code"] == "INVALID_STATE_TRANSITION"


def test_self_revoke_is_409_conflict(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=ADMIN)
    r = api.post(f"/v1/api-keys/{o.key_id}/revoke", headers=auth(o.key))
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    assert api.get("/v1/api-keys", headers=auth(o.key)).status_code == 200  # still usable


def test_revoke_other_orgs_or_unknown_key_is_404(api: TestClient, mint_org: MintOrg) -> None:
    a, b = mint_org(scopes=ADMIN), mint_org(scopes=ADMIN)
    for key_id in (b.key_id, "key_00000000000000000000000000"):
        r = api.post(f"/v1/api-keys/{key_id}/revoke", headers=auth(a.key))
        assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"
    assert api.get("/v1/projects", headers=auth(b.key)).status_code == 200  # untouched
    ids = {i["id"] for i in api.get("/v1/api-keys", headers=auth(a.key)).json()["data"]}
    assert b.key_id not in ids


def test_expires_at_validation(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=ADMIN)
    past = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    naive = (datetime.now(UTC) + timedelta(days=1)).replace(tzinfo=None).isoformat()
    for bad in (past, naive):
        r = _create(api, o.key, expires_at=bad)
        assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_FAILED"


def test_name_validation(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=ADMIN)
    for bad in ("", "x" * 201, "a\u0000b"):
        assert _create(api, o.key, name=bad).status_code == 422


def test_idempotent_replay_hides_key_everywhere(
    bare_api: TestClient, settings_for_db: Any, mint_org: MintOrg
) -> None:
    o = mint_org(scopes=ADMIN)
    h = {**auth(o.key), "Idempotency-Key": "ak-replay-1"}
    body = {"name": "ci", "scopes": ["projects:read"]}
    first = bare_api.post("/v1/api-keys", json=body, headers=h)
    assert first.status_code == 201 and first.json()["data"]["api_key"].startswith("gjk_")
    again = bare_api.post("/v1/api-keys", json=body, headers=h)
    assert again.status_code == 201
    assert again.headers["Idempotent-Replayed"] == "true"
    d = again.json()["data"]
    assert d["api_key"] is None and d["id"] == first.json()["data"]["id"]
    assert "gjk_" not in again.text.replace(d["prefix"], "")
    rows = owner_sql(
        settings_for_db.owner_url, o.org_id, "SELECT response_body::text FROM idempotency_keys"
    )
    assert rows and all(first.json()["data"]["api_key"] not in r[0] for r in rows)
    assert all("gjk_" not in r[0].replace(d["prefix"], "") for r in rows)
    n = owner_sql(
        settings_for_db.owner_url,
        o.org_id,
        "SELECT count(*) FROM api_keys WHERE organisation_id = :o",
        o=o.org_id,
    )[0][0]
    assert n == 2  # minted key + one created
    diff = bare_api.post("/v1/api-keys", json={**body, "name": "other"}, headers=h)
    assert diff.status_code == 409 and diff.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"


def test_create_requires_idempotency_key(bare_api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=ADMIN)
    r = bare_api.post(
        "/v1/api-keys", json={"name": "x", "scopes": ["projects:read"]}, headers=auth(o.key)
    )
    assert r.status_code == 400
