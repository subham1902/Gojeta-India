import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import redis
from fastapi.testclient import TestClient
from helpers import MintOrg, OrgWithKey, auth, owner_sql, system_ctx

from gojeta.api.deps import get_redis
from gojeta.common.errors import ApiError
from gojeta.control_plane.authorisations import service
from gojeta.control_plane.authorisations.service import AuthorisationCreate
from gojeta.control_plane.db import tenant_transaction

SCOPES = ["projects:read", "projects:write", "authorisations:read", "authorisations:write"]
SECOND = "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV"


@pytest.fixture
def api_r(api: TestClient, redis_client: redis.Redis) -> Iterator[TestClient]:
    api.app.dependency_overrides[get_redis] = lambda: redis_client  # type: ignore[attr-defined]
    yield api
    api.app.dependency_overrides.pop(get_redis, None)  # type: ignore[attr-defined]


def _body(project_id: str, **over: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    base: dict[str, Any] = {
        "project_id": project_id,
        "customer_signatory_name": "Asha Rao",
        "customer_signatory_email": "asha@example.com",
        "customer_signatory_title": "CISO",
        "signed_at": (now - timedelta(days=1)).isoformat(),
        "document_sha256": "a" * 64,
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(days=7)).isoformat(),
        "environment": "staging",
        "target_allowlist": [{"scheme": "https", "host": "API.Example.com", "path_prefix": "/v1"}],
        "allowed_categories": ["prompt_injection"],
        "max_requests_total": 1000,
        "rules_of_engagement": "No destructive testing.",
    }
    return base | over


def _project(api: TestClient, org: OrgWithKey) -> str:
    r = api.post(
        "/v1/projects",
        json={"name": "p", "engagement_type": "red_team"},
        headers=auth(org.key),
    )
    return str(r.json()["data"]["id"])


@pytest.fixture
def org(mint_org: MintOrg) -> OrgWithKey:
    return mint_org(scopes=SCOPES)


def _create(api: TestClient, org: OrgWithKey, **over: Any) -> dict[str, Any]:
    pid = over.pop("project_id", None) or _project(api, org)
    r = api.post("/v1/authorisations", json=_body(pid, **over), headers=auth(org.key))
    assert r.status_code == 201, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def test_create_get_list_authorisation(api_r: TestClient, org: OrgWithKey) -> None:
    a = _create(api_r, org)
    assert a["id"].startswith("ath_") and len(a["id"]) == 30
    assert a["status"] == "active" and a["organisation_id"] == org.org_id
    assert a["target_allowlist"] == [
        {"scheme": "https", "host": "api.example.com", "path_prefix": "/v1"}
    ]
    assert a["rate_limit_per_minute"] == 30 and a["max_concurrency"] == 2
    assert a["created_by"] == org.key_id and len(a["canonical_sha256"]) == 64
    h = auth(org.key)
    assert api_r.get(f"/v1/authorisations/{a['id']}", headers=h).json()["data"] == a
    b = _create(api_r, org, project_id=a["project_id"])
    listed = api_r.get("/v1/authorisations", headers=h).json()
    assert [x["id"] for x in listed["data"]] == [b["id"], a["id"]]
    page = api_r.get("/v1/authorisations", params={"limit": 1}, headers=h).json()
    assert [x["id"] for x in page["data"]] == [b["id"]] and page["meta"]["next_cursor"]
    nxt = api_r.get(
        "/v1/authorisations", params={"limit": 1, "cursor": page["meta"]["next_cursor"]}, headers=h
    ).json()
    assert [x["id"] for x in nxt["data"]] == [a["id"]]
    other = _project(api_r, org)
    assert (
        api_r.get("/v1/authorisations", params={"project_id": other}, headers=h).json()["data"]
        == []
    )
    only = api_r.get(
        "/v1/authorisations", params={"project_id": a["project_id"]}, headers=h
    ).json()["data"]
    assert len(only) == 2


def test_create_is_audited_and_idempotent(
    api_r: TestClient, bare_api: TestClient, org: OrgWithKey, settings_for_db: Any
) -> None:
    pid = _project(api_r, org)
    h = auth(org.key) | {"Idempotency-Key": "k-1"}
    body = _body(pid)
    r1 = bare_api.post("/v1/authorisations", json=body, headers=h)
    r2 = bare_api.post("/v1/authorisations", json=body, headers=h)
    assert r1.status_code == 201 and r2.status_code == 201
    assert r1.json()["data"]["id"] == r2.json()["data"]["id"]
    assert (
        bare_api.post("/v1/authorisations", json=_body(pid), headers=auth(org.key)).status_code
        == 400
    )
    rows = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT action FROM audit_events WHERE resource_id = :r",
        r=r1.json()["data"]["id"],
    )
    assert [r[0] for r in rows] == ["authorisation.created"]


def test_canonical_hash_is_stable(org: OrgWithKey, api_r: TestClient) -> None:
    pid = _project(api_r, org)
    raw = _body(pid)
    body = AuthorisationCreate(**raw)
    h1 = service.compute_canonical_sha256(org.org_id, "key_a", body)
    assert h1 == service.compute_canonical_sha256(org.org_id, "key_a", AuthorisationCreate(**raw))
    # field order in the request does not matter; creator, org or any field change does
    shuffled = AuthorisationCreate(**dict(reversed(list(raw.items()))))
    assert service.compute_canonical_sha256(org.org_id, "key_a", shuffled) == h1
    assert service.compute_canonical_sha256(org.org_id, "key_b", body) != h1
    assert service.compute_canonical_sha256("org_other", "key_a", body) != h1
    changed = AuthorisationCreate(**(raw | {"max_requests_total": 1001}))
    assert service.compute_canonical_sha256(org.org_id, "key_a", changed) != h1
    # the stored hash is the hash of what was submitted
    r = api_r.post("/v1/authorisations", json=raw, headers=auth(org.key))
    assert r.json()["data"]["canonical_sha256"] == service.compute_canonical_sha256(
        org.org_id, org.key_id, body
    )


def test_authorisation_is_immutable(
    api_r: TestClient, org: OrgWithKey, settings_for_db: Any
) -> None:
    a = _create(api_r, org)
    r = api_r.patch(
        f"/v1/authorisations/{a['id']}", json={"max_requests_total": 5}, headers=auth(org.key)
    )
    assert r.status_code == 405
    dsn = settings_for_db.app_url.replace("+psycopg", "")
    with psycopg.connect(dsn) as c:
        c.execute("SELECT set_config('app.org_id', %s, true)", (org.org_id,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute(
                "UPDATE authorisations SET valid_until = now() + interval '99 days' WHERE id = %s",
                (a["id"],),
            )
    with psycopg.connect(dsn) as c:
        c.execute("SELECT set_config('app.org_id', %s, true)", (org.org_id,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("DELETE FROM authorisations WHERE id = %s", (a["id"],))


def test_trigger_blocks_other_changes_even_for_owner(
    api_r: TestClient, org: OrgWithKey, settings_for_db: Any
) -> None:
    a = _create(api_r, org)
    with pytest.raises(Exception, match="immutable"):
        owner_sql(
            settings_for_db.owner_url,
            org.org_id,
            "UPDATE authorisations SET max_requests_total = 1 WHERE id = :i",
            i=a["id"],
        )


def test_revoke_sets_redis_and_audits(
    api_r: TestClient, org: OrgWithKey, redis_client: redis.Redis, settings_for_db: Any
) -> None:
    a = _create(api_r, org)
    r = api_r.post(
        f"/v1/authorisations/{a['id']}/revoke",
        json={"reason": "scope changed"},
        headers=auth(org.key),
    )
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert d["status"] == "revoked" and d["revoked_reason"] == "scope changed" and d["revoked_at"]
    assert redis_client.get(f"revoked:ath:{a['id']}") is not None
    assert 0 < redis_client.ttl(f"revoked:ath:{a['id']}") <= 25200
    assert api_r.get(f"/v1/authorisations/{a['id']}", headers=auth(org.key)).json()["data"] == d
    rows = owner_sql(
        settings_for_db.owner_url,
        org.org_id,
        "SELECT action FROM audit_events WHERE resource_id = :r ORDER BY occurred_at",
        r=a["id"],
    )
    assert [r[0] for r in rows] == ["authorisation.created", "authorisation.revoked"]


def test_revoke_twice_is_409(api_r: TestClient, org: OrgWithKey) -> None:
    a = _create(api_r, org)
    url = f"/v1/authorisations/{a['id']}/revoke"
    assert api_r.post(url, json={"reason": "x"}, headers=auth(org.key)).status_code == 200
    r = api_r.post(url, json={"reason": "y"}, headers=auth(org.key))
    assert r.status_code == 409 and r.json()["error"]["code"] == "INVALID_STATE_TRANSITION"
    got = api_r.get(f"/v1/authorisations/{a['id']}", headers=auth(org.key)).json()["data"]
    assert got["revoked_reason"] == "x"


def test_app_role_cannot_unrevoke(api_r: TestClient, org: OrgWithKey, settings_for_db: Any) -> None:
    a = _create(api_r, org)
    api_r.post(f"/v1/authorisations/{a['id']}/revoke", json={"reason": "x"}, headers=auth(org.key))
    dsn = settings_for_db.app_url.replace("+psycopg", "")
    for sql in (
        (
            "UPDATE authorisations SET status = 'active', revoked_at = NULL,"
            " revoked_reason = NULL WHERE id = %s"
        ),
        "UPDATE authorisations SET revoked_reason = 'edited' WHERE id = %s",
        "UPDATE authorisations SET status = 'expired' WHERE id = %s",
    ):
        with psycopg.connect(dsn) as c:
            c.execute("SELECT set_config('app.org_id', %s, true)", (org.org_id,))
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="immutable"):
                c.execute(sql, (a["id"],))  # type: ignore[arg-type]
    got = api_r.get(f"/v1/authorisations/{a['id']}", headers=auth(org.key)).json()["data"]
    assert got["status"] == "revoked" and got["revoked_reason"] == "x"


def test_concurrent_double_revoke_one_wins(
    api_r: TestClient, org: OrgWithKey, redis_client: redis.Redis
) -> None:
    a = _create(api_r, org)
    ctx = system_ctx(org.org_id)
    outcomes: list[str] = []
    barrier = threading.Barrier(2)

    def worker(reason: str) -> None:
        barrier.wait()
        try:
            with tenant_transaction(org.org_id) as conn:
                service.revoke_authorisation(conn, ctx, a["id"], reason, redis_client)
            outcomes.append("ok")
        except ApiError as e:
            outcomes.append(e.code.value)

    threads = [threading.Thread(target=worker, args=(r,)) for r in ("one", "two")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(outcomes) == ["INVALID_STATE_TRANSITION", "ok"]


def test_destructive_requires_second_approver(api_r: TestClient, org: OrgWithKey) -> None:
    pid = _project(api_r, org)
    h = auth(org.key)
    r = api_r.post("/v1/authorisations", json=_body(pid, destructive_allowed=True), headers=h)
    assert r.status_code == 422
    ok = api_r.post(
        "/v1/authorisations",
        json=_body(pid, destructive_allowed=True, second_approver_id=SECOND),
        headers=h,
    )
    assert ok.status_code == 201 and ok.json()["data"]["second_approver_id"] == SECOND


@pytest.mark.parametrize(
    "over",
    [
        {"second_approver_id": "not-a-user"},
        {"valid_until": "2000-01-01T00:00:00Z"},
        {"environment": "dev"},
        {"target_allowlist": []},
        {"target_allowlist": [{"scheme": "ftp", "host": "a.example.com", "path_prefix": "/"}]},
        {
            "target_allowlist": [
                {"scheme": "https", "host": "a.example.com:8443", "path_prefix": "/"}
            ]
        },
        {"target_allowlist": [{"scheme": "https", "host": "a.example.com", "path_prefix": "v1"}]},
        {"max_requests_total": 0},
        {"max_tokens_total": -1},
        {"rate_limit_per_minute": 0},
        {"max_concurrency": 0},
        {"max_cost_minor_units": 100},
        {"cost_currency": "USD"},
        {"max_cost_minor_units": 100, "cost_currency": "usd"},
        {"document_sha256": "xyz"},
        {"unknown_field": 1},
        {"status": "revoked"},
        {"allowed_windows": [{"start": "2026-01-02T00:00:00Z", "end": "2026-01-01T00:00:00Z"}]},
    ],
)
def test_create_validation(api_r: TestClient, org: OrgWithKey, over: dict[str, Any]) -> None:
    pid = _project(api_r, org)
    r = api_r.post("/v1/authorisations", json=_body(pid, **over), headers=auth(org.key))
    assert r.status_code == 422, r.text


def test_cost_and_windows_roundtrip(api_r: TestClient, org: OrgWithKey) -> None:
    now = datetime.now(UTC)
    win = {"start": now.isoformat(), "end": (now + timedelta(hours=2)).isoformat()}
    a = _create(
        api_r,
        org,
        max_cost_minor_units=5000,
        cost_currency="INR",
        allowed_windows=[win],
        max_tokens_total=10**10,
    )
    assert a["cost_currency"] == "INR" and a["max_cost_minor_units"] == 5000
    assert len(a["allowed_windows"]) == 1 and a["max_tokens_total"] == 10**10


def test_second_approver_must_differ_from_creator(org: OrgWithKey, api_r: TestClient) -> None:
    pid = _project(api_r, org)
    body = AuthorisationCreate(**_body(pid, destructive_allowed=True, second_approver_id=SECOND))
    ctx = system_ctx(org.org_id)
    ctx = type(ctx)(**{**ctx.__dict__, "actor_id": SECOND})
    with tenant_transaction(org.org_id) as conn, pytest.raises(ApiError) as e:
        service.create_authorisation(conn, ctx, body)
    assert e.value.status == 422


def test_scopes_are_enforced(api_r: TestClient, mint_org: MintOrg, org: OrgWithKey) -> None:
    pid = _project(api_r, org)
    ro = mint_org(scopes=["authorisations:read"])
    r = api_r.post("/v1/authorisations", json=_body(pid), headers=auth(ro.key))
    assert r.status_code == 403
    noscope = mint_org(scopes=["projects:read"])
    assert api_r.get("/v1/authorisations", headers=auth(noscope.key)).status_code == 403


def test_find_covering(api_r: TestClient, org: OrgWithKey) -> None:
    a = _create(api_r, org)
    ctx = system_ctx(org.org_id)
    now = datetime.now(UTC)
    with tenant_transaction(org.org_id) as conn:
        found = service.find_covering(
            conn, ctx, a["project_id"], "https://api.example.com/v1/x", now
        )
        assert found is not None and found.id == a["id"]
        assert (
            service.find_covering(conn, ctx, a["project_id"], "https://evil.test/v1", now) is None
        )
        assert (
            service.find_covering(
                conn, ctx, "prj_01ZZZZZZZZZZZZZZZZZZZZZZZZ", "https://api.example.com/v1/x", now
            )
            is None
        )
        far = now + timedelta(days=30)
        assert (
            service.find_covering(conn, ctx, a["project_id"], "https://api.example.com/v1/x", far)
            is None
        )
    api_r.post(f"/v1/authorisations/{a['id']}/revoke", json={"reason": "r"}, headers=auth(org.key))
    with tenant_transaction(org.org_id) as conn:
        assert (
            service.find_covering(conn, ctx, a["project_id"], "https://api.example.com/v1/x", now)
            is None
        )
