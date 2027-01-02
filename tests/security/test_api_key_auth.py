import logging
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import pytest
from conftest import Seeded
from fastapi import Depends
from fastapi.testclient import TestClient
from helpers import MintOrg, auth, system_ctx
from sqlalchemy import create_engine, text

from gojeta.api import deps
from gojeta.api.app import create_app
from gojeta.api.deps import Tx, get_context, require_scopes
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.control_plane.api_keys.keys import ALL_SCOPES
from gojeta.control_plane.api_keys.service import create_api_key, revoke_api_key
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction

URL = "/v1/organisations/current"
EXPECTED_401 = {
    "code": "AUTHENTICATION_REQUIRED",
    "message": "Authentication required.",
    "details": {},
}


def _owner_sql(settings_for_db: Any, org: str, sql: str, **params: Any) -> list[Any]:
    engine = create_engine(settings_for_db.owner_url)
    try:
        with engine.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": org})
            res = c.execute(text(sql), params)
            return list(res.all()) if res.returns_rows else []
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "header",
    [None, "", "Bearer", "Bearer ", "Basic abc", "Bearer gjk_test_short", "Bearer " + "x" * 60],
)
def test_malformed_auth_is_401(api: TestClient, header: str | None) -> None:
    r = api.get(URL, headers={} if header is None else {"Authorization": header})
    assert r.status_code == 401
    assert r.json()["error"] == EXPECTED_401
    assert r.headers["x-request-id"] == r.json()["meta"]["request_id"]


def test_valid_key_authenticates_and_returns_own_org(api: TestClient, seeded: Seeded) -> None:
    r = api.get(URL, headers=auth(seeded.key_a))
    assert r.status_code == 200
    data = r.json()["data"]
    assert data["id"] == seeded.org_a and data["kind"] == "customer"
    assert set(data) == {"id", "name", "slug", "kind", "created_at"}
    assert api.get(URL, headers=auth(seeded.key_b)).json()["data"]["id"] == seeded.org_b


def test_wrong_secret_same_prefix_is_401_like_unknown(api: TestClient, seeded: Seeded) -> None:
    forged = seeded.key_a[:16] + "A" * (len(seeded.key_a) - 16)
    r1 = api.get(URL, headers=auth(forged))
    r2 = api.get(URL, headers=auth("gjk_test_" + "B" * 43))
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["error"] == r2.json()["error"] == EXPECTED_401


def test_wrong_secret_is_audited_in_keys_org_only(
    api: TestClient, seeded: Seeded, settings_for_db: Any
) -> None:
    forged = seeded.key_a[:16] + "A" * (len(seeded.key_a) - 16)
    r = api.get(URL, headers={**auth(forged), "User-Agent": "sec-test"})
    rid = r.json()["meta"]["request_id"]
    rows = _owner_sql(
        settings_for_db,
        seeded.org_a,
        "SELECT actor_type, actor_id, outcome, resource_id, request_id, user_agent FROM audit_events"
        " WHERE action = 'api_key.auth_failed' AND request_id = :r",
        r=rid,
    )
    assert [tuple(x) for x in rows] == [
        ("api_key", seeded.key_a_id, "denied", seeded.key_a_id, rid, "sec-test")
    ]
    # unknown prefix writes no audit row anywhere
    r2 = api.get(URL, headers=auth("gjk_test_" + "B" * 43))
    for org in (seeded.org_a, seeded.org_b):
        assert not _owner_sql(
            settings_for_db,
            org,
            "SELECT 1 FROM audit_events WHERE request_id = :r",
            r=r2.json()["meta"]["request_id"],
        )


def test_revoked_and_expired_keys_are_401(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    revoked = mint_org()
    assert api.get(URL, headers=auth(revoked.key)).status_code == 200
    with tenant_transaction(revoked.org_id) as conn:
        revoke_api_key(conn, replace(system_ctx(revoked.org_id), scopes=ALL_SCOPES), revoked.key_id)
    r = api.get(URL, headers=auth(revoked.key))
    assert r.status_code == 401 and r.json()["error"] == EXPECTED_401

    expired = mint_org(expires_at=datetime.now(UTC) + timedelta(seconds=30))
    assert api.get(URL, headers=auth(expired.key)).status_code == 200
    _owner_sql(
        settings_for_db,
        expired.org_id,
        "UPDATE api_keys SET expires_at = now() - interval '1 second' WHERE id = :i",
        i=expired.key_id,
    )
    r = api.get(URL, headers=auth(expired.key))
    assert r.status_code == 401 and r.json()["error"] == EXPECTED_401


def test_missing_scope_is_403(settings_for_db: Any, mint_org: MintOrg) -> None:
    app = create_app()

    @app.post("/test-only/projects")
    def create(ctx: RequestContext = Depends(require_scopes("projects:write"))) -> dict[str, str]:  # noqa: B008
        return {"ok": ctx.organisation_id}

    client = TestClient(app)
    ro = mint_org(scopes=["projects:read"])
    r = client.post("/test-only/projects", headers=auth(ro.key))
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
    assert r.json()["error"]["details"] == {"required": ["projects:write"]}
    rw = mint_org(scopes=["projects:write"])
    assert client.post("/test-only/projects", headers=auth(rw.key)).json() == {"ok": rw.org_id}
    assert client.post("/test-only/projects").status_code == 401


def test_key_secret_never_logged(
    api: TestClient, seeded: Seeded, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    forged = seeded.key_a[:16] + "C" * (len(seeded.key_a) - 16)
    unknown = "gjk_test_" + "D" * 43
    for key in (seeded.key_a, forged, unknown):
        api.get(URL, headers=auth(key))
    for key in (seeded.key_a, forged, unknown):
        assert key not in caplog.text
        assert key[16:] not in caplog.text


def test_last_used_at_throttled_to_once_per_minute(
    api: TestClient, seeded: Seeded, settings_for_db: Any
) -> None:
    sql = "SELECT last_used_at FROM api_keys WHERE id = :i"
    assert _owner_sql(settings_for_db, seeded.org_a, sql, i=seeded.key_a_id)[0][0] is None
    api.get(URL, headers=auth(seeded.key_a))
    first = _owner_sql(settings_for_db, seeded.org_a, sql, i=seeded.key_a_id)[0][0]
    assert first is not None
    api.get(URL, headers=auth(seeded.key_a))
    assert _owner_sql(settings_for_db, seeded.org_a, sql, i=seeded.key_a_id)[0][0] == first
    _owner_sql(
        settings_for_db,
        seeded.org_a,
        "UPDATE api_keys SET last_used_at = now() - interval '61 seconds' WHERE id = :i",
        i=seeded.key_a_id,
    )
    api.get(URL, headers=auth(seeded.key_a))
    assert _owner_sql(settings_for_db, seeded.org_a, sql, i=seeded.key_a_id)[0][0] > first


def _tx_app(settings_for_db: Any, monkeypatch: pytest.MonkeyPatch, fail_commit: bool = False):  # type: ignore[no-untyped-def]
    app = create_app()

    @app.post("/test-only/mark/{mode}")
    def mark(
        mode: str, conn: Tx, ctx: Annotated[RequestContext, Depends(get_context)]
    ) -> dict[str, str]:
        conn.execute(text("UPDATE organisations SET name = :n"), {"n": f"mark-{mode}"})
        if mode == "conflict":
            raise ApiError(ErrorCode.CONFLICT, "boom")
        if mode == "crash":
            raise RuntimeError("boom")
        return {"ok": mode}

    if fail_commit:
        real = deps.tenant_transaction

        @contextmanager
        def failing(org_id: str, **kw: Any) -> Iterator[Any]:
            with real(org_id, **kw) as conn:
                yield conn
                raise RuntimeError("commit failed")  # simulates a failure at the commit step

        monkeypatch.setattr(deps, "tenant_transaction", failing)
    return TestClient(app, raise_server_exceptions=False)


def _name(settings_for_db: Any, org: Any) -> str:
    # The owner can read every organisation (identity lookup policy, 0011): filter by id.
    rows = _owner_sql(settings_for_db, org.org_id, "SELECT name, id FROM organisations")
    return str(next(r[0] for r in rows if r[1] == org.org_id))


def test_get_tx_commits_on_success(
    settings_for_db: Any, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = mint_org()
    client = _tx_app(settings_for_db, monkeypatch)
    assert client.post("/test-only/mark/ok", headers=auth(org.key)).status_code == 200
    assert _name(settings_for_db, org) == "mark-ok"


def test_failed_commit_returns_500_not_200(
    settings_for_db: Any, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = mint_org()
    client = _tx_app(settings_for_db, monkeypatch, fail_commit=True)
    r = client.post("/test-only/mark/ok", headers=auth(org.key))
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL_ERROR"
    assert _name(settings_for_db, org) == "n"


def test_api_error_rolls_back_and_returns_409(
    settings_for_db: Any, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = mint_org()
    client = _tx_app(settings_for_db, monkeypatch)
    r = client.post("/test-only/mark/conflict", headers=auth(org.key))
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    assert _name(settings_for_db, org) == "n"


def test_unexpected_error_rolls_back_and_returns_500(
    settings_for_db: Any, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = mint_org()
    client = _tx_app(settings_for_db, monkeypatch)
    r = client.post("/test-only/mark/crash", headers=auth(org.key))
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL_ERROR"
    assert _name(settings_for_db, org) == "n"


def test_touch_does_not_hold_row_lock_during_request(
    settings_for_db: Any, mint_org: MintOrg
) -> None:
    app = create_app()
    org = mint_org()
    inside, release = threading.Event(), threading.Event()

    @app.get("/test-only/slow")
    def slow(conn: Tx) -> dict[str, str]:
        inside.set()
        release.wait(10)
        return {"ok": "1"}

    client = TestClient(app)
    result: dict[str, int] = {}
    t = threading.Thread(
        target=lambda: result.update(
            s=client.get("/test-only/slow", headers=auth(org.key)).status_code
        )
    )
    t.start()
    try:
        assert inside.wait(10)
        engine = create_engine(settings_for_db.owner_url)
        with engine.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": org.org_id})
            c.execute(text("SET LOCAL lock_timeout = '1s'"))
            got = c.execute(
                text("SELECT id FROM api_keys WHERE id = :i FOR UPDATE NOWAIT"), {"i": org.key_id}
            ).all()
            assert len(got) == 1
        engine.dispose()
    finally:
        release.set()
        t.join(10)
    assert result["s"] == 200


def test_unknown_scope_rejected(mint_org: MintOrg) -> None:
    org = mint_org()
    with pytest.raises(ApiError) as e, tenant_transaction(org.org_id) as conn:
        create_api_key(
            conn, system_ctx(org.org_id), name="x", scopes=["nope:read"], grantor_scopes=ALL_SCOPES
        )
    assert e.value.code == "VALIDATION_FAILED"


def test_killswitch_only_for_gojeta_orgs(mint_org: MintOrg) -> None:
    cust, gj = mint_org("customer"), mint_org("gojeta")
    with pytest.raises(ApiError) as e, tenant_transaction(cust.org_id) as conn:
        create_api_key(
            conn,
            system_ctx(cust.org_id),
            name="x",
            scopes=["admin:killswitch"],
            grantor_scopes=ALL_SCOPES,
        )
    assert e.value.code == "VALIDATION_FAILED"
    with tenant_transaction(gj.org_id) as conn:
        out, _ = create_api_key(
            conn,
            system_ctx(gj.org_id),
            name="x",
            scopes=["admin:killswitch"],
            grantor_scopes=ALL_SCOPES,
        )
    assert out.scopes == ["admin:killswitch"]
