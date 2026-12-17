import json
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import create_engine, text

from gojeta.common.ids import new_id
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction


@pytest.fixture
def fresh_org(settings_for_db: Any) -> Iterator[str]:
    """A new org; audit rows are append-only so it is never cleaned up (DB is dropped)."""
    org = new_id("org")
    engine = create_engine(settings_for_db.owner_url)
    with engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": org})
        c.execute(
            text("INSERT INTO organisations (id, name, slug) VALUES (:id, 'n', :s)"),
            {"id": org, "s": f"s-{org.lower()}"},
        )
    engine.dispose()
    yield org


def _ctx(org: str) -> RequestContext:
    return RequestContext(
        organisation_id=org,
        actor_type="api_key",
        actor_id="key_X",
        scopes=frozenset({"projects:write"}),
        request_id="req_abc",
        ip="203.0.113.7",
        user_agent="pytest",
    )


def _row(conn: Any, audit_id: str) -> Any:
    return conn.execute(
        text(
            "SELECT organisation_id, actor_type, actor_id, action, resource_type, resource_id,"
            " request_id, host(ip) AS ip, user_agent, outcome, details"
            " FROM audit_events WHERE id = :i"
        ),
        {"i": audit_id},
    ).one()


def test_record_audit_inserts_visible_row(fresh_org: str) -> None:
    ctx = _ctx(fresh_org)
    with tenant_transaction(fresh_org) as conn:
        aid = record_audit(
            conn, ctx, action="project.create", resource_type="project", resource_id="prj_1"
        )
        assert aid.startswith("aud_") and len(aid) == 30
        r = _row(conn, aid)
    assert (r.organisation_id, r.actor_type, r.actor_id) == (fresh_org, "api_key", "key_X")
    assert (r.action, r.resource_type, r.resource_id) == ("project.create", "project", "prj_1")
    assert (r.request_id, r.ip, r.user_agent, r.outcome) == (
        "req_abc",
        "203.0.113.7",
        "pytest",
        "success",
    )
    assert r.details == {}


def test_record_audit_does_not_commit(fresh_org: str) -> None:
    ctx = _ctx(fresh_org)
    with pytest.raises(RuntimeError), tenant_transaction(fresh_org) as conn:
        aid = record_audit(conn, ctx, action="a.b", resource_type="t", resource_id="x")
        raise RuntimeError(aid)
    with tenant_transaction(fresh_org) as conn:
        n = conn.execute(
            text("SELECT count(*) FROM audit_events WHERE resource_id = 'x'")
        ).scalar_one()
    assert n == 0


@pytest.mark.parametrize(
    "bad", ["", "project", "Project.create", "a.b.c", "a.b\n", "a-b.c", "a1.b"]
)
def test_invalid_action_raises(fresh_org: str, bad: str) -> None:
    with tenant_transaction(fresh_org) as conn, pytest.raises(ValueError):
        record_audit(conn, _ctx(fresh_org), action=bad, resource_type="t", resource_id="x")


def test_invalid_action_message_is_truncated(fresh_org: str) -> None:
    big = "x" * 10_000
    with tenant_transaction(fresh_org) as conn, pytest.raises(ValueError) as ei:
        record_audit(conn, _ctx(fresh_org), action=big, resource_type="t", resource_id="x")
    assert len(str(ei.value)) < 200


def test_details_redacted_and_input_not_mutated(fresh_org: str) -> None:
    details = {
        "secret": "s1",
        "Password": "p1",
        "API_KEY": "k1",
        "token": "t1",
        "client_secret": "c1",
        "access_token": "a1",
        "db_password": "d1",
        "safe": "ok",
        "tokens_used": 5,
        "nested": {"inner": {"token": "t2", "keep": 1}},
        "items": [{"password": "p2", "n": 1}, [{"secret": "s2"}], "plain"],
    }
    snapshot = json.loads(json.dumps(details))
    with tenant_transaction(fresh_org) as conn:
        aid = record_audit(
            conn,
            _ctx(fresh_org),
            action="api_key.created",
            resource_type="api_key",
            resource_id="key_1",
            outcome="denied",
            details=details,
        )
        r = _row(conn, aid)
    assert details == snapshot
    assert r.outcome == "denied"
    R = "[REDACTED]"
    assert r.details == {
        "secret": R,
        "Password": R,
        "API_KEY": R,
        "token": R,
        "client_secret": R,
        "access_token": R,
        "db_password": R,
        "safe": "ok",
        "tokens_used": 5,
        "nested": {"inner": {"token": R, "keep": 1}},
        "items": [{"password": R, "n": 1}, [{"secret": R}], "plain"],
    }


def test_none_resource_id_and_optional_ctx_fields(fresh_org: str) -> None:
    ctx = RequestContext(fresh_org, "system", "sys", frozenset(), "req_1", None, None)
    with tenant_transaction(fresh_org) as conn:
        aid = record_audit(
            conn, ctx, action="org.read", resource_type="organisation", resource_id=None
        )
        r = _row(conn, aid)
    assert r.ip is None and r.user_agent is None and r.resource_id == ""
