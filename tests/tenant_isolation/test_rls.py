from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from tenant_seed import Seeded

from gojeta.common.ids import new_id
from gojeta.control_plane.db import app_engine, tenant_transaction

_AUDIT = (
    "INSERT INTO audit_events (id, organisation_id, actor_type, actor_id, action, resource_type, "
    "resource_id, request_id, outcome) VALUES (:id, :org, 'system', 'sys', 'x.create', 'project', "
    "'prj_1', 'req_1', 'success')"
)


def test_no_context_sees_nothing(seeded: Seeded) -> None:
    with app_engine().begin() as c:
        assert c.execute(text("SELECT count(*) FROM projects")).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM organisations")).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM api_keys")).scalar() == 0


def test_org_a_cannot_see_org_b(seeded: Seeded) -> None:
    with tenant_transaction(seeded.org_a) as c:
        ids = {r[0] for r in c.execute(text("SELECT id FROM projects"))}
        orgs = {r[0] for r in c.execute(text("SELECT id FROM organisations"))}
    assert ids == {seeded.project_a}
    assert orgs == {seeded.org_a}


def test_with_check_blocks_cross_tenant_insert(seeded: Seeded) -> None:
    with pytest.raises(DBAPIError), tenant_transaction(seeded.org_a) as c:
        c.execute(
            text(
                "INSERT INTO projects (id, organisation_id, name, engagement_type, status) "
                "VALUES ('prj_X', :b, 'x', 'red_team', 'active')"
            ),
            {"b": seeded.org_b},
        )


def test_cannot_update_other_orgs_rows(seeded: Seeded) -> None:
    with tenant_transaction(seeded.org_a) as c:
        n = c.execute(
            text("UPDATE projects SET name='hacked' WHERE id = :p"), {"p": seeded.project_b}
        ).rowcount
    assert n == 0


def test_app_role_sees_only_own_api_keys(seeded: Seeded) -> None:
    with tenant_transaction(seeded.org_a) as c:
        assert c.execute(text("SELECT count(*) FROM api_keys")).scalar() == 1
    with tenant_transaction(seeded.org_b) as c:
        assert c.execute(text("SELECT count(*) FROM api_keys")).scalar() == 0
    with app_engine().begin() as c:
        assert c.execute(text("SELECT count(*) FROM api_keys")).scalar() == 0


def test_audit_events_append_only(settings_for_db: Any) -> None:
    org = new_id("org")
    owner_org_sql = text("INSERT INTO organisations (id, name, slug) VALUES (:o, 'n', :s)")
    from sqlalchemy import create_engine

    owner = create_engine(settings_for_db.owner_url)
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": org})
        c.execute(owner_org_sql, {"o": org, "s": org.lower()})
    owner.dispose()

    with tenant_transaction(org) as c:
        c.execute(text(_AUDIT), {"id": new_id("aud"), "org": org})
    with tenant_transaction(org) as c:  # row is visible here, so errors are real denials
        assert c.execute(text("SELECT count(*) FROM audit_events")).scalar() == 1
    with pytest.raises(DBAPIError), tenant_transaction(org) as c:
        c.execute(text("UPDATE audit_events SET action='x'"))
    with pytest.raises(DBAPIError), tenant_transaction(org) as c:
        c.execute(text("DELETE FROM audit_events"))
    with tenant_transaction(org) as c:
        assert c.execute(text("SELECT count(*) FROM audit_events")).scalar() == 1


def test_audit_trigger_blocks_owner_mutation(settings_for_db: Any) -> None:
    """Even the owner (which has the privilege) cannot mutate audit rows: trigger fires."""
    from sqlalchemy import create_engine

    org = new_id("org")
    owner = create_engine(settings_for_db.owner_url)
    try:
        with owner.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": org})
            c.execute(
                text("INSERT INTO organisations (id, name, slug) VALUES (:o, 'n', :s)"),
                {"o": org, "s": org.lower()},
            )
            c.execute(text(_AUDIT), {"id": new_id("aud"), "org": org})
        with pytest.raises(DBAPIError, match="append-only"), owner.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": org})
            c.execute(text("UPDATE audit_events SET action='x'"))
    finally:
        owner.dispose()


def test_lookup_function_is_only_bypass(seeded: Seeded) -> None:
    with app_engine().begin() as c:
        rows = c.execute(
            text("SELECT organisation_id FROM auth_lookup_api_key(:p)"), {"p": seeded.key_a_prefix}
        ).all()
        unknown = c.execute(text("SELECT * FROM auth_lookup_api_key('gjk_nope')")).all()
    assert [r[0] for r in rows] == [seeded.org_a]
    assert unknown == []
