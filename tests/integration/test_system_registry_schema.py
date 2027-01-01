"""Database-level invariants of the AI system registry (migration 0008).

App-side SQL runs as `gojeta_app` inside `tenant_transaction`; `owner_sql` is for setup only
(and for showing that the append-only trigger binds the owner too).
"""

from dataclasses import dataclass
from typing import Any

import psycopg
import pytest
from helpers import owner_sql
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from gojeta.common.ids import new_id
from gojeta.control_plane.db import tenant_transaction


@dataclass(frozen=True)
class Reg:
    org: str
    project: str


def _new_org(owner_url: str) -> Reg:
    r = Reg(new_id("org"), new_id("prj"))
    owner_sql(
        owner_url,
        r.org,
        "INSERT INTO organisations (id, name, slug) VALUES (:o, 'n', :s)",
        o=r.org,
        s=r.org.lower(),
    )
    with tenant_transaction(r.org) as c:
        c.execute(
            text(
                "INSERT INTO projects (id, organisation_id, name, engagement_type, status) "
                "VALUES (:id, :o, 'p', 'red_team', 'active')"
            ),
            {"id": r.project, "o": r.org},
        )
    return r


@pytest.fixture
def reg(settings_for_db: Any) -> Reg:
    return _new_org(settings_for_db.owner_url)


def _insert_system(c: Connection, r: Reg, sid: str, **over: Any) -> None:
    row = {
        "id": sid,
        "o": r.org,
        "p": r.project,
        "name": sid,
        "env": "staging",
        "status": "active",
        "v": 1,
    }
    c.execute(
        text(
            "INSERT INTO ai_systems (id, organisation_id, project_id, name, environment, status, "
            "current_config_version) VALUES (:id, :o, :p, :name, :env, :status, :v)"
        ),
        row | over,
    )


def _insert_version(c: Connection, r: Reg, sid: str, version: int = 1) -> None:
    c.execute(
        text(
            "INSERT INTO system_config_versions (id, organisation_id, system_id, version, "
            "snapshot, change_summary, created_by) "
            "VALUES (:id, :o, :sid, :v, CAST('{}' AS jsonb), 'system created', 'test')"
        ),
        {"id": new_id("scv"), "o": r.org, "sid": sid, "v": version},
    )


def _make_system(r: Reg, **over: Any) -> str:
    """A system plus its version 1, in one transaction (the deferred FK needs both)."""
    sid = new_id("sys")
    with tenant_transaction(r.org) as c:
        _insert_system(c, r, sid, **over)
        _insert_version(c, r, sid)
    return sid


def _insert_component(c: Connection, r: Reg, sid: str, **over: Any) -> str:
    cid = str(over.pop("id", new_id("cmp")))
    row: dict[str, Any] = {
        "id": cid,
        "o": r.org,
        "sid": sid,
        "type": "agent",
        "name": cid,
        "connector": None,
        "parent": None,
        "loc": "cloud",
        "runner": None,
    }
    c.execute(
        text(
            "INSERT INTO system_components (id, organisation_id, system_id, component_type, name, "
            "connector_id, parent_component_id, execution_location, runner_id) "
            "VALUES (:id, :o, :sid, :type, :name, :connector, :parent, :loc, :runner)"
        ),
        row | over,
    )
    return cid


def _expect(
    r: Reg, error: type[psycopg.Error], sql: str, constraint: str | None = None, **params: Any
) -> None:
    with pytest.raises(DBAPIError) as exc, tenant_transaction(r.org) as c:
        c.execute(text(sql), params)
    assert isinstance(exc.value.orig, error), exc.value.orig
    if constraint:
        assert exc.value.orig.diag.constraint_name == constraint


def _count(r: Reg, table: str) -> int:
    with tenant_transaction(r.org) as c:
        return int(c.execute(text(f"SELECT count(*) FROM {table}")).scalar_one())


def test_app_role_cannot_update_or_delete_config_versions(reg: Reg) -> None:
    _make_system(reg)
    denied = psycopg.errors.InsufficientPrivilege
    _expect(reg, denied, "UPDATE system_config_versions SET change_summary = 'x'")
    _expect(reg, denied, "DELETE FROM system_config_versions")
    assert _count(reg, "system_config_versions") == 1


def test_config_versions_append_only_trigger_binds_owner(reg: Reg, settings_for_db: Any) -> None:
    sid = _make_system(reg)
    for sql in (
        "UPDATE system_config_versions SET change_summary = 'x' WHERE system_id = :s",
        "DELETE FROM system_config_versions WHERE system_id = :s",
    ):
        with pytest.raises(DBAPIError, match="append-only"):
            owner_sql(settings_for_db.owner_url, reg.org, sql, s=sid)


def test_app_role_cannot_delete_ai_systems(reg: Reg) -> None:
    _make_system(reg)
    _expect(reg, psycopg.errors.InsufficientPrivilege, "DELETE FROM ai_systems")
    assert _count(reg, "ai_systems") == 1


def test_system_without_version_row_cannot_commit(reg: Reg) -> None:
    sid = new_id("sys")
    inserted = False
    with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
        _insert_system(c, reg, sid)
        inserted = True
    assert inserted  # the insert itself passed: the failure is the deferred check at COMMIT
    assert isinstance(exc.value.orig, psycopg.errors.ForeignKeyViolation)
    assert exc.value.orig.diag.constraint_name == "ai_systems_current_version_fk"
    assert _count(reg, "ai_systems") == 0

    with tenant_transaction(reg.org) as c:
        _insert_system(c, reg, sid)
        _insert_version(c, reg, sid)
    assert _count(reg, "ai_systems") == 1


def test_current_version_must_exist(reg: Reg) -> None:
    sid = _make_system(reg)
    _expect(
        reg,
        psycopg.errors.ForeignKeyViolation,
        "UPDATE ai_systems SET current_config_version = 2 WHERE id = :s",
        "ai_systems_current_version_fk",
        s=sid,
    )


def test_version_numbers_are_unique_per_system(reg: Reg) -> None:
    sid = _make_system(reg)
    with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
        _insert_version(c, reg, sid, 1)
    assert isinstance(exc.value.orig, psycopg.errors.UniqueViolation)


def test_version_created_at_is_insert_time_not_transaction_start(reg: Reg) -> None:
    sid = _make_system(reg)
    with tenant_transaction(reg.org) as c:
        start = c.execute(text("SELECT now()")).scalar_one()
        _insert_version(c, reg, sid, 2)
        created = c.execute(
            text("SELECT created_at FROM system_config_versions WHERE version = 2")
        ).scalar_one()
    assert created > start


def test_active_system_names_are_unique_per_project(reg: Reg) -> None:
    _make_system(reg, name="bot")
    _make_system(reg, name="bot", status="retired")  # retired names are free
    with pytest.raises(IntegrityError) as exc:
        _make_system(reg, name="bot")
    assert isinstance(exc.value.orig, psycopg.errors.UniqueViolation)
    assert exc.value.orig.diag.constraint_name == "ai_systems_org_project_name_active_key"


@pytest.mark.parametrize(
    ("column", "value", "constraint"),
    [
        ("env", "dev", "ai_systems_environment_check"),
        ("status", "deleted", "ai_systems_status_check"),
        ("v", 0, "ai_systems_current_version_check"),
    ],
)
def test_system_checks(reg: Reg, column: str, value: Any, constraint: str) -> None:
    with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
        _insert_system(c, reg, new_id("sys"), **{column: value})
    assert isinstance(exc.value.orig, psycopg.errors.CheckViolation)
    assert exc.value.orig.diag.constraint_name == constraint


def test_version_number_check(reg: Reg) -> None:
    sid = _make_system(reg)
    with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
        _insert_version(c, reg, sid, 0)
    assert isinstance(exc.value.orig, psycopg.errors.CheckViolation)


def test_parent_must_be_in_same_system_at_db_level(reg: Reg) -> None:
    a, b = _make_system(reg), _make_system(reg)
    with tenant_transaction(reg.org) as c:
        parent_b = _insert_component(c, reg, b)
    with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
        _insert_component(c, reg, a, type="tool", parent=parent_b)
    assert isinstance(exc.value.orig, psycopg.errors.ForeignKeyViolation)
    assert exc.value.orig.diag.constraint_name == "system_components_parent_fk"


def test_component_names_are_unique_per_system(reg: Reg) -> None:
    a, b = _make_system(reg), _make_system(reg)
    with tenant_transaction(reg.org) as c:
        _insert_component(c, reg, a, name="x")
        _insert_component(c, reg, b, name="x")
    with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
        _insert_component(c, reg, a, name="x")
    assert isinstance(exc.value.orig, psycopg.errors.UniqueViolation)


def test_component_defaults(reg: Reg) -> None:
    sid = _make_system(reg)
    with tenant_transaction(reg.org) as c:
        c.execute(
            text(
                "INSERT INTO system_components (id, organisation_id, system_id, component_type, "
                "name) VALUES (:id, :o, :s, 'llm', 'm')"
            ),
            {"id": new_id("cmp"), "o": reg.org, "s": sid},
        )
        row = c.execute(
            text("SELECT config, in_scope, execution_location, runner_id FROM system_components")
        ).one()
    assert tuple(row) == ({}, True, "cloud", None)


@pytest.mark.parametrize(
    ("over", "constraint"),
    [
        ({"type": "planner"}, "system_components_type_check"),
        ({"loc": "edge"}, "system_components_execution_location_check"),
        ({"runner": "run_" + "0" * 26}, "system_components_runner_location_check"),
        ({"loc": "runner", "runner": "bad"}, "system_components_runner_id_check"),
        ({"id": "cmp_SELF", "parent": "cmp_SELF"}, "system_components_parent_not_self_check"),
    ],
)
def test_component_checks(reg: Reg, over: dict[str, Any], constraint: str) -> None:
    sid = _make_system(reg)
    with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
        _insert_component(c, reg, sid, **over)
    assert isinstance(exc.value.orig, psycopg.errors.CheckViolation)
    assert exc.value.orig.diag.constraint_name == constraint


def test_runner_component_with_valid_runner_id_is_storable(reg: Reg) -> None:
    sid = _make_system(reg)
    with tenant_transaction(reg.org) as c:
        _insert_component(c, reg, sid, loc="runner", runner="run_" + "0" * 26)


def test_delete_parent_with_children_is_restricted(reg: Reg) -> None:
    sid = _make_system(reg)
    with tenant_transaction(reg.org) as c:
        agent = _insert_component(c, reg, sid)
        tool = _insert_component(c, reg, sid, type="tool", parent=agent)
    delete = "DELETE FROM system_components WHERE id = :i"
    with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
        c.execute(text(delete), {"i": agent})
    assert exc.value.orig.diag.constraint_name == "system_components_parent_fk"  # type: ignore[union-attr]
    # The app role does keep DELETE on components: child first, then parent.
    with tenant_transaction(reg.org) as c:
        assert c.execute(text(delete), {"i": tool}).rowcount == 1
        assert c.execute(text(delete), {"i": agent}).rowcount == 1


def test_cross_tenant_references_are_rejected(reg: Reg, settings_for_db: Any) -> None:
    other = _new_org(settings_for_db.owner_url)
    other_system = _make_system(other)
    sid = _make_system(reg)
    connector = new_id("con")
    with tenant_transaction(other.org) as c:
        c.execute(
            text(
                "INSERT INTO connectors (id, organisation_id, project_id, name, connector_type, "
                "connector_version, family) VALUES (:id, :o, :p, 'c', 't', '1', 'llm')"
            ),
            {"id": connector, "o": other.org, "p": other.project},
        )

    def _fk(constraint: str, insert: Any) -> None:
        with pytest.raises(IntegrityError) as exc, tenant_transaction(reg.org) as c:
            insert(c)
        assert isinstance(exc.value.orig, psycopg.errors.ForeignKeyViolation)
        assert exc.value.orig.diag.constraint_name == constraint

    _fk(
        "ai_systems_project_fk",
        lambda c: _insert_system(c, reg, new_id("sys"), p=other.project),
    )
    _fk(
        "system_components_connector_fk",
        lambda c: _insert_component(c, reg, sid, connector=connector),
    )
    _fk("system_components_system_fk", lambda c: _insert_component(c, reg, other_system))
    _fk("system_config_versions_system_fk", lambda c: _insert_version(c, reg, other_system, 2))
