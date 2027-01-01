"""RLS on the AI system registry tables: one organisation never sees or writes another's rows."""

from typing import Any

import pytest
from helpers import owner_sql
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from gojeta.common.ids import new_id
from gojeta.control_plane.db import app_engine, tenant_transaction

_TABLES = ("ai_systems", "system_components", "system_config_versions")


def _seed(owner_url: str) -> tuple[str, str]:
    """A fresh org with one system, one version and one component. Returns (org, system)."""
    org, prj, sid = new_id("org"), new_id("prj"), new_id("sys")
    owner_sql(
        owner_url,
        org,
        "INSERT INTO organisations (id, name, slug) VALUES (:o, 'n', :s)",
        o=org,
        s=org.lower(),
    )
    params = {"o": org, "p": prj, "s": sid, "v": new_id("scv"), "c": new_id("cmp")}
    statements = (
        """INSERT INTO projects (id, organisation_id, name, engagement_type, status)
           VALUES (:p, :o, 'p', 'red_team', 'active')""",
        """INSERT INTO ai_systems (id, organisation_id, project_id, name, environment,
           current_config_version) VALUES (:s, :o, :p, 'a', 'staging', 1)""",
        """INSERT INTO system_config_versions (id, organisation_id, system_id, version,
           snapshot, change_summary, created_by) VALUES (:v, :o, :s, 1, '{}', 'x', 'test')""",
        """INSERT INTO system_components (id, organisation_id, system_id, component_type, name)
           VALUES (:c, :o, :s, 'llm', 'm')""",
    )
    with tenant_transaction(org) as c:
        for sql in statements:
            c.execute(text(sql), params)
    return org, sid


def test_registry_rows_are_tenant_scoped(settings_for_db: Any) -> None:
    org_a, _ = _seed(settings_for_db.owner_url)
    org_b, sys_b = _seed(settings_for_db.owner_url)
    with app_engine().begin() as c:
        for table in _TABLES:
            assert c.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0, table
    with tenant_transaction(org_a) as c:
        for table in _TABLES:
            orgs = c.execute(text(f"SELECT organisation_id FROM {table}")).scalars().all()
            assert orgs == [org_a], table
        update = text("UPDATE ai_systems SET name = 'hacked' WHERE id = :s")
        assert c.execute(update, {"s": sys_b}).rowcount == 0
        delete = text("DELETE FROM system_components WHERE system_id = :s")
        assert c.execute(delete, {"s": sys_b}).rowcount == 0
    with pytest.raises(DBAPIError, match="row-level security"), tenant_transaction(org_a) as c:
        c.execute(
            text(
                "INSERT INTO system_components (id, organisation_id, system_id, component_type, "
                "name) VALUES (:c, :o, :s, 'llm', 'z')"
            ),
            {"c": new_id("cmp"), "o": org_b, "s": sys_b},
        )
