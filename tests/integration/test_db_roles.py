import psycopg
from sqlalchemy import text

from gojeta.cli import run_cli
from gojeta.control_plane.db import app_engine, system_transaction, tenant_transaction


def _dsn(url: str) -> str:
    return url.replace("+psycopg", "")


def test_app_role_cannot_bypass_rls(migrated_db) -> None:  # type: ignore[no-untyped-def]
    with psycopg.connect(_dsn(migrated_db.admin_url)) as c:
        row = c.execute(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname='gojeta_app'"
        ).fetchone()
    assert row == (False, False)


def test_app_role_owns_no_tables(migrated_db) -> None:  # type: ignore[no-untyped-def]
    with psycopg.connect(_dsn(migrated_db.admin_url)) as c:
        row = c.execute(
            "SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tableowner='gojeta_app'"
        ).fetchone()
    assert row is not None and row[0] == 0


def test_owner_owns_schema_and_tables(migrated_db) -> None:  # type: ignore[no-untyped-def]
    with psycopg.connect(_dsn(migrated_db.admin_url)) as c:
        schema = c.execute(
            "SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname='public'"
        ).fetchone()
        tables = c.execute(
            "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname='public'"
        ).fetchall()
    assert schema == ("gojeta_owner",)
    assert tables == [("gojeta_owner",)]


def test_app_role_can_read_but_not_create(migrated_db) -> None:  # type: ignore[no-untyped-def]
    with psycopg.connect(_dsn(migrated_db.app_url)) as c:
        assert c.execute("SELECT count(*) FROM schema_info").fetchone() is not None
        try:
            c.execute("CREATE TABLE nope (id int)")
        except psycopg.errors.InsufficientPrivilege:
            return
    raise AssertionError("gojeta_app must not be able to create tables")


def test_db_bootstrap_is_idempotent(migrated_db) -> None:  # type: ignore[no-untyped-def]
    run_cli(["db-bootstrap"], admin_url=migrated_db.admin_url)  # second run
    run_cli(["db-bootstrap"], admin_url=migrated_db.admin_url)  # third run: no error


def test_tenant_transaction_sets_local_org_only(settings_for_db) -> None:  # type: ignore[no-untyped-def]
    with tenant_transaction("org_A") as conn:
        assert conn.execute(text("SELECT current_setting('app.org_id')")).scalar() == "org_A"
    with system_transaction() as conn:
        assert conn.execute(text("SELECT current_setting('app.org_id', true)")).scalar() in (
            None,
            "",
        )
    assert app_engine().pool.checkedout() == 0
