"""Operational CLI: `python -m gojeta.cli <command>`."""

import argparse
import os
import sys
from collections.abc import Sequence

import psycopg
from psycopg import sql
from sqlalchemy.engine import make_url

OWNER_ROLE = "gojeta_owner"
APP_ROLE = "gojeta_app"


def _psycopg_dsn(url: str) -> str:
    """Convert a SQLAlchemy URL (postgresql+psycopg://...) to a libpq DSN URL."""
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} must be set")
    return value


def _ensure_role(cur: psycopg.Cursor, role: str, password: str) -> None:
    """Create the role if missing; always set its password to the current value."""
    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
    verb = "ALTER" if cur.fetchone() else "CREATE"
    cur.execute(
        sql.SQL(
            "{} ROLE {} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD {}"
        ).format(sql.SQL(verb), sql.Identifier(role), sql.Literal(password))
    )


def db_bootstrap(admin_url: str, owner_password: str, app_password: str) -> None:
    """Idempotently create roles and grants in the database named by `admin_url`."""
    owner, app = sql.Identifier(OWNER_ROLE), sql.Identifier(APP_ROLE)
    with psycopg.connect(_psycopg_dsn(admin_url), autocommit=True) as conn:
        cur = conn.cursor()
        _ensure_role(cur, OWNER_ROLE, owner_password)
        _ensure_role(cur, APP_ROLE, app_password)
        cur.execute("SELECT current_database()")
        row = cur.fetchone()
        assert row is not None
        db = sql.Identifier(row[0])
        statements = [
            "GRANT CONNECT ON DATABASE {db} TO {owner}, {app}",
            "ALTER SCHEMA public OWNER TO {owner}",
            "GRANT USAGE ON SCHEMA public TO {app}",
            (
                "ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public "
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {app}"
            ),
            (
                "ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public "
                "GRANT USAGE, SELECT ON SEQUENCES TO {app}"
            ),
        ]
        for stmt in statements:
            cur.execute(sql.SQL(stmt).format(db=db, owner=owner, app=app))


def run_cli(argv: Sequence[str] | None = None, *, admin_url: str | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gojeta.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("db-bootstrap", help="create DB roles and grants (needs DATABASE_ADMIN_URL)")
    args = parser.parse_args(argv)

    if args.command == "db-bootstrap":
        url = admin_url or _require_env("DATABASE_ADMIN_URL")
        db_bootstrap(
            url,
            _require_env("GOJETA_OWNER_DB_PASSWORD"),
            _require_env("GOJETA_APP_DB_PASSWORD"),
        )
        print("db-bootstrap: ok")
    return 0


if __name__ == "__main__":
    sys.exit(run_cli())
