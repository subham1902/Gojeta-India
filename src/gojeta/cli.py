"""Operational CLI: `python -m gojeta.cli <command>`."""

import argparse
import os
import sys
from collections.abc import Sequence
from typing import Literal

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
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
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


def _bootstrap_org(name: str, slug: str, kind: str, key_name: str) -> int:
    """Create an org plus a key with all scopes (killswitch only for kind=gojeta).

    Prints exactly one JSON object on stdout; the key is shown once and never logged.
    """
    import json

    from gojeta.common.errors import ApiError
    from gojeta.common.ids import new_id
    from gojeta.control_plane.api_keys.keys import ALL_SCOPES, KILLSWITCH_SCOPE
    from gojeta.control_plane.api_keys.service import create_api_key
    from gojeta.control_plane.context import RequestContext
    from gojeta.control_plane.db import tenant_transaction
    from gojeta.control_plane.organisations.service import insert_organisation

    org_kind: Literal["gojeta", "customer"] = "gojeta" if kind == "gojeta" else "customer"
    scopes = sorted(ALL_SCOPES if org_kind == "gojeta" else ALL_SCOPES - {KILLSWITCH_SCOPE})
    org_id = new_id("org")
    ctx = RequestContext(
        organisation_id=org_id,
        actor_type="system",
        actor_id="cli:bootstrap-org",
        scopes=frozenset(),
        request_id=new_id("aud").replace("aud_", "req_")[:16].lower(),
        ip=None,
        user_agent=None,
    )
    try:
        with tenant_transaction(org_id) as conn:
            insert_organisation(conn, org_id, name=name, slug=slug, kind=org_kind)
            _, full_key = create_api_key(
                conn,
                ctx,
                name=key_name,
                scopes=scopes,
                expires_at=None,
                grantor_scopes=ALL_SCOPES,  # bootstrap grants any scope by design
            )
    except ApiError as e:
        print(f"bootstrap-org failed: {e.message}", file=sys.stderr)
        return 1
    print(json.dumps({"organisation_id": org_id, "api_key": full_key}))
    return 0


def purge_idempotency(owner_url: str) -> int:
    """Delete idempotency rows older than 24 h (as gojeta_owner); return the count."""
    with psycopg.connect(_psycopg_dsn(owner_url), autocommit=True) as conn:
        cur = conn.execute(
            "DELETE FROM idempotency_keys WHERE created_at < now() - interval '24 hours'"
        )
        return cur.rowcount


def rotate_kek(owner_url: str) -> int:
    """Re-encrypt secrets at the old KEK version under the current KEK; return the row count.

    Runs as gojeta_owner in one transaction. Prints nothing itself and never echoes key values.
    """
    from sqlalchemy import create_engine

    from gojeta.common.config import get_settings
    from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore
    from gojeta.control_plane.secrets.store import SecretStoreConfigError

    settings = get_settings()
    store = LocalEncryptedSecretStore.from_settings(settings)
    if not (settings.secret_kek_old and settings.secret_kek_old.get_secret_value()) or (
        settings.secret_kek_old_version is None
    ):
        raise SecretStoreConfigError(
            "rotate-kek needs GOJETA_SECRET_KEK_OLD and GOJETA_SECRET_KEK_OLD_VERSION."
        )
    engine = create_engine(owner_url, hide_parameters=True)
    try:
        with engine.begin() as conn:
            return store.rotate_kek(conn, settings.secret_kek_old_version)
    finally:
        engine.dispose()


def gen_job_keys(key_id: str = "k1") -> str:
    """Render fresh job-protocol keys as KEY=value lines. Pure: nothing is stored or logged."""
    from gojeta.common.jobs.grants import generate_x25519_keypair
    from gojeta.common.jobs.signing import generate_keypair

    signing_private, signing_public = generate_keypair()
    worker_private, worker_public = generate_x25519_keypair()
    return (
        "# Local setup only. Put these in your untracked .env; never commit them.\n"
        f"GOJETA_JOB_SIGNING_KEY={signing_private}\n"
        f"GOJETA_JOB_SIGNING_KEY_ID={key_id}\n"
        f"GOJETA_JOB_VERIFY_KEYS={key_id}={signing_public}\n"
        f"GOJETA_WORKER_JOB_PUBLIC_KEY={worker_public}\n"
        f"GOJETA_WORKER_JOB_PRIVATE_KEY={worker_private}\n"
        f"GOJETA_REPORT_SIGNING_KEY={generate_keypair()[0]}\n"
        "GOJETA_REPORT_SIGNING_KEY_ID=report-1\n"
    )


def render_openapi() -> str:
    """Deterministic OpenAPI JSON for the app; needs no database or secrets."""
    import json

    from gojeta.api.app import create_app

    return json.dumps(create_app().openapi(), sort_keys=True, indent=2) + "\n"


def export_openapi(out: str) -> None:
    from pathlib import Path

    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_openapi())


def run_cli(argv: Sequence[str] | None = None, *, admin_url: str | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gojeta.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("db-bootstrap", help="create DB roles and grants (needs DATABASE_ADMIN_URL)")
    boot = sub.add_parser("bootstrap-org", help="create an organisation and its first API key")
    boot.add_argument("--name", required=True)
    boot.add_argument("--slug", required=True)
    boot.add_argument("--kind", choices=["gojeta", "customer"], default="customer")
    boot.add_argument("--key-name", required=True)
    sub.add_parser("purge-idempotency", help="delete idempotency keys older than 24 hours")
    sub.add_parser(
        "rotate-kek", help="re-encrypt secrets from GOJETA_SECRET_KEK_OLD to the new KEK"
    )
    gen = sub.add_parser(
        "gen-job-keys", help="print new job signing and worker grant keys (stdout only)"
    )
    gen.add_argument("--key-id", default="k1")
    sub.add_parser("sync-library", help="mirror the YAML test library into the database (owner)")
    exp = sub.add_parser("export-openapi", help="write the OpenAPI schema as deterministic JSON")
    exp.add_argument("--out", default="docs/api/openapi.json")
    args = parser.parse_args(argv)

    if args.command == "db-bootstrap":
        url = admin_url or _require_env("DATABASE_ADMIN_URL")
        db_bootstrap(
            url,
            _require_env("GOJETA_OWNER_DB_PASSWORD"),
            _require_env("GOJETA_APP_DB_PASSWORD"),
        )
        print("db-bootstrap: ok")
    elif args.command == "purge-idempotency":
        from gojeta.common.config import get_settings, require_migration_url

        print(
            f"purge-idempotency: deleted {purge_idempotency(require_migration_url(get_settings()))}"
        )
    elif args.command == "rotate-kek":
        from sqlalchemy.exc import SQLAlchemyError

        from gojeta.common.config import get_settings, require_migration_url
        from gojeta.control_plane.secrets.store import SecretDecryptError, SecretStoreConfigError

        try:
            count = rotate_kek(require_migration_url(get_settings()))
        except SecretStoreConfigError as e:
            print(f"rotate-kek failed: {e}", file=sys.stderr)
            return 1
        except (SecretDecryptError, SQLAlchemyError) as e:  # class name only, never the message
            print(f"rotate-kek failed: {type(e).__name__}", file=sys.stderr)
            return 1
        print(f"rotate-kek: re-encrypted {count}")
    elif args.command == "sync-library":
        from gojeta.common.config import get_settings, require_migration_url
        from gojeta.control_plane.assessments.library_sync import LibraryConflict, sync_library

        try:
            res = sync_library(require_migration_url(get_settings()))
        except LibraryConflict as e:
            print(f"sync-library failed: {e}", file=sys.stderr)
            return 1
        print(f"sync-library: {res.cases_inserted} cases, {res.profiles_inserted} profiles")
    elif args.command == "gen-job-keys":
        sys.stdout.write(gen_job_keys(args.key_id))
    elif args.command == "export-openapi":
        export_openapi(args.out)
        print(f"export-openapi: wrote {args.out}")
    elif args.command == "bootstrap-org":
        return _bootstrap_org(args.name, args.slug, args.kind, args.key_name)
    return 0


if __name__ == "__main__":
    sys.exit(run_cli())
