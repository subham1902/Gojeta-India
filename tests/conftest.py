import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from sqlalchemy.engine import make_url

from gojeta.cli import run_cli
from gojeta.common.config import get_settings
from gojeta.control_plane.db import app_engine

# Deterministic, non-secret values for tests (real values come from the environment).
os.environ.setdefault("GOJETA_API_KEY_PEPPER", "test-pepper-not-a-secret")
os.environ.setdefault("GOJETA_OWNER_DB_PASSWORD", "owner-local-only")
os.environ.setdefault("GOJETA_APP_DB_PASSWORD", "app-local-only")

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class TestDb:
    __test__ = False
    app_url: str
    owner_url: str
    admin_url: str
    name: str


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _unavailable(reason: str) -> None:
    if os.environ.get("GOJETA_REQUIRE_DB") == "1":
        pytest.fail(f"Postgres required (GOJETA_REQUIRE_DB=1) but unavailable: {reason}")
    pytest.skip(f"Postgres unavailable: {reason}")


@pytest.fixture(scope="session")
def migrated_db() -> Iterator[TestDb]:
    admin_base = os.environ.get("DATABASE_ADMIN_URL")
    if not admin_base:
        try:
            admin_base = get_settings().database_admin_url
        except ValidationError as e:  # unconfigured environment: no .env, no env vars
            _unavailable(f"settings not configured ({e.error_count()} missing/invalid)")
    if not admin_base:
        _unavailable("DATABASE_ADMIN_URL not set")
    assert admin_base is not None
    name = f"gojeta_test_{uuid.uuid4().hex[:8]}"
    try:
        with psycopg.connect(_dsn(admin_base), autocommit=True, connect_timeout=3) as c:
            c.execute(f'CREATE DATABASE "{name}"')
    except psycopg.Error as e:
        _unavailable(str(e).splitlines()[0] if str(e) else type(e).__name__)

    base = make_url(admin_base)
    admin_url = base.set(database=name).render_as_string(hide_password=False)
    owner_url = base.set(
        username="gojeta_owner", password=os.environ["GOJETA_OWNER_DB_PASSWORD"], database=name
    ).render_as_string(hide_password=False)
    app_url = base.set(
        username="gojeta_app", password=os.environ["GOJETA_APP_DB_PASSWORD"], database=name
    ).render_as_string(hide_password=False)
    try:
        run_cli(["db-bootstrap"], admin_url=admin_url)
        cfg = Config(str(ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(ROOT / "infrastructure" / "migrations"))
        cfg.attributes["url"] = owner_url
        command.upgrade(cfg, "head")
        yield TestDb(app_url=app_url, owner_url=owner_url, admin_url=admin_url, name=name)
    finally:
        with psycopg.connect(_dsn(admin_base), autocommit=True) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture
def settings_for_db(migrated_db: TestDb, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestDb]:
    """Point the process settings at the test database and reset cached settings/engines."""
    monkeypatch.setenv("DATABASE_URL", migrated_db.app_url)
    monkeypatch.setenv("MIGRATION_DATABASE_URL", migrated_db.owner_url)
    monkeypatch.setenv("DATABASE_ADMIN_URL", migrated_db.admin_url)
    get_settings.cache_clear()
    app_engine.cache_clear()
    yield migrated_db
    app_engine().dispose()
    get_settings.cache_clear()
    app_engine.cache_clear()
