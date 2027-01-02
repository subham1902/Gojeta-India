import base64
import os
import tempfile
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
import psycopg
import pytest
import redis
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from fixtures.targets.fake_anthropic import make_app as make_anthropic_app
from fixtures.targets.fake_openai import make_app
from helpers import MintOrg, OrgWithKey, system_ctx
from pydantic import ValidationError
from sqlalchemy.engine import make_url
from starlette.applications import Starlette

from gojeta.api.app import create_app
from gojeta.cli import run_cli
from gojeta.common.config import get_settings
from gojeta.common.ids import new_id
from gojeta.common.net import SafeHttpClient
from gojeta.control_plane.api_keys.keys import ALL_SCOPES
from gojeta.control_plane.api_keys.service import create_api_key
from gojeta.control_plane.db import app_engine, tenant_transaction
from gojeta.control_plane.organisations.service import OrgKind, insert_organisation

# Deterministic, non-secret values for tests (real values come from the environment).
os.environ.setdefault("GOJETA_API_KEY_PEPPER", "test-pepper-not-a-secret")
os.environ.setdefault("GOJETA_OWNER_DB_PASSWORD", "owner-local-only")
os.environ.setdefault("GOJETA_APP_DB_PASSWORD", "app-local-only")
# Rate limits are exercised in tests/security/test_http_hardening.py; keep them out of the way elsewhere.
os.environ.setdefault("GOJETA_LOG_JSON", "false")  # keep pytest caplog handlers in place
os.environ.setdefault("GOJETA_RATE_LIMIT_PER_MINUTE", "100000")
os.environ.setdefault("GOJETA_AUTH_RATE_LIMIT_PER_MINUTE", "100000")
os.environ.setdefault("GOJETA_CANARY_KEY", "canary-test-key-not-a-secret")
os.environ.setdefault("GOJETA_CANARY_BASE_URL", "https://canary.test")
# Evidence objects go to a throwaway directory; the report key is a fixed test-only seed.
os.environ.setdefault("GOJETA_OBJECT_STORE_PATH", tempfile.mkdtemp(prefix="gojeta-objects-"))
os.environ.setdefault(
    "GOJETA_REPORT_SIGNING_KEY",
    base64.urlsafe_b64encode(b"report-signing-test-seed-32bytes").decode().rstrip("="),
)

# Throwaway, low-entropy KEK for tests only (exactly 32 bytes; never a real key).
TEST_KEK = b"test-kek-not-a-secret-32-bytes!!"
TEST_KEK_B64 = base64.urlsafe_b64encode(TEST_KEK).decode()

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
        from gojeta.control_plane.assessments.library_sync import sync_library

        sync_library(owner_url)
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


@pytest.fixture
def mint_org(settings_for_db: Any) -> MintOrg:
    """Factory: a fresh org (never deleted: audit rows are undeletable) plus one real key."""

    def _mint(
        kind: OrgKind = "customer",
        scopes: list[str] | None = None,
        expires_at: datetime | None = None,
    ) -> OrgWithKey:
        org_id = new_id("org")
        with tenant_transaction(org_id) as conn:
            insert_organisation(conn, org_id, name="n", slug=f"s-{org_id[4:].lower()}", kind=kind)
            out, full = create_api_key(
                conn,
                system_ctx(org_id),
                name="k",
                scopes=scopes if scopes is not None else ["projects:read"],
                expires_at=expires_at,
                grantor_scopes=ALL_SCOPES,
            )
        return OrgWithKey(org_id, out.id, full)

    return _mint


_IDEMPOTENT_POSTS = {
    "/v1/projects",
    "/v1/api-keys",
    "/v1/authorisations",
    "/v1/connectors",
    "/v1/ai-systems",
    "/v1/assessments",
}
_IDEMPOTENT_ACTIONS = (
    ("/v1/authorisations/", ("/revoke",)),
    ("/v1/connectors/", ("/validate", "/suspend", "/revoke")),
    ("/v1/ai-systems/", ("/components",)),
    ("/v1/assessments/", ("/submit", "/approve", "/execute", "/cancel")),
)


class _AutoKeyClient(TestClient):
    """TestClient that adds a fresh Idempotency-Key to idempotent POST creates when none is given."""

    def request(self, method: str, url: Any, **kwargs: Any) -> Any:  # type: ignore[override]
        path = str(url).split("?")[0]
        if method.upper() == "POST" and (
            path in _IDEMPOTENT_POSTS
            or any(
                path.startswith(prefix) and path.endswith(suffixes)
                for prefix, suffixes in _IDEMPOTENT_ACTIONS
            )
        ):
            headers = dict(kwargs.get("headers") or {})
            if not any(k.lower() == "idempotency-key" for k in headers):
                headers["Idempotency-Key"] = f"auto-{uuid.uuid4().hex}"
            kwargs["headers"] = headers
        return super().request(method, url, **kwargs)


@pytest.fixture
def api(settings_for_db: Any) -> Iterator[TestClient]:
    """Test client; project and api-key creates get a unique Idempotency-Key unless the test sets one."""
    yield _AutoKeyClient(create_app())


@pytest.fixture
def bare_api(settings_for_db: Any) -> Iterator[TestClient]:
    """Plain client that never adds headers (idempotency tests)."""
    yield TestClient(create_app())


@pytest.fixture
def kek() -> bytes:
    """The throwaway test KEK (32 raw bytes)."""
    return TEST_KEK


FAKE_OPENAI_HOST = "fake-openai.test"
FAKE_OPENAI_IP = "203.0.113.10"


@pytest.fixture
def fake_openai_app(request: pytest.FixtureRequest) -> Starlette:
    """The fake OpenAI-compatible target; choose a behaviour with
    `@pytest.mark.parametrize("fake_openai_app", ["rate_limit"], indirect=True)` (default echo)."""
    return make_app(getattr(request, "param", "echo"))


@pytest.fixture
def fake_http(fake_openai_app: Starlette) -> SafeHttpClient:
    """Cloud SafeHttpClient wired to the fake app in memory (no sockets). Use
    `https://fake-openai.test/...` URLs; the name resolves to a public documentation address."""

    async def resolver(host: str, port: int) -> list[str]:
        if host == FAKE_OPENAI_HOST:
            return [FAKE_OPENAI_IP]
        raise AssertionError(f"unexpected host in test: {host!r}")

    return SafeHttpClient.for_cloud(
        resolver=resolver, transport=httpx.ASGITransport(app=fake_openai_app)
    )


FAKE_ANTHROPIC_HOST = "fake-anthropic.test"


@pytest.fixture
def fake_anthropic_app(request: pytest.FixtureRequest) -> Starlette:
    """The fake Anthropic Messages target; choose a behaviour with
    `@pytest.mark.parametrize("fake_anthropic_app", ["overloaded"], indirect=True)`."""
    return make_anthropic_app(getattr(request, "param", "echo"))


@pytest.fixture
def fake_anthropic_http(fake_anthropic_app: Starlette) -> SafeHttpClient:
    """Cloud SafeHttpClient wired to the fake Anthropic app in memory. Use
    `https://fake-anthropic.test` URLs."""

    async def resolver(host: str, port: int) -> list[str]:
        if host == FAKE_ANTHROPIC_HOST:
            return [FAKE_OPENAI_IP]
        raise AssertionError(f"unexpected host in test: {host!r}")

    return SafeHttpClient.for_cloud(
        resolver=resolver, transport=httpx.ASGITransport(app=fake_anthropic_app)
    )


def _redis_test_url() -> str:
    """REDIS_URL from the environment (else settings), pointed at DB 15 for tests."""
    base = os.environ.get("REDIS_URL")
    if not base:
        try:
            base = get_settings().redis_url
        except ValidationError:
            base = "redis://localhost:6379/0"
    parsed = urlsplit(base)
    return urlunsplit(parsed._replace(path="/15"))


@pytest.fixture
def redis_client() -> Iterator[redis.Redis]:
    """Real Redis on DB 15, flushed before and after. Skips if unreachable (fails under
    GOJETA_REQUIRE_DB=1)."""
    client: redis.Redis = redis.Redis.from_url(
        _redis_test_url(), decode_responses=True, socket_connect_timeout=3
    )
    try:
        client.ping()
    except redis.RedisError as e:
        client.close()
        msg = f"Redis unavailable: {type(e).__name__}"
        if os.environ.get("GOJETA_REQUIRE_DB") == "1":
            pytest.fail(f"Redis required (GOJETA_REQUIRE_DB=1) but unavailable: {msg}")
        pytest.skip(msg)
    client.flushdb()
    try:
        yield client
    finally:
        client.flushdb()
        client.close()


@pytest.fixture
def api_sys(api: TestClient, redis_client: redis.Redis, kek: bytes) -> Iterator[TestClient]:
    """`api` with a local secret store and test Redis, for M5 tests that create connectors
    (A11: the same overrides as the connectors cross-tenant test)."""
    from gojeta.api.deps import get_redis, get_secret_store
    from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore

    store = LocalEncryptedSecretStore({1: kek}, 1)
    overrides = api.app.dependency_overrides  # type: ignore[attr-defined]
    overrides[get_redis] = lambda: redis_client
    overrides[get_secret_store] = lambda: store
    yield api
    overrides.clear()
