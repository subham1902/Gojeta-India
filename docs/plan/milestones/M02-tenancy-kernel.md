# M2 Tenancy Kernel Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking. Tick boxes in this file as you go, and update `docs/plan/STATUS.md` at the end of each task.

**Goal:** a multi-tenant `/v1` API foundation (organisations, projects, scoped API keys, append-only audit, PostgreSQL RLS, response envelope, cursor pagination, idempotency) that every later milestone builds on.

**Architecture:**
- Two database roles: `gojeta_owner` runs migrations; `gojeta_app` serves requests and cannot bypass RLS.
- Every request runs in one transaction that sets `app.org_id` transaction-locally from the authenticated API key.
- Tenant tables have `FORCE ROW LEVEL SECURITY`.
- API keys are looked up before the tenant is known, through one `SECURITY DEFINER` function.

**Tech stack:** FastAPI, Pydantic v2, SQLAlchemy 2 (Core plus `Session`; ORM mapping optional), Alembic, psycopg 3, pytest, httpx `TestClient`.

**Spec:** `docs/plan/ROADMAP.md` §1 (global constraints) and §3 M2; `docs/architecture/baseline-v1.0.md` §7.1, §8.

## Global Constraints
- Python ≥ 3.12; all code in `src/gojeta/`; import-linter contracts in `pyproject.toml` must stay green.
- IDs: `{prefix}_{26-char Crockford ULID}`; prefixes `org`, `prj`, `key`, `aud`.
- Envelope: `{"data": …, "meta": {"request_id": "req_…", "api_version": "v1"}}`. Errors: `{"error": {"code", "message", "details"}, "meta": {"request_id"}}`.
- Pagination: `limit` default 50, max 200; `cursor` = base64url(`<created_at ISO>|<id>`); order `created_at DESC, id DESC`.
- Idempotency: the `Idempotency-Key` header (1–128 chars) is required on `POST /v1/projects` and `POST /v1/api-keys`. Stored for 24 h. Same body: replay. Different body: 409 `IDEMPOTENCY_KEY_REUSED`.
- API key: `gjk_{env}_{43 base64url chars}`. `prefix` = first 16 chars. `secret_hash` = hex HMAC-SHA256(`GOJETA_API_KEY_PEPPER`, full key). Header `Authorization: Bearer <key>`.
- Cross-tenant access returns 404 `NOT_FOUND`, never 403.
- Never set `app.org_id` at session level. Always use `SELECT set_config('app.org_id', :org, true)` inside the request transaction.
- No secret (API key, pepper, DB password) in logs, responses after creation, or error messages.

## Review Focus
1. **Pooled connection reuse across tenants.** A request for org A followed by org B on the same pooled connection must see only B's rows. Test: `test_pool_context_does_not_leak` (Task 3).
2. **Prefix collision or a forged prefix with the wrong secret.** Must return 401 and be indistinguishable from an unknown prefix (same code, same message). Test: `test_wrong_secret_same_prefix_is_401_like_unknown` (Task 5).
3. **Idempotent request racing with itself.** Two identical requests in flight: exactly one project created; the second gets the replayed response or 409 `CONFLICT` ("request in progress"), never a duplicate. Test: `test_concurrent_same_idempotency_key_creates_one` (Task 7).
4. **Requests whose body or query names another org's IDs.** A `project_id` or `organisation_id` in a body or query is never trusted. Test: `test_body_organisation_id_is_ignored` (Task 6).
5. **Audit write failure.** If the audit insert fails, the business change must roll back (same transaction). Test: `test_audit_failure_rolls_back_project_create` (Task 6).

---

## File Structure

| File | Responsibility |
|---|---|
| `src/gojeta/common/config.py` (modify) | Settings: `database_url`, `migration_database_url`, `database_admin_url`, `api_key_pepper`, `redis_url`, `env` |
| `src/gojeta/common/ids.py` | `new_id(prefix)` |
| `src/gojeta/common/errors.py` | `ErrorCode`, `ApiError` |
| `src/gojeta/common/pagination.py` | cursor encode/decode, `PageParams` |
| `src/gojeta/control_plane/db.py` | engines, `tenant_transaction(org_id)` |
| `src/gojeta/control_plane/organisations/service.py` | create/get organisation |
| `src/gojeta/control_plane/projects/service.py` | project CRUD and listing |
| `src/gojeta/control_plane/api_keys/keys.py` | key generation, hashing, verification |
| `src/gojeta/control_plane/api_keys/service.py` | key persistence, lookup, revoke |
| `src/gojeta/control_plane/audit/service.py` | `record_audit`, `list_audit_events` |
| `src/gojeta/control_plane/idempotency/service.py` | `run_idempotent` |
| `src/gojeta/control_plane/context.py` | `RequestContext` |
| `src/gojeta/api/app.py` (modify) | app factory, routers, handlers, middleware |
| `src/gojeta/api/envelope.py` | `envelope()`, `RequestIdMiddleware` |
| `src/gojeta/api/deps.py` | `get_context`, `require_scopes`, `get_tx` |
| `src/gojeta/api/routes/{organisations,projects,api_keys,audit_events,health}.py` | HTTP routes |
| `src/gojeta/cli.py` | `db-bootstrap`, `bootstrap-org`, `export-openapi` |
| `infrastructure/migrations/versions/0002_tenancy_kernel.py` | tables, RLS, grants, trigger, lookup function |
| `tests/conftest.py` | DB fixtures |
| `tests/unit/…`, `tests/integration/…`, `tests/tenant_isolation/…`, `tests/security/…` | tests per task |

Note: `gojeta.control_plane.*` may import `gojeta.common`. `gojeta.api` may import `control_plane` and `common`. The import-linter contracts already enforce the rest.

---

### Task 1: Settings, DB roles, test database fixtures

**Files:**
- Modify: `src/gojeta/common/config.py`, `.env.example`, `infrastructure/migrations/env.py`, `src/gojeta/api/app.py` (readiness uses `database_url`), `.github/workflows/ci.yml`, `README.md`
- Create: `src/gojeta/cli.py`, `src/gojeta/control_plane/db.py`, `tests/conftest.py`, `tests/integration/test_db_roles.py`

**Interfaces:**
- Produces:
  - `Settings.database_url: str`, `Settings.migration_database_url: str`, `Settings.database_admin_url: str | None`, `Settings.api_key_pepper: SecretStr`, `Settings.env: Literal["dev","test","live"]`
  - `get_settings() -> Settings` (cached with `functools.lru_cache`; tests call `get_settings.cache_clear()`)
  - `gojeta.control_plane.db.app_engine() -> Engine` (cached)
  - `gojeta.control_plane.db.tenant_transaction(org_id: str) -> ContextManager[Connection]`
  - `gojeta.control_plane.db.system_transaction() -> ContextManager[Connection]` (no org context; only for the auth lookup function and the bootstrap CLI)
  - CLI `python -m gojeta.cli db-bootstrap` creates roles `gojeta_owner` and `gojeta_app` if missing (passwords from env `GOJETA_OWNER_DB_PASSWORD`, `GOJETA_APP_DB_PASSWORD`), grants `CONNECT`, makes `gojeta_owner` owner of schema `public`, and sets `ALTER DEFAULT PRIVILEGES FOR ROLE gojeta_owner … TO gojeta_app` (SELECT, INSERT, UPDATE, DELETE on tables; USAGE on sequences).
  - pytest fixtures:
    - `migrated_db` (session scope): creates DB `gojeta_test_<8 hex>` as admin, runs db-bootstrap, runs `alembic upgrade head` as owner, and yields `TestDb(app_url, owner_url, admin_url, name)`. Drops the DB at teardown.
    - `settings_for_db` (function): points the env vars at the test DB and clears caches.
  - If no Postgres is reachable, DB tests skip **unless** env `GOJETA_REQUIRE_DB=1` (set in CI), in which case they fail.

- [x] **Step 1: Write the failing test** `tests/integration/test_db_roles.py`

```python
def test_app_role_cannot_bypass_rls(migrated_db):
    with psycopg.connect(migrated_db.admin_url) as c:
        row = c.execute(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname='gojeta_app'"
        ).fetchone()
    assert row == (False, False)


def test_app_role_owns_no_tables(migrated_db):
    with psycopg.connect(migrated_db.admin_url) as c:
        n = c.execute(
            "SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tableowner='gojeta_app'"
        ).fetchone()[0]
    assert n == 0


def test_db_bootstrap_is_idempotent(migrated_db):
    run_cli(["db-bootstrap"], admin_url=migrated_db.admin_url)  # second run
    run_cli(["db-bootstrap"], admin_url=migrated_db.admin_url)  # third run: no error
```
- [x] **Step 2: Run** `GOJETA_REQUIRE_DB=1 pytest tests/integration/test_db_roles.py -v`. Expected: FAIL (fixtures or CLI missing).
- [x] **Step 3: Implement** the settings, `cli.py` (argparse subcommands), `db.py` and fixtures. `tenant_transaction` opens `engine.begin()`, executes `SELECT set_config('app.org_id', :org, true)`, then yields the connection. Alembic `env.py` uses `migration_database_url`. Compose adds env defaults; CI sets `DATABASE_ADMIN_URL=postgresql+psycopg://gojeta:ci-only@localhost:5432/gojeta` and runs `python -m gojeta.cli db-bootstrap` before Alembic.
- [x] **Step 4: Run** `GOJETA_REQUIRE_DB=1 pytest -v`. Expected: PASS (including the existing health tests).
- [x] **Step 5: Commit** `git commit -m "M2.1: settings, DB roles bootstrap, test DB fixtures"`

### Task 2: IDs, error model, envelope, request IDs

**Files:**
- Create: `src/gojeta/common/ids.py`, `src/gojeta/common/errors.py`, `src/gojeta/api/envelope.py`, `tests/unit/test_ids.py`, `tests/unit/test_errors_envelope.py`
- Modify: `src/gojeta/api/app.py` (use `envelope()`; `create_app() -> FastAPI`; keep module-level `app = create_app()`)

**Interfaces:**
- Produces:
  - `new_id(prefix: str) -> str`. Raises `ValueError` unless `prefix` matches `^[a-z]{2,4}$`. Output matches `^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$`, and IDs generated in sequence sort by time.
  - `class ErrorCode(StrEnum)` with exactly the codes in ROADMAP §1.5. `ERROR_STATUS: dict[ErrorCode, int]`.
  - `class ApiError(Exception)`: `__init__(self, code: ErrorCode, message: str, details: dict[str, Any] | None = None)`, with `.status` from `ERROR_STATUS`.
  - `envelope(data: Any, *, next_cursor: str | None = None) -> dict[str, Any]`, using the request ID from a `contextvars.ContextVar[str]` set by the middleware.
  - `RequestIdMiddleware`
  - `register_error_handlers(app: FastAPI) -> None`, mapping `ApiError`, `RequestValidationError` → 422 `VALIDATION_FAILED` (details = the list of `{loc, msg}` without input values), `StarletteHTTPException` 404 → `NOT_FOUND`, 405 → `BAD_REQUEST`, and any other exception → 500 `INTERNAL_ERROR` with a generic message.

- [x] **Step 1: Write failing tests**

```python
def test_new_id_format_and_order():
    a, b = new_id("prj"), new_id("prj")
    assert re.fullmatch(r"prj_[0-9A-HJKMNP-TV-Z]{26}", a)
    assert a[4:14] <= b[4:14]  # 10-char time component never goes backwards
    with pytest.raises(ValueError):
        new_id("PRJ")


def test_unknown_route_is_enveloped_404(client):
    r = client.get("/v1/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"
    assert r.json()["meta"]["request_id"] == r.headers["X-Request-Id"]


def test_valid_incoming_request_id_is_echoed(client):
    assert (
        client.get("/v1/health/live", headers={"X-Request-Id": "abcDEF_12345"}).headers[
            "X-Request-Id"
        ]
        == "abcDEF_12345"
    )


def test_invalid_incoming_request_id_is_replaced(client):
    rid = client.get("/v1/health/live", headers={"X-Request-Id": "bad id!"}).headers["X-Request-Id"]
    assert rid.startswith("req_")


def test_unhandled_exception_is_generic_500(client_with_boom_route):
    r = client_with_boom_route.get("/v1/boom")
    assert r.status_code == 500 and r.json()["error"] == {
        "code": "INTERNAL_ERROR",
        "message": "Internal error.",
        "details": {},
    }
    assert "Traceback" not in r.text and "secret-in-exception" not in r.text
```
- [x] **Step 2: Run** `pytest tests/unit -v`. Expected: FAIL (imports missing).
- [x] **Step 3: Implement.** Generate the ULID with 48-bit ms time + 80 random bits from `secrets`, Crockford-encoded. The middleware sets the contextvar and the response header. The `client_with_boom_route` fixture adds a route raising `RuntimeError("secret-in-exception")` to a `create_app()` instance with `raise_server_exceptions=False`.
- [x] **Step 4: Run** `pytest -v && mypy && ruff check . && lint-imports`. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M2.2: ids, error model, envelope, request ids"`

### Task 3: Migration 0002 (tenancy tables, RLS, audit immutability, key lookup)

**Files:**
- Create: `infrastructure/migrations/versions/0002_tenancy_kernel.py`, `tests/tenant_isolation/test_rls.py`, `tests/tenant_isolation/test_rls_coverage.py`, `tests/tenant_isolation/test_pool_context.py`

**Interfaces:**
- Produces:
  - tables exactly as in ROADMAP M2: `organisations`, `projects`, `api_keys`, `audit_events`, `idempotency_keys`, with `created_at TIMESTAMPTZ NOT NULL DEFAULT now()` and `updated_at` where listed
  - indexes on `(organisation_id, created_at DESC, id DESC)` for `projects` and `audit_events`
  - `ENABLE` and `FORCE ROW LEVEL SECURITY` with policy `tenant_isolation` on all five tables (`organisations` uses `id = current_setting('app.org_id', true)`)
  - trigger function `forbid_mutation()`: `BEFORE UPDATE OR DELETE ON audit_events`, raising `'audit_events is append-only'`; `REVOKE UPDATE, DELETE ON audit_events FROM gojeta_app`
  - `auth_lookup_api_key(p_prefix TEXT) RETURNS TABLE(key_id TEXT, organisation_id TEXT, secret_hash TEXT, scopes TEXT[], expires_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ)`, `SECURITY DEFINER`, `SET search_path = public`, owned by `gojeta_owner`, `GRANT EXECUTE … TO gojeta_app`
  - downgrade drops everything in reverse order

- [x] **Step 1: Write failing tests** (all run as `gojeta_app` through `tenant_transaction`):

```python
def test_no_context_sees_nothing(seeded):  # seeded: org A and org B, each with one project
    with app_engine().begin() as c:
        assert c.execute(text("SELECT count(*) FROM projects")).scalar() == 0


def test_org_a_cannot_see_org_b(seeded):
    with tenant_transaction(seeded.org_a) as c:
        ids = {r[0] for r in c.execute(text("SELECT id FROM projects"))}
    assert ids == {seeded.project_a}


def test_with_check_blocks_cross_tenant_insert(seeded):
    with pytest.raises(DBAPIError), tenant_transaction(seeded.org_a) as c:
        c.execute(
            text(
                "INSERT INTO projects (id, organisation_id, name, engagement_type, status) "
                "VALUES ('prj_X', :b, 'x', 'red_team', 'active')"
            ),
            {"b": seeded.org_b},
        )


def test_audit_events_append_only(seeded):
    with pytest.raises(DBAPIError), tenant_transaction(seeded.org_a) as c:
        c.execute(text("UPDATE audit_events SET action='x'"))


def test_rls_enabled_and_forced_on_every_tenant_table(migrated_db):
    rows = admin_query("""SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c
        JOIN information_schema.columns k ON k.table_name=c.relname AND k.column_name='organisation_id'
        WHERE c.relkind='r' AND k.table_schema='public'""")
    assert rows and all(r[1] and r[2] for r in rows), rows


def test_pool_context_does_not_leak(seeded):  # engine with pool_size=1, max_overflow=0
    with tenant_transaction(seeded.org_a):
        pass
    with app_engine().begin() as c:  # same physical connection, new transaction
        assert c.execute(text("SELECT current_setting('app.org_id', true)")).scalar() in (None, "")


def test_lookup_function_is_only_bypass(seeded):
    with app_engine().begin() as c:
        rows = c.execute(
            text("SELECT organisation_id FROM auth_lookup_api_key(:p)"), {"p": seeded.key_a_prefix}
        ).all()
    assert [r[0] for r in rows] == [seeded.org_a]
```
- [x] **Step 2: Run** `GOJETA_REQUIRE_DB=1 pytest tests/tenant_isolation -v`. Expected: FAIL (tables missing).
- [x] **Step 3: Implement the migration** with `op.create_table` plus `op.execute` for the RLS, trigger, function and grants. The `seeded` fixture inserts orgs, projects and one API key through `system_transaction()` as owner (use the owner URL for seeding).
- [x] **Step 4: Run** `GOJETA_REQUIRE_DB=1 pytest -v && alembic downgrade base && alembic upgrade head`. Expected: PASS, and the round trip succeeds.
- [x] **Step 5: Commit** `git commit -m "M2.3: tenancy tables with forced RLS, append-only audit, key lookup function"`

### Task 4: Audit service

**Files:**
- Create: `src/gojeta/control_plane/context.py`, `src/gojeta/control_plane/audit/service.py`, `tests/integration/test_audit_service.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class RequestContext: organisation_id: str; actor_type: Literal["api_key","user","operator","service","system"]; actor_id: str; scopes: frozenset[str]; request_id: str; ip: str | None; user_agent: str | None`
  - `record_audit(conn: Connection, ctx: RequestContext, *, action: str, resource_type: str, resource_id: str | None, outcome: Literal["success","denied","error"] = "success", details: Mapping[str, Any] | None = None) -> str` (returns the `aud_` ID). `action` must match `^[a-z_]+\.[a-z_]+$`, else `ValueError`.
  - `list_audit_events(conn, *, page: PageParams, resource_type: str | None, resource_id: str | None, action: str | None, since: datetime | None) -> Page[AuditEventOut]` (`PageParams` and `Page` are defined in Task 6; implement this listing function in Task 6)

- [x] **Step 1: Write the failing test**: `record_audit` inserts a row visible in the same tenant transaction; an invalid action raises `ValueError`; `details` containing a key named `secret`, `password`, `api_key` or `token` is stored with the value `"[REDACTED]"`.
- [x] **Step 2: Run** it. Expected: FAIL.
- [x] **Step 3: Implement** `record_audit` with the redaction of sensitive keys at any nesting depth.
- [x] **Step 4: Run** it. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M2.4: audit service"`

### Task 5: API keys (generation, verification, auth dependency, bootstrap CLI)

**Files:**
- Create: `src/gojeta/control_plane/api_keys/keys.py`, `src/gojeta/control_plane/api_keys/service.py`, `src/gojeta/control_plane/organisations/service.py`, `src/gojeta/api/deps.py`, `tests/unit/test_api_key_format.py`, `tests/security/test_api_key_auth.py`
- Modify: `src/gojeta/cli.py` (add `bootstrap-org`)

**Interfaces:**
- Consumes: `record_audit`, `RequestContext`, `tenant_transaction`, `system_transaction`.
- Produces:
  - `ALL_SCOPES: frozenset[str]` (ROADMAP §1.6)
  - `generate_api_key(env: Literal["dev","test","live"], pepper: bytes) -> GeneratedKey(full_key: str, prefix: str, secret_hash: str)`
  - `verify_api_key(full_key: str, secret_hash: str, pepper: bytes) -> bool` (uses `hmac.compare_digest`)
  - `create_api_key(conn, ctx, *, name: str, scopes: list[str], expires_at: datetime | None) -> tuple[ApiKeyOut, str]`. Unknown scope → `ApiError(VALIDATION_FAILED)`. `admin:killswitch` is rejected unless `ctx.organisation_id` belongs to an org of `kind='gojeta'`.
  - `authenticate(authorization_header: str | None) -> RequestContext`. Raises `ApiError(AUTHENTICATION_REQUIRED, "Authentication required.")` for every failure mode, with an identical message.
  - FastAPI dependencies: `get_context(request) -> RequestContext`; `require_scopes(*scopes: str) -> Callable[..., RequestContext]` (raises `INSUFFICIENT_SCOPE` with `details={"required": [...]}`); `get_tx(ctx) -> Iterator[Connection]` (one `tenant_transaction` per request, commit on success, rollback on exception).
  - `last_used_at` is updated at most once per 60 s per key.
  - CLI: `python -m gojeta.cli bootstrap-org --name NAME --slug SLUG --kind gojeta|customer --key-name NAME` prints JSON `{"organisation_id", "api_key"}` once, with all scopes except `admin:killswitch` (included only for `--kind gojeta`).

- [x] **Step 1: Write failing tests**

```python
def test_key_format():
    k = generate_api_key("test", b"pepper")
    assert re.fullmatch(r"gjk_test_[A-Za-z0-9_-]{43}", k.full_key) and k.prefix == k.full_key[:16]
    assert verify_api_key(k.full_key, k.secret_hash, b"pepper") and not verify_api_key(k.full_key, k.secret_hash, b"other")

@pytest.mark.parametrize("header", [None, "", "Bearer", "Basic abc", "Bearer gjk_test_short", "Bearer " + "x"*60])
def test_malformed_auth_is_401(api, header): ...

def test_wrong_secret_same_prefix_is_401_like_unknown(api, seeded):
    forged = seeded.key_a[:16] + "A" * (len(seeded.key_a) - 16)
    r1 = api.get("/v1/projects", headers={"Authorization": f"Bearer {forged}"})
    r2 = api.get("/v1/projects", headers={"Authorization": "Bearer gjk_test_" + "B"*43})
    assert r1.status_code == r2.status_code == 401 and r1.json()["error"] == r2.json()["error"]

def test_revoked_and_expired_keys_are_401(api, seeded): ...
def test_missing_scope_is_403(api, seeded_readonly_key):
    r = api.post("/v1/projects", json={...}, headers=auth(seeded_readonly_key) | {"Idempotency-Key": "k1"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
def test_key_secret_never_logged(api, seeded, caplog): # full key absent from caplog.text after any request
```
- [x] **Step 2: Run** `GOJETA_REQUIRE_DB=1 pytest tests/unit/test_api_key_format.py tests/security/test_api_key_auth.py -v`. Expected: FAIL.
- [x] **Step 3: Implement.** Use `secrets.token_bytes(32)` with base64url and no padding. Lookup: `system_transaction()` → `auth_lookup_api_key(prefix)` → verify → expiry/revocation checks → `RequestContext`. A failed verify against a known prefix writes an audit event `api_key.auth_failed` (outcome `denied`) in that org.
- [x] **Step 4: Run** the full suite. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M2.5: API key auth, scopes, bootstrap CLI"`

### Task 6: Pagination and Projects API

**Files:**
- Create: `src/gojeta/common/pagination.py`, `src/gojeta/control_plane/projects/service.py`, `src/gojeta/api/routes/projects.py`, `src/gojeta/api/routes/organisations.py`, `tests/integration/test_projects_api.py`, `tests/tenant_isolation/test_projects_cross_tenant.py`

**Interfaces:**
- Produces:
  - `encode_cursor(created_at: datetime, id: str) -> str`; `decode_cursor(cursor: str) -> tuple[datetime, str]` (raises `ApiError(BAD_REQUEST)` on garbage)
  - `PageParams(limit: int = Query(50, ge=1, le=200), cursor: str | None = None)`; `Page[T](items: list[T], next_cursor: str | None)`
  - `ProjectCreate(name: str 1..200, engagement_type: EngagementType, starts_on: date | None, ends_on: date | None)` with `model_config = ConfigDict(extra="forbid")`. An unknown field such as `organisation_id` gives 422 `VALIDATION_FAILED`.
  - `ProjectUpdate`: all of the above optional, plus `status`. `ends_on < starts_on` gives 422.
  - Routes: `POST /v1/projects` (201, scope `projects:write`, idempotent — wire in Task 7; until then accept and ignore the header), `GET /v1/projects`, `GET /v1/projects/{project_id}`, `PATCH /v1/projects/{project_id}`, `GET /v1/organisations/current`. Every write calls `record_audit` (`project.created`, `project.updated`) in the same transaction.

- [x] **Step 1: Write failing tests**: create → get → patch → list round trip; 120 projects with `limit=50` give pages of 50/50/20, no duplicates, and the last `next_cursor` is null; `limit=201` gives 422; a garbage cursor gives 400.
  - `test_body_organisation_id_is_ignored`: a POST including `organisation_id` gives 422 (`extra="forbid"`).
  - `test_cross_tenant_get_patch_is_404`: org A's key, org B's project ID, GET and PATCH both 404 with the identical body to a non-existent ID.
  - `test_audit_failure_rolls_back_project_create`: monkeypatch `record_audit` to raise; the POST returns 500 and the project count is unchanged.
- [x] **Step 2: Run** them. Expected: FAIL.
- [x] **Step 3: Implement** the services with SQLAlchemy Core queries. The keyset condition is `(created_at, id) < (:c, :i)`.
- [x] **Step 4: Run** the full suite. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M2.6: pagination, projects and organisation endpoints"`

### Task 7: Idempotency

**Files:**
- Create: `src/gojeta/control_plane/idempotency/service.py`, `tests/integration/test_idempotency.py`
- Modify: `src/gojeta/api/routes/projects.py` (wrap POST)

**Interfaces:**
- Produces:
  - `run_idempotent(conn, ctx, *, key: str | None, method: str, path: str, body: bytes, handler: Callable[[], tuple[int, dict[str, Any]]]) -> tuple[int, dict[str, Any]]`
  - Behaviour:
    - Missing key → `ApiError(BAD_REQUEST, details={"header": "Idempotency-Key"})`.
    - Key longer than 128 chars → `VALIDATION_FAILED`.
    - The request hash is `sha256(method|path|body)`. The service first does `INSERT … ON CONFLICT DO NOTHING` for a placeholder row with `response_status NULL`, in a **separate committed transaction**, so a concurrent request sees it.
    - Existing row with a different hash → `IDEMPOTENCY_KEY_REUSED`.
    - Existing row with a NULL status → `CONFLICT` ("request in progress").
    - Existing complete row → stored response returned.
    - After the handler succeeds, the status and body are stored. If the handler raises, the placeholder is deleted.
  - Rows older than 24 h are ignored (treated as absent) and cleaned by a CLI command `python -m gojeta.cli purge-idempotency`.

- [x] **Step 1: Write failing tests**:
  - same key and body twice: same status and body, one project row
  - same key, different body: 409 `IDEMPOTENCY_KEY_REUSED`
  - missing header: 400
  - `test_concurrent_same_idempotency_key_creates_one`: two threads POST at once (the handler sleeps 0.2 s via monkeypatch); exactly one project row; responses are `{201, 201}` or `{201, 409 CONFLICT}`
  - keys are scoped per org: the same key in orgs A and B creates two projects
- [x] **Step 2: Run** them. Expected: FAIL.
- [x] **Step 3: Implement** it and apply it to `POST /v1/projects`.
- [x] **Step 4: Run** the full suite. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M2.7: idempotency keys"`

### Task 8: API key and audit-event endpoints

**Files:**
- Create: `src/gojeta/api/routes/api_keys.py`, `src/gojeta/api/routes/audit_events.py`, `tests/integration/test_api_keys_api.py`, `tests/integration/test_audit_events_api.py`

**Interfaces:**
- Produces:
  - `POST /v1/api-keys` (scope `api_keys:admin`, idempotent): request `{name, scopes, expires_at?}`, response 201 `{id, name, prefix, scopes, expires_at, created_at, api_key}`. `api_key` is present **only** in this response.
  - `GET /v1/api-keys`: never includes `secret_hash` or `api_key`.
  - `POST /v1/api-keys/{key_id}/revoke`: sets `revoked_at`, audit `api_key.revoked`. Revoking twice returns 409 `INVALID_STATE_TRANSITION`. A key cannot revoke itself (409 `CONFLICT`), which prevents lock-out.
  - `GET /v1/audit-events` (scope `audit:read`): filters `resource_type`, `resource_id`, `action`, `since`; paginated.

- [x] **Step 1: Write failing tests**:
  - a created key works immediately; after revoke it gets 401
  - the list never contains the strings `secret_hash` or `gjk_` beyond the prefix
  - a new key cannot be granted scopes the caller doesn't have (403 `INSUFFICIENT_SCOPE`)
  - audit events list shows `project.created` and `api_key.created`, filters work, and the list is cross-tenant isolated
- [x] **Step 2: Run** them. Expected: FAIL.
- [x] **Step 3: Implement** the endpoints.
- [x] **Step 4: Run** the full suite. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M2.8: api key management and audit event endpoints"`

### Task 9: OpenAPI export, docs, status

**Files:**
- Modify: `src/gojeta/cli.py` (add `export-openapi`), `README.md`, `docs/plan/STATUS.md`, `.github/workflows/ci.yml`
- Create: `docs/api/openapi.json`, `tests/contract/test_openapi_snapshot.py`

**Interfaces:**
- Produces: `python -m gojeta.cli export-openapi [--out PATH]` writes deterministic JSON (`sort_keys=True, indent=2`).

- [x] **Step 1: Write the failing test**: the generated OpenAPI equals the committed `docs/api/openapi.json`, and it contains every M2 path. A mismatch message says "run `python -m gojeta.cli export-openapi`".
- [x] **Step 2: Run** it. Expected: FAIL.
- [x] **Step 3: Implement** the export and commit the generated file. Add a README section "Bootstrapping a dev org" (CLI usage) and an "API" section linking `/v1/docs`. Update STATUS (M2 done, test counts).
- [x] **Step 4: Run** all quality gates (ROADMAP §1.9). Expected: all PASS. Paste the counts into the PR description.
- [x] **Step 5: Commit** `git commit -m "M2.9: openapi export and drift test, docs"` and open the PR "M2: Tenancy kernel".

---

## Exit checklist (ROADMAP M2)
- [x] Cross-tenant read, list and modify gives 404 or absence (Tasks 3, 6)
- [x] Audit is append-only for `gojeta_app` (Task 3)
- [x] No-context queries return zero rows (Task 3)
- [x] RLS coverage test is green (Task 3)
- [x] Revoked or expired key gets 401; missing scope gets 403 (Task 5)
- [x] Idempotency replay, reuse and concurrency (Task 7)
- [x] Migrations go up, down and up (Task 3)
- [x] OpenAPI lists every endpoint (Task 9)

## Deviations from the plan (controller rulings)
- R15: `run_idempotent` was replaced by `claim` / `complete` / `release` plus an `Idem` dependency, so the claim happens before the request transaction.
- R5: `GET /v1/audit-events` paginates by `occurred_at` (not `created_at`).
- R16: replaying an API-key creation returns `api_key: null`; the key is shown once.
- R14: migration 0003 adds owner purge policies so `purge-idempotency` can delete expired rows.
- R21: migration 0004 (`kernel_hardening`) revokes UPDATE/DELETE on `organisations` from `gojeta_app` (column-level UPDATE on name, policy, updated_at only) so a tenant cannot rewrite `kind`.
- R22: revoking a key requires the target's scopes to be a subset of the caller's (403 INSUFFICIENT_SCOPE); order: 404, self 409, already revoked 409, subset 403.
- R23: revoked/expired keys audit `api_key.auth_failed` (reason), and 403 INSUFFICIENT_SCOPE audits `authz.denied`, each in its own committed transaction.
- R24: minor hardening in 0004 and code: `api_keys` list index, `alembic_version` revoked from the app role, `hide_parameters=True`, `complete()` guards on claim ownership, `create_api_key` requires `grantor_scopes`, db-bootstrap revokes CREATE on public from PUBLIC.
- Task 9: no PR is opened by the implementer; the controller opens it after the whole-branch review.
