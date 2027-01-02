# Gojeta

API-first, connector-based, provider-neutral **AI assurance platform** for LLM, RAG and agent systems. Gojeta connects to the AI systems customers already run, assesses them through authorised, isolated execution, and returns evidence-backed findings and reports.

> **Status:** M0 to M2 are done; M3 (connector contract, secret store, safe egress) is in review. M3 adds no HTTP endpoints. See [`docs/plan/STATUS.md`](docs/plan/STATUS.md).

## For agents and contributors: start here
1. [`AGENTS.md`](AGENTS.md): rules, reading order, quality gates, when to stop and ask.
2. [`docs/plan/STATUS.md`](docs/plan/STATUS.md): current state and the next milestone.
3. [`docs/plan/ROADMAP.md`](docs/plan/ROADMAP.md): the master plan, milestones M0–M16, decision-complete.
4. [`docs/plan/milestones/`](docs/plan/milestones/): task-level TDD plans (M0–M2 done; M3 is in review).
5. [`docs/adr/`](docs/adr/README.md): frozen decisions G-ADR-001..014 and amendments G-ADR-015 onward.
6. [`docs/architecture/baseline-v1.0.md`](docs/architecture/baseline-v1.0.md): the frozen architecture baseline.
7. [`docs/architecture/plan-audit-2026-12-17.md`](docs/architecture/plan-audit-2026-12-17.md): audit of the baseline and where each recommendation is addressed.

## Architecture in one paragraph
A modular-monolith **control plane** (FastAPI + PostgreSQL with forced row-level security) manages tenants, connectors, AI systems, authorisations, assessments, findings, evidence and reports. It dispatches **signed, narrowly scoped jobs** through Redis to **isolated workers**, in Gojeta Cloud now and on a customer-side runner in v0.2. Workers call customer systems through typed **connectors** behind an SSRF-guarded egress client, enforce authorisation limits and an emergency stop, and return trials and evidence. The **assurance engine** turns them into reviewed findings and signed, versioned reports.

## Repository layout
```
src/gojeta/          Python package (one distribution; boundaries enforced by import-linter)
  api/               FastAPI /v1
  common/            shared utilities (imports nothing else from gojeta)
  control_plane/     tenancy, registry, assessments, findings, evidence, reporting
  connectors/        connector contract and implementations
  assurance/         test library, detectors, normalisation, risk
  execution/         workers and job protocol (never imports control_plane or api)
apps/web/            Next.js workbench
infrastructure/      migrations (Alembic); docker and deployment arrive later
docs/                plan, ADRs, architecture
tests/               unit, integration, contract, security, tenant_isolation, end_to_end
```

## Local setup
```bash
cp .env.example .env                    # set local passwords (DB, API key pepper, REDIS_*_PASSWORD)
docker compose up -d postgres redis     # Redis runs with per-service ACL users; see .env.example
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m gojeta.cli db-bootstrap       # create gojeta_owner / gojeta_app roles (uses DATABASE_ADMIN_URL)
alembic upgrade head                    # runs as gojeta_owner (MIGRATION_DATABASE_URL)
uvicorn gojeta.api.app:app --reload     # http://localhost:8000/v1/health/ready, docs at /v1/docs
pnpm install && pnpm --filter web dev   # http://localhost:3000
```

## Running the full stack (M4)
One image (`infrastructure/docker/Dockerfile`) runs four services: `api`, `worker`, `ingestor` and `scheduler`.
```bash
python -m gojeta.cli gen-job-keys >> .env   # job signing and worker grant keys (untracked .env only)
# also set GOJETA_SECRET_KEK and the five REDIS_*_PASSWORD values in .env
docker compose up -d postgres redis
python -m gojeta.cli db-bootstrap && alembic upgrade head   # from the host; services never get the owner URL
docker compose up -d --build api worker ingestor scheduler
```
The worker joins only the `queue` and `egress` networks and has no database settings, runs as uid 10001 with a read-only root filesystem, and has no capabilities. Ports bind to 127.0.0.1. Check the isolation with `GOJETA_COMPOSE_TEST=1 pytest -m compose tests/security/test_compose_isolation.py`; deployment requirements are in [docs/operations/worker-isolation.md](docs/operations/worker-isolation.md). Kill switches (set and clear with `redis-cli` as the Redis `admin` user) and Redis persistence: [docs/operations/kill-switch.md](docs/operations/kill-switch.md).

Metrics: set `GOJETA_METRICS_TOKEN` to enable the API's `GET /metrics` (it answers 404 without one). The worker, ingestor and scheduler serve metrics only on the internal `queue` network. `docker compose --profile observability up -d` adds Prometheus and Grafana (set `GRAFANA_ADMIN_PASSWORD`; Grafana listens on 127.0.0.1:3000 with a provisioned "Gojeta overview" dashboard). See [docs/operations/observability.md](docs/operations/observability.md).

## Bootstrapping a dev org
After `alembic upgrade head`, create an organisation and its first API key:
```bash
python -m gojeta.cli bootstrap-org --name "Acme Dev" --slug acme-dev --kind customer --key-name dev
# {"organisation_id": "org_...", "api_key": "gjk_dev_..."}
```
The key is printed once and never stored in clear; copy it now. `--kind gojeta` also grants the killswitch scope. Use it as `Authorization: Bearer gjk_dev_...`.

## Connectors
A connector is a class that implements `AssuranceConnector` (`gojeta.connectors.base.contract`) and registers itself with `gojeta.connectors.registry.register`. To add one:
1. Put it under `src/gojeta/connectors/<family>/`, declare `connector_type`, a semver `version`, `family`, a `config_model` that forbids unknown fields, `required_permissions` and `limitations`, and register it at import time.
2. Make every outbound call through `ctx.http` (`gojeta.common.net.SafeHttpClient`). Never import `httpx` or `requests`; `tests/unit/test_no_direct_http.py` fails if you do. Take the credential only from `ctx.credential`, pass `ctx.sleep` to `with_retries`, and import nothing from `control_plane`, `api` or `execution`.
3. Add a harness entry to `HARNESSES` in `tests/contract/test_connector_contract.py`. A registered connector without an entry fails the contract suite.

Built-in connectors: `llm.openai_compatible` and `llm.anthropic_messages` (native Messages API: `x-api-key`, `anthropic-version`; no streaming, tools or vision).

The fake targets are Starlette apps, `tests/fixtures/targets/fake_openai.py` and `fake_anthropic.py`: `make_app("rate_limit")` (behaviours are listed in their docstrings), served in memory with `httpx.ASGITransport` through a `SafeHttpClient`; see `tests/conftest.py` (`fake_http`, `fake_anthropic_http`). Tests open no sockets and never wait for backoff.
`LocalEncryptedSecretStore` is for development and CI and refuses `GOJETA_ENV=live`.

`scripts/live_smoke.py` is a manual, keyless connectivity probe against the real Anthropic API: it expects a 401 `authentication_error` and checks that the connector maps it to `ConnectorAuthError`. It sends no key, is never collected by pytest and never runs in CI. Run it only with the owner's go-ahead.

## API
Interactive docs: `/v1/docs` (schema at `/v1/openapi.json`; committed snapshot in `docs/api/openapi.json`).
- Success: `{"data": ..., "meta": {"request_id": "req_...", "api_version": "v1"}}`. Errors: `{"error": {"code", "message", "details"}, "meta": {"request_id"}}`.
- Auth: `Authorization: Bearer gjk_...`. Cross-tenant access returns 404 `NOT_FOUND`.
- `POST /v1/projects`, `POST /v1/api-keys`, `POST /v1/ai-systems` and `POST /v1/ai-systems/{id}/components` require an `Idempotency-Key` header (1-128 chars, kept 24 h). Same body replays the response with `Idempotent-Replayed: true`; a different body gives 409 `IDEMPOTENCY_KEY_REUSED`; a request still in flight gives 409 `CONFLICT`. Replaying an API-key creation returns `api_key: null` because the key is shown once.
- Lists use cursor pagination: `limit` (default 50, max 200) and `cursor`.
- Clean up expired idempotency rows with `python -m gojeta.cli purge-idempotency`.
- After changing the API, regenerate the snapshot with `python -m gojeta.cli export-openapi` (needs no database); a contract test fails on drift.

## AI system registry (M5)
An AI system (`/v1/ai-systems`, scopes `systems:read` / `systems:write`) belongs to a project and holds components: `llm`, `retriever`, `vector_store`, `agent`, `tool`, `data_source`. A `tool` needs an `agent` parent; trees are at most 5 deep and 50 components. A component may link a connector of a fitting family in the same project, by `connector_id` only.
- Every change writes a numbered, immutable snapshot (`GET /v1/ai-systems/{id}/versions[/{n}]`) and an audit event in the same transaction. A PATCH that changes nothing writes nothing.
- Systems are retired with `PATCH {"status": "retired"}`, never deleted; components can be deleted once they have no children.
- Component `config` must not hold credentials: keys such as `api_key` or `*_token` are rejected with 422. Credentials belong on a connector.

## Checks (CI runs all of these)
```bash
ruff check . && mypy && lint-imports && pytest
pnpm --filter web lint && pnpm --filter web typecheck && pnpm --filter web build
```
Plus a migration round trip against Postgres and a gitleaks full-history secret scan.

## Licence
Apache-2.0 (see `LICENSE`).
