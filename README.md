# Gojeta

API-first, connector-based, provider-neutral **AI assurance platform** for LLM, RAG and agent systems. Gojeta connects to the AI systems customers already run, assesses them through authorised, isolated execution, and returns evidence-backed findings and reports.

> **Status:** M0 (foundation) and M1 (repo hardening) are done. Next: **M2, tenancy kernel**. Only health endpoints exist so far. See [`docs/plan/STATUS.md`](docs/plan/STATUS.md).

## For agents and contributors: start here
1. [`AGENTS.md`](AGENTS.md): rules, reading order, quality gates, when to stop and ask.
2. [`docs/plan/STATUS.md`](docs/plan/STATUS.md): current state and the next milestone.
3. [`docs/plan/ROADMAP.md`](docs/plan/ROADMAP.md): the master plan, milestones M0–M16, decision-complete.
4. [`docs/plan/milestones/`](docs/plan/milestones/): task-level TDD plans (M2 is ready to execute).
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
cp .env.example .env                    # set local passwords (DB admin, owner, app, API key pepper)
docker compose up -d                    # postgres + redis
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m gojeta.cli db-bootstrap       # create gojeta_owner / gojeta_app roles (uses DATABASE_ADMIN_URL)
alembic upgrade head                    # runs as gojeta_owner (MIGRATION_DATABASE_URL)
uvicorn gojeta.api.app:app --reload     # http://localhost:8000/v1/health/ready, docs at /v1/docs
pnpm install && pnpm --filter web dev   # http://localhost:3000
```

## Checks (CI runs all of these)
```bash
ruff check . && mypy && lint-imports && pytest
pnpm --filter web lint && pnpm --filter web typecheck && pnpm --filter web build
```
Plus a migration round trip against Postgres and a gitleaks full-history secret scan.

## Licence
Apache-2.0 (see `LICENSE`).
