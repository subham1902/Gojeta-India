# AGENTS.md: working on Gojeta

This file is for any coding agent (Claude Code, Codex, others) or human picking up the work. Read it fully before you change anything.

## 1. Read in this order
1. `docs/plan/STATUS.md`: what is done, what is in progress, and the next task.
2. `docs/plan/ROADMAP.md` §1 (global constraints) and the section for the current milestone.
3. `docs/adr/README.md`, plus every ADR the milestone mentions. ADRs G-ADR-015 onward amend the baseline.
4. `docs/architecture/baseline-v1.0.md`: the frozen baseline (the "why").
5. The milestone's task plan in `docs/plan/milestones/`, if one exists.

## 2. Picking up work
- Take the first milestone in `STATUS.md` marked `next` or `in progress`. Never skip ahead past a milestone whose exit criteria are unmet. Never start a milestone whose G-ADR-019 decision is still open: write the ADR proposal and ask the human instead.
- If the milestone has no task plan yet, write one first in `docs/plan/milestones/MNN-<slug>.md`. Use `M02-tenancy-kernel.md` as the template (header, Global Constraints, Review Focus, File Structure, tasks with Interfaces and TDD steps, exit checklist). Get it reviewed, by the human or a PR, before implementing.
- Work on a branch `claude/mNN-<slug>` (or `<agent>/mNN-<slug>`). Open one draft PR per milestone, or per task group for big milestones. Keep `main` green.

## 3. Hard rules (from the baseline; non-negotiable)
- Frozen decisions G-ADR-001..014 and accepted ADRs are constraints. To change one, write a new ADR (context, decision, alternatives, impact/migration) and get human approval. Never silently redesign.
- **TDD:** write the failing test, see it fail, implement, see it pass, commit.
- **No fabrication:** of integrations, credentials, test results, security guarantees or compliance status. Never claim "done" without running the gates below and pasting the real output into the PR.
- **No secrets** in git, logs, errors, evidence or reports. gitleaks runs in CI.
- **No real LLM or customer endpoints in CI.** Use the fake targets in `tests/fixtures/targets/`.
- **Tenant isolation:**
  - every tenant table has `organisation_id`, plus `ENABLE` and `FORCE` RLS
  - cross-tenant access returns 404
  - never trust a caller-supplied organisation ID
  - set `app.org_id` only transaction-locally
- **Module boundaries:** enforced by `lint-imports`. `gojeta.execution` never imports `gojeta.control_plane` or `gojeta.api`. Don't weaken a contract to make code compile; fix the design.
- **Outbound HTTP** to customer-controlled URLs only through `gojeta.common.net.SafeHttpClient` (from M3).
- Framework references (OWASP, CERT-In, ISO, DPDP, ATLAS) must be verified against their source before they are used in anything client-facing.

## 4. Quality gates (run before every push)
```bash
ruff check . && mypy && lint-imports && pytest
alembic upgrade head && alembic downgrade base && alembic upgrade head   # needs Postgres (docker compose up -d)
pnpm --filter web lint && pnpm --filter web typecheck && pnpm --filter web build
```
CI runs all of these plus a gitleaks full-history scan.

## 5. Environment
```bash
cp .env.example .env
docker compose up -d                     # postgres, redis (more services are added by later milestones)
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
pnpm install
```
Python package: `src/gojeta/`. Web: `apps/web/`. Migrations: `infrastructure/migrations/`. Tests: `tests/{unit,integration,contract,security,tenant_isolation,end_to_end}`.

## 6. When you finish a task or milestone
- Tick the boxes in the milestone plan and update `docs/plan/STATUS.md` (status, PR link, test counts, open issues).
- Add or adjust ADRs for any material decision. Regenerate `docs/api/openapi.json` if the API changed (from M2).
- In the PR description list each exit criterion and the test or command that proves it.

## 7. When to stop and ask the human
- A decision listed in G-ADR-019 is due.
- An accepted ADR or the baseline appears wrong.
- Anything needs real credentials, real customer data, money or outward-facing actions (publishing packages, DNS, cloud resources).
- A test can only pass by weakening a security control.

## 8. Current state and next steps (handoff; OVERWRITE this section after every step, never append)
_Last updated: 1 Jan 2027, after M4 task 8._

- **Milestone:** M4 (execution skeleton, authorisations, connector lifecycle). Tasks 1-8 of 10 done. Plan: `docs/plan/milestones/M04-execution-skeleton.md` (its "Pre-flight review amendments" are binding; per-task notes are under "Deviations from ROADMAP").
- **Branches:** `claude/m04-execution-skeleton` (draft PR #10). Each task is a stacked PR from `claude/project-thread-dgae0j` into it; merge the task-8 PR before starting task 9. Never merge into `main`. Don't push to the M4 branch directly: use a PR.
- **Built so far:** job protocol, grants and result models (`common/jobs`), Redis Streams queue, authorisations, connectors API and dispatcher, the worker (`execution/worker.py`), the result ingestor with expiry sweep and poison-result cap (`control_plane/jobs/ingestor.py`), the health scheduler (`control_plane/scheduler.py`), migration 0007, containers and Compose isolation (`compose.yml`, `infrastructure/`, CI job `compose-isolation`). Task 8: `connectors/llm/anthropic_messages.py` (`llm.anthropic_messages`), shared helpers in `connectors/llm/_common.py`, fake target `tests/fixtures/targets/fake_anthropic.py`, contract harness entry, `scripts/live_smoke.py` (keyless; never in CI).
- **Next task: 9, metrics.** `common/metrics.py`, `/metrics` route, API middleware (route template, method, status class, latency), worker counters and metrics server on `GOJETA_METRICS_PORT`, expose `ResultIngestor.metrics` and `HealthScheduler.metrics`, Prometheus and Grafana under the `observability` Compose profile, planted-secret test on the metrics output; rerun the compose job. Read the Task 9 section and its amendments.
- **Then:** 10 (docs, OpenAPI regeneration, exit checklist with proofs in PR #10).
- **Local setup:** without Docker: `service postgresql start`, `redis-server --daemonize yes --save "" --bind 127.0.0.1`, role `gojeta` (superuser, password from `.env.example`), `cp .env.example .env`, `set -a; . ./.env; set +a; python -m gojeta.cli db-bootstrap`. Or `docker compose up -d postgres redis` (start `dockerd` if needed; set the five `REDIS_*_PASSWORD` values in `.env` and point host `REDIS_URL` at `redis://admin:<pw>@localhost:6379/0`). Then the gates in section 4. CI has no `GOJETA_SECRET_KEK` and sets `GOJETA_ENV=test`: tests must override the secret store and not assume `dev`. The owner role reads `connectors`/`connector_jobs` across orgs: filter `owner_sql` queries by `organisation_id`. Building the image behind a TLS-inspecting proxy: `docker build --secret id=ca,src=<ca-bundle> ...`.
- **Open decisions for the human:** (1) review the third IDs-only RLS bypass `ingestor_list_expired_jobs()` (G-ADR-024 item 5); (2) go-ahead to run `scripts/live_smoke.py` against the real API (no key; needs direct egress). Neither blocks task 9. See `docs/plan/STATUS.md` for open issues.
