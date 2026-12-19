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
_Last updated: 19 Dec 2026, after M4 task 5 review fixes (69b0e88)._

- **Milestone:** M4 (execution skeleton, authorisations, connector lifecycle). Tasks 1-5 of 10 done. Plan: `docs/plan/milestones/M04-execution-skeleton.md` (its "Pre-flight review amendments" are binding; per-task deviations are under "Deviations from ROADMAP").
- **Branches:** `claude/m04-execution-skeleton` (draft PR #10). Work directly on it, or open a PR into it. Task 5 (PR #12) is merged and its review fixes are in 69b0e88: 2 s Redis socket timeouts in the worker, `with_url_guard` composes (it can only narrow), slot accounting in Lua, and budget exhaustion reported as `limit_exceeded`.
- **Built so far:** job protocol and grants (`common/jobs`), Redis Streams queue, authorisations, connectors API and dispatcher (`control_plane/connectors`, `control_plane/jobs/dispatcher.py`: `record_job` then `Dispatcher.dispatch` after commit; every covered validate clears a `suspended` kill-switch marker before resolving the credential, b42c68a), and the worker (`execution/worker.py`: verify, nonce, kill switches, single-use grant, concurrency slot, `AuthorisedLimitGuard`, allowlist URL guard via `SafeHttpClient.with_url_guard`, scrubbed results on the `results` stream).
- **Next task: 6, result ingestor + health scheduler.** Consume `results` with `RedisStreamsQueue.read_results`; apply each result in one `tenant_transaction` (`UPDATE connector_jobs ... WHERE status='issued' RETURNING`, then lock the connector, then `lifecycle.next_status`); `job_ok` only if `validation.ok` and the type's `required_capabilities` are present; discard on revoked connector or authorisation; expiry sweep for `issued` jobs past `expires_at + 60 s`. Scheduler: migration 0007 `SECURITY DEFINER` lookup, then `record_job` + `dispatch` with an `actor_type="service"` context. End-to-end test through `tests/worker_proc.py`.
- **Then:** 7 (containers and network isolation), 8 (Anthropic connector with a keyless live probe: owner decision, no API key), 9 (metrics), 10 (docs and exit).
- **Local setup:** `docker compose up -d` (if the Docker daemon is down: start `dockerd`), or without Docker: `service postgresql start`, `redis-server --daemonize yes --save ""`, create role `gojeta` (superuser, password from `.env.example`), `cp .env.example .env`, `set -a; . ./.env; set +a; python -m gojeta.cli db-bootstrap`. Then the gates in section 4. CI has no `GOJETA_SECRET_KEK` and sets `GOJETA_ENV=test`: tests must override the secret store and not assume `dev`.
- **Open decisions for the human:** none blocking task 6. See `docs/plan/STATUS.md` for open issues.
