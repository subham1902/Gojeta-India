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
_Last updated: 2 Jan 2027, after M5 implementation was pushed (PR #31)._

- **Milestone:** M5 (unified AI system registry) is implemented on branch `claude/project-thread-f8krqj`, draft [PR #31](https://github.com/subham1902/Gojeta-India/pull/31). It contains PR #29 (plan, owner decisions, task 1) plus tasks 2 to 5, and supersedes #29. All gates pass locally (1202 passed) and CI is green (api, web, secrets, compose-isolation). Waiting on the owner's review and merge; never merge it yourself.
- **If CI or review asks for changes:** fix on that branch. The plan's "Deviations" section lists what was decided during implementation.
- **M4 leftover:** run `python scripts/live_smoke.py` (no key) once from a host with direct, uninspected egress and paste the output into `docs/plan/STATUS.md`; expected `passed: true`, status 401, `authentication_error`. The cloud sandbox re-signs TLS, so it fails closed there.
- **Next milestone after M5 merges: M6 (assessments and execution engine).** Blocked on G-ADR-022 (build vs integrate the test library): write the ADR proposal and ask the owner before planning M6. M6 must pin in-scope connectors' `updated_at` (or a hash of their non-secret config) at approval, and add `ON DELETE RESTRICT` FKs to components (owner decisions, 1 Jan 2027).
- **Owner decisions in force:** Redis Streams queue (G-ADR-024); no Anthropic API key anywhere; the IDs-only RLS bypass `ingestor_list_expired_jobs()` is accepted; Redis AOF in Compose, production durability in M9; operator kill-switch endpoint in M8 (until then `docs/operations/kill-switch.md`); M5 owner decisions 1 to 3 in the M5 plan.
- **Local setup without Docker** (the cloud sandbox): start PostgreSQL 16 with `initdb` and `pg_ctl` (superuser `gojeta`, password from `.env.example`), run `redis-server`, then `python -m gojeta.cli db-bootstrap` and `alembic upgrade head`. Add `GOJETA_SECRET_KEK` and the `gen-job-keys` output to `.env`. Otherwise see section 5 and `docs/operations/worker-isolation.md`.
