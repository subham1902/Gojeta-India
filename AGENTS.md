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
_Last updated: 1 Jan 2027, after the M4 final whole-branch review fixes (branch `claude/m04-final-fixes`)._

- **Milestone:** M4 (execution skeleton, authorisations, connector lifecycle) is **in review**: all 10 tasks done, and the final whole-branch review findings are fixed on `claude/m04-final-fixes` (from `claude/m04-execution-skeleton` at db4e5eb; not pushed or merged yet). Plan: `docs/plan/milestones/M04-execution-skeleton.md` (Deviations lists the fixes). One exit item is still open: the keyless live Anthropic probe has to run from a machine with direct egress.
- **Final fixes:** a discarded validate result never leaves a connector in `validating` (C1). `claim()` reads one stream at a time and hands back extra entries with `XCLAIM` (I1). Health results refused by kill switches, revocation markers or the authorisation's own limits are not health failures (I2). The Anthropic health check uses the models-endpoint fallback and charges its tokens (I3). Kill-switch runbook `docs/operations/kill-switch.md` and Redis AOF in Compose (I4). Also: a real WorkerSettings no-`.env` test, the API queue cached, the api `XADD` limited to `jobs:connector.validate`, and the live probe names TLS, connect and DNS failures. Report: `.superpowers/sdd/M04-execution-skeleton/final-fix-report.md`.
- **Branches:** `claude/m04-final-fixes` → `claude/m04-execution-skeleton` (draft PR #10 into `main`). Never merge into `main` without the owner: merging PR #10 is the owner's call. The repo is `subham1902/Gojeta-India`.
- **Next:** (1) push `claude/m04-final-fixes` and open a PR into `claude/m04-execution-skeleton` (the owner or coordinator decides); (2) the owner reviews PR #10; (3) run `python scripts/live_smoke.py` (no key) from a host with direct egress and paste its JSON output into PR #10; (4) then M5 (unified AI system registry): write `docs/plan/milestones/M05-<slug>.md` from the ROADMAP M5 section (template: `M02-tenancy-kernel.md`) and get it reviewed before implementing.
- **Local setup:** without Docker: `service postgresql start`, `redis-server --daemonize yes --save "" --bind 127.0.0.1`, role `gojeta` (superuser, password from `.env.example`), `cp .env.example .env`, `set -a; . ./.env; set +a; python -m gojeta.cli db-bootstrap`. Full stack: start `dockerd` if needed; `.env` (or a throwaway env file via `COMPOSE_ENV_FILES`) needs the five `REDIS_*_PASSWORD`, job keys from `gen-job-keys` and the KEK; the `observability` profile also needs `GOJETA_METRICS_TOKEN` and `GRAFANA_ADMIN_PASSWORD`. Rebuild `gojeta:dev` after code changes, then `docker compose --profile observability up -d` and `GOJETA_COMPOSE_TEST=1 pytest -m compose tests/security/test_compose_isolation.py`. Redis now persists to the `redisdata` volume (`down -v` clears it). Behind a TLS-inspecting proxy build with `docker build --network host --build-arg HTTPS_PROXY=$HTTPS_PROXY --secret id=ca,src=<ca-bundle> -t gojeta:dev -f infrastructure/docker/Dockerfile .`. CI has no `GOJETA_SECRET_KEK` and sets `GOJETA_ENV=test`. The owner role reads `connectors`/`connector_jobs` across orgs: filter `owner_sql` queries by `organisation_id`.
- **Owner decisions (1 Jan 2027):** third IDs-only RLS bypass `ingestor_list_expired_jobs()` accepted; one keyless live probe run allowed. From the cloud sandbox the probe fails closed (egress re-signs TLS; now reported as `tls_verification_failed`), so it still needs a run from a machine with direct egress.
