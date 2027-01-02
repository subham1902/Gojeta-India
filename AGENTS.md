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
pnpm --filter web lint && pnpm --filter web typecheck && pnpm --filter web check:api && pnpm --filter web test && pnpm --filter web build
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
_Last updated: 2 Jan 2027, after M11 was pushed to PR #32._

- **Owner's instruction in force (2 Jan 2027):** build M6 to M11 (plus M11A, below) without asking, then report what is built and what remains. Plan: `docs/plan/milestones/JOURNEY-M06-M11.md`. Provisional decisions: G-ADR-027, G-ADR-028 (amended in M8 and M9) and G-ADR-029. Don't stop for G-ADR-019 items in this stretch; record them as provisional. Never merge.
- **Branches:** M5 is PR #31 (`claude/project-thread-f8krqj`, unmerged). M6 onward is stacked on it in draft PR #32 (`claude/project-thread-x4ag7v`).
- **Done:** M6 to M11. M10: `rag.http_retrieval`, RAG procedures (`src/gojeta/execution/procedures.py`), `rag-baseline`. M11: `agent.http` (`src/gojeta/connectors/agent/`), agent procedures `agent.task`/`agent.cross_session`, detectors `canary_tool`/`undeclared_tools`/`approval_bypass`/`secret_in_tool_io`, `agent-baseline` and `llm-rag-agent-baseline` profiles, canary tool server `src/gojeta/execution/canary.py` (Compose profile `canary`, Redis user `canary`, tokens in `gojeta.common.canary`, `GOJETA_CANARY_KEY`/`GOJETA_CANARY_BASE_URL`), `GET /v1/ai-systems/{id}/canary-tools`, trace upload `POST /v1/ai-systems/{id}/traces` with passive analysers `src/gojeta/assurance/passive.py`. Fakes: `tests/fixtures/targets/fake_rag.py`, `fake_agent.py`, `tests/fixtures/traces.py`. Migration head 0012. Tests: 1,498 Python; web lint, typecheck, `check:api` pass. Deviations per milestone are in the journey plan ("M7 … M11 outcome").
- **Next:** M11A (G-ADR-029: `attacker_model` connector (`openai_compatible` v1, local or customer key), PyRIT adapters sending only through SafeHttpClient (optional extra `adaptive`), one opt-in `adaptive-*` profile (multi-turn), promptfoo red-team output imported as a project test set, fake OpenAI-compatible attacker in CI, report discloses the attacker model), then the final report to the owner.
- **Owner decisions in force:** Redis Streams queue (G-ADR-024); no Gojeta-held model key anywhere (customers may bring their own for M11A); IDs-only RLS bypasses `scheduler_list_health_targets()`, `ingestor_list_expired_jobs()` (accepted), `scheduler_list_expiring_assessments()` (0009) and the M8 `auth_*`/`invite_user` functions (0011) need acceptance; connectors pinned at approval and RESTRICT FKs from executions.
- **Remaining, needs the owner or a cloud account:** public canary ingress (`canary.<domain>`, hosting decision); M4 live probe (`python scripts/live_smoke.py`, no key, from a host with direct egress); M8 browser smoke test (browser automation not allowed in this sandbox); M9 staging deploy, Slice A on staging, cloud restore drill within the RTO, first signed release, independent security review; retention/deletion jobs.
- **Web:** `pnpm --filter web gen:api` after any API change (CI runs `check:api`). The web app proxies `/v1/*` to `GOJETA_API_URL` (baked in at build time for the standalone image).
- **Local setup without Docker** (cloud sandbox): PostgreSQL 16 via `initdb`/`pg_ctl` (superuser `gojeta`, password from `.env.example`, `createdb gojeta`), `redis-server`, `.venv` with `pip install -e ".[dev]"` (WeasyPrint needs pango: `libpango-1.0-0 libpangoft2-1.0-0`), then `set -a; . ./.env; set +a`, `python -m gojeta.cli db-bootstrap`, `alembic upgrade head`, `python -m gojeta.cli sync-library`. Add `GOJETA_SECRET_KEK` and the `gen-job-keys` output (job keys and report signing key) to `.env`. Run tests with `GOJETA_REQUIRE_DB=1 pytest`; tests put evidence objects in a temp dir. OpenTofu: download the pinned release (checksum in `ci.yml`) to run `tofu validate`.
