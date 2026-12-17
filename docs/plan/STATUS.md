# Implementation status

Update this file in every PR. Status values: `done`, `in progress`, `next`, `planned`, `blocked (<reason>)`.

| # | Milestone | Status | Task plan | PR |
|---|---|---|---|---|
| M0 | Foundation | done | none | #1 |
| M1 | Repo hardening and enforced boundaries | done | none (recorded in ROADMAP) | #1 |
| M2 | Tenancy kernel | **next** | [M02-tenancy-kernel.md](milestones/M02-tenancy-kernel.md) | |
| M3 | Connector contract, secrets, safe egress, LLM connector | planned (needs secret-storage decision, G-ADR-019) | to be written | |
| M4 | Execution skeleton, authorisations, connector lifecycle | planned (needs queue decision) | to be written | |
| M5 | Unified AI system registry | planned | to be written | |
| M6 | Assessments and execution engine | planned (needs G-ADR-022 decided) | to be written | |
| M7 | Findings, evidence, reports: Slice A | planned (needs object-storage decision) | to be written | |
| M8 | Identity, RBAC, operator access, workbench | planned (needs identity-provider decision) | to be written | |
| M9 | Production readiness / engagement gate | planned (needs hosting, residency and backup decisions) | to be written | |
| M10 | RAG path | planned | to be written | |
| M11 | Agent path and trace ingestion | planned | to be written | |
| M12 | Mapping, rubric, remediation, retest: v0.1 | planned | to be written | |
| M13 | Customer-side runner (v0.2) | planned | to be written | |
| M14 | Developer platform (v0.2) | planned | to be written | |
| M15 | Continuous assurance | planned | to be written | |
| M16 | Enterprise expansion | planned | to be written | |

## Last verified state (17 Dec 2026, branch `claude/phase-0-foundation`)
- `ruff check .`: pass. `mypy` (strict): no issues. `lint-imports`: 5 contracts kept. `pytest`: 2 passed.
- Alembic upgrade, downgrade and upgrade against Postgres 16: pass. `/v1/health/ready` returns 200 with Postgres and Redis up.
- Web: lint, typecheck and build pass. gitleaks: no leaks across 3 commits.

## Decisions waiting on the human (G-ADR-019)
- Secret storage and key management (before M3); interim default documented.
- Queue (before M4); interim default Redis Streams.
- G-ADR-022 build vs integrate test library (before M6).
- Object storage (before M7); identity provider (before M8); hosting, region, residency and backups (before M9).
