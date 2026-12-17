# Repository reality report (Phase 0 start)

- Repository contained only an Apache-2.0 LICENSE and an initial commit; no code, tests, migrations or deployment setup.
- No conflicts with the frozen baseline. Everything here is new scaffolding.
- Implemented in Phase 0: FastAPI health endpoints (`/v1/health/live`, `/v1/health/ready`) in the standard response envelope, Alembic baseline migration, Docker Compose (Postgres, Redis), Next.js placeholder, CI.
- NOT implemented: tenancy, auth, connectors, execution plane, evidence, reporting. No security controls beyond the absence of committed secrets.
- Open decisions (G-ADR section 2.1) remain open.

## Update after M1 (17 Dec 2026)
- Python code moved to the single package `src/gojeta/` (G-ADR-020). The API entry point is `gojeta.api.app:app`.
- Added: import-linter boundary contracts, gitleaks history scan, Dependabot, AGENTS.md, ROADMAP and ADRs 015–022.
- Still not implemented: everything from M2 onward (see `docs/plan/STATUS.md`).
