# G-ADR-020: Single Python package with enforced module boundaries

**Status:** Accepted; implemented in M1.

## Context
Baseline section 11 is a *logical* structure. Separate top-level Python trees (`services/`, `assurance/`, `execution/`, `connectors/`) would need several distributions or path hacks. The boundary rules ("workers do not import control-plane internals") would also be documentation only.

## Decision
- **One distribution:** all Python lives in `src/gojeta/` with subpackages `api`, `common`, `control_plane`, `connectors`, `assurance` and `execution`. The web app stays in `apps/web`.
- **Boundaries are enforced by `import-linter`** contracts in `pyproject.toml`, run in CI (`lint-imports`):
  - `execution` must not import `control_plane` or `api`
  - `connectors` and `assurance` must not import `control_plane`, `api` or `execution`
  - `common` must not import any other `gojeta` package
  - `api` must not import `execution`
- **Deployment:** the execution plane can be shipped separately later, as a separate image built from the same package with only `gojeta.execution`, `gojeta.connectors`, `gojeta.assurance` and `gojeta.common`.

## Mapping from baseline section 11
- `services/*` → `gojeta.control_plane.*`
- `execution/*` → `gojeta.execution.*`
- `connectors/*` → `gojeta.connectors.*`
- `assurance/*` → `gojeta.assurance.*`
- `apps/api` → `gojeta.api`
- `packages/contracts`, `packages/schemas` → generated OpenAPI in `docs/api/openapi.json`
- SDKs → `sdks/python`, `sdks/typescript` (M14)
