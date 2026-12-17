# G-ADR-015: Vertical slice first; phases re-sequenced

**Status:** Accepted (17 Dec 2026). Amends baseline section 13 (sequence only; phase content is unchanged).

## Context
Baseline phases 1–5 complete one layer each, so the first client-usable report arrives only at the end of Phase 5. That conflicts with G-ADR-013 (services-first), and with baseline section 17 step 6, which asks for the smallest end-to-end slice.

## Decision
Build **Slice A** first: one internal tenant, one OpenAI-compatible LLM connector, one LLM test profile, an isolated cloud worker, normalised findings with evidence, and a generated report. Every layer is built thin and then widened. The milestone order is in `docs/plan/ROADMAP.md` (M2–M7 deliver Slice A; M2 builds tenancy first).

Tenancy columns, row-level security and audit events are still built **before** Slice A (M2), because retrofitting tenancy later is costly and risky.

## Alternatives
- Keep layer-by-layer phases: rejected (delays revenue tooling and integration feedback).
- Skip tenancy for the slice: rejected (a retrofit touches every table and query).

## Impact / migration
Phase exit criteria from the baseline are kept and mapped to milestones in the roadmap. No code to migrate.
