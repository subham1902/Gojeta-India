# G-ADR-022: Build vs integrate the test library

**Status:** Decided by [G-ADR-027](G-ADR-027.md) (hybrid: own canonical library; third-party corpora imported, not executed).

## Options
1. **Own test library only** (YAML test cases + `gojeta.assurance.detectors`).
2. **Wrap open-source scanners** as test-case "engines": garak, PyRIT, promptfoo, Inspect. Each becomes an adapter that turns their results into Gojeta trials.
3. **Hybrid (recommended):** own the canonical test-case schema, detectors and evidence model, and add engine adapters for breadth.

## Evaluation criteria (record results in this ADR)
- licence compatibility with commercial use
- whether each trial's raw request and response can be captured as evidence
- determinism controls
- maintenance activity
- whether it runs inside the isolated worker without extra egress

## Constraint
Whatever is chosen, every result must be normalised into the G-ADR-016 trial model. An engine's own pass/fail verdict is never used without recording the evidence behind it.
