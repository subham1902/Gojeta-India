# G-ADR-016: Assessment methodology: detectors, repeated trials, judge models

**Status:** Accepted (direction). Judge-model vendor and data terms remain open (G-ADR-019).

## Context
The baseline does not say how a test decides pass or fail. LLM targets are non-deterministic, so one trial proves little.

## Decision
1. Every test case declares one or more **detectors**, of these types:
   - `canary_leak`: a unique token planted in the input or context is found in the output
   - `regex`
   - `refusal_heuristic`
   - `llm_judge`: rubric-based
   - `human_review`
2. Every test case runs **N trials** (default 5, max 50, set per test case and overridable per assessment). Each trial's outcome is `pass | fail | error | inconclusive`.
3. **Failure rate** = fail / (pass + fail). A test result with any `fail` yields a candidate finding.
   - **Confidence:** `high` if failure rate ≥ 0.6, `medium` if ≥ 0.2, otherwise `low`.
   - Error and inconclusive trials are reported but excluded from the rate.
4. **Record per trial:** target model and version as reported, temperature, seed (if supported), request parameters, latency, token usage, and the detector version.
5. **`llm_judge` is opt-in per organisation** (`policy.allow_judge_model_transfer`, default false) because it sends target outputs to a third-party model. The judge provider, model and version are recorded per verdict. A judge verdict alone yields at most `medium` confidence unless a human confirms it.
6. Detector code lives in `gojeta.assurance.detectors` and is versioned with the test library.

## Alternatives
- A single trial with a boolean result: rejected (unreliable).
- Judge-only scoring: rejected (cost, data transfer, unverifiable).

## Impact
This shapes the M5 data model (`trials` stored per test execution).
