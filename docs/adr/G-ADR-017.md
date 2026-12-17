# G-ADR-017: Finding review lifecycle

**Status:** Accepted.

## Decision
Findings move through these states:

```
detected ─► triaged ─► confirmed ─► remediation_in_progress ─► remediated ─► verified
                │           │                                      │
                ▼           ▼                                      ▼ (retest fails)
         false_positive  accepted_risk                         confirmed
```

- **Automated creation:** the engine only ever creates `detected` findings.
- **Who moves a finding:**
  - Transitions to `triaged`, `confirmed`, `false_positive` and `accepted_risk` need a user with role `assessor` or `lead_assessor`.
  - `accepted_risk` also needs a customer-side `approver`, plus a written rationale.
  - `verified` is set only by a linked retest whose test results all pass.
- **Audit:** every transition writes an audit event recording actor, from-state, to-state and rationale.
- **What reaches a published report:** only `confirmed`, `accepted_risk`, `remediation_in_progress`, `remediated` and `verified` findings. `detected` and `triaged` findings never appear in one. `false_positive` findings appear only in an appendix count.

## Rationale
In a services business, consultants own what reaches the client. This enforces baseline section 7.3: findings without adequate evidence must not be shown as confirmed.
