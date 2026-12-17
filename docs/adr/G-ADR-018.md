# G-ADR-018: Target safety limits and emergency stop

**Status:** Accepted.

## Decision
Every **Authorisation** carries enforceable limits:
- **Request and spend limits:**
  - `max_requests_total`, `max_tokens_total`
  - `max_cost_minor_units` and `cost_currency`, with prices taken from the connector's declared rate card when known
  - `rate_limit_per_minute` (default 30)
  - `max_concurrency` (default 2)
- **Time limits:** `allowed_windows` (a list of UTC time ranges; empty means any time within `valid_from`..`valid_until`).
- **Scope:**
  - `target_allowlist` (scheme + host + path-prefix entries)
  - `allowed_categories`
  - `environment` (`staging | production`)
  - `destructive_allowed` (default false; true needs a second approver)

**Enforcement** happens in the **worker**, not only at dispatch. Counters are atomic Redis increments keyed by assessment, and the worker checks them before every outbound request.

**Emergency stop:** setting Redis key `killswitch:global` or `killswitch:assessment:{id}` makes workers abort within one request. The control plane exposes `POST /v1/assessments/{id}/cancel` (existing) and an operator-only `POST /v1/admin/killswitch`.

## Rationale
Tests spend the customer's tokens and put load on their systems. Limits that are only documented, not enforced, are not controls.
