# Implementation status

Update this file in every PR. Status values: `done`, `in progress`, `next`, `planned`, `blocked (<reason>)`.

| # | Milestone | Status | Task plan | PR |
|---|---|---|---|---|
| M0 | Foundation | done | none | #1 |
| M1 | Repo hardening and enforced boundaries | done | none (recorded in ROADMAP) | #1 |
| M2 | Tenancy kernel | done | [M02-tenancy-kernel.md](milestones/M02-tenancy-kernel.md) | #1, #2 |
| M3 | Connector contract, secrets, safe egress, LLM connector | **done** (secret-storage decision recorded in [G-ADR-023](../adr/G-ADR-023.md)) | [M03-connectors-secrets-egress.md](milestones/M03-connectors-secrets-egress.md) | [#8](https://github.com/subham1902/Gojeta-India/pull/8) (plan), [#9](https://github.com/subham1902/Gojeta-India/pull/9) (implementation) |
| M4 | Execution skeleton, authorisations, connector lifecycle | **done** (merged 1 Jan 2027 on the owner's go-ahead; one exit item still open: the keyless live Anthropic probe needs one run from a host with direct egress). Queue decided: [G-ADR-024](../adr/G-ADR-024.md) | [M04-execution-skeleton.md](milestones/M04-execution-skeleton.md) | [#10](https://github.com/subham1902/Gojeta-India/pull/10), #25, #26, #27 |
| M5 | Unified AI system registry | **next** | to be written | |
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

## Last verified state (1 Jan 2027, M4 final-review fixes, branch `claude/m04-final-fixes` at e7cee98, based on `claude/m04-execution-skeleton` db4e5eb)
- `ruff check .`: pass; `ruff format --check .`: 186 files formatted. `mypy` (strict): no issues in 72 source files. `lint-imports`: 5 contracts kept, 0 broken. `GOJETA_REQUIRE_DB=1 pytest`: 1045 passed, 13 skipped (the Compose isolation tests, which need `GOJETA_COMPOSE_TEST=1`), 1 warning.
- Compose isolation (`GOJETA_COMPOSE_TEST=1 pytest -m compose tests/security/test_compose_isolation.py`), against a live local stack (Redis 7.4, image rebuilt at this commit, `observability` profile): 13 passed. Prometheus reported all four targets (api, worker, ingestor, scheduler) up. A marker written as `admin` survived `docker compose restart redis` (AOF on the `redisdata` volume).
- Alembic: head is 0007; no migration in this wave.
- No API change, so `docs/api/openapi.json` is unchanged (the snapshot test passes). Web (`apps/web`) untouched in this wave; lint, typecheck and build not re-run.

## Open issues (M4, so far)
- The worker, ingestor and scheduler metrics endpoints have no authentication; they are reachable only on the internal `queue` network. Revisit with the M9 hosting decision.
- Migration 0007 adds a third IDs-only RLS bypass, `ingestor_list_expired_jobs()`, for the expiry sweep (G-ADR-024 item 5). Accepted by the owner on 1 Jan 2027.
- A result that raises while being applied is retried after the 5-minute `XAUTOCLAIM` idle time and dropped after 3 deliveries (task 6 review fixes).
- The keyless Anthropic live probe (`scripts/live_smoke.py`): the owner allowed one run (1 Jan 2027). Run from the cloud dev sandbox at b427f1f it reported `passed: false, reachable: false`: that sandbox's egress re-signs TLS with its own CA, so certificate verification against the public roots fails and the connector correctly refuses. The probe now reports this case as `error_type: "tls_verification_failed"` with `reachable: true`. The probe has to run from a machine with direct, uninspected egress (`python scripts/live_smoke.py`, no key). Real-model generation is covered only by the fake target.
- Raw-socket access from the worker to the metadata IP and private ranges must be blocked by the deployment (DOCKER-USER rule or NetworkPolicy); CI checks it only at the SafeHttpClient layer (`docs/operations/worker-isolation.md`).
- The worker's `AuthorisedLimitGuard` charges counters synchronously inside the event loop with a 2 s Redis socket timeout (not via `asyncio.to_thread`; the contract hook is sync). A stall blocks that job's loop for up to 2 s per call, then the job fails as `worker_error`.
- A failed revoke or suspend commit after the Redis write leaves a `revoked` or `suspended` kill-switch marker on a still-active connector. It fails safe (the worker refuses its jobs, and their health results are skipped rather than counted), but an operator has to clear it: procedure in [docs/operations/kill-switch.md](../operations/kill-switch.md).
- The global kill switch has no API until M8; operators set and clear `killswitch:global` with `redis-cli` as the Redis `admin` user ([kill-switch.md](../operations/kill-switch.md)).
- Redis holds worker-enforced safety state (kill switches, revocation markers, cumulative budgets, nonces). Compose runs it with AOF persistence (`appendfsync everysec`, volume `redisdata`); production durability and HA are M9. What a data loss would cost is listed in kill-switch.md.
- `jobs:dead` has no MAXLEN (slow growth, +1 per compose probe run); add a cap or trim policy in M9.

## Open issues (M3)
- The local secret store is dev-only until the M9 KMS decision; no real customer credentials before then.
- The `allow_private_networks` runner path is M13; the cloud code path hard-codes it off.
- Closed in M4 task 6: health-job credential grants are issued by `gojeta.control_plane.scheduler` acting with `actor_type="service"`.
- Closed in M4 task 4: failed credential reads are now audited durably through `gojeta.control_plane.secrets.resolve.resolve_credential`.
- `HttpTransportError` (TLS failure, bad gzip, too many redirects) maps to a retryable `ConnectorTimeout` per the plan; reconsider a non-retryable transport error in a later milestone.
- The `StarletteDeprecationWarning` (one warning) comes from the httpx `TestClient`.

## Open issues (M2)
- Audit and log flooding via a known key prefix (wrong-secret attempts are audited; plan-mandated).
- `StarletteDeprecationWarning` from the httpx `TestClient` (one warning in pytest output).
- The owner role can SELECT expired idempotency rows across tenants (migration 0003 `purge_expired_read`).
- OpenAPI documents 422 as FastAPI's `HTTPValidationError`, has no error envelope schema, and shows `Idempotency-Key` as optional (fix before M14 SDKs, ideally M3).
- Database URLs are plain `str` in `Settings` (move to `SecretStr` before M9).
- `purge-idempotency` needs the owner credential (narrow SECURITY DEFINER function later; the owner can SELECT expired rows cross-tenant).
- No operator CLI to mint a key for an existing organisation (M8).
- The owner role can TRUNCATE `audit_events` (add a BEFORE TRUNCATE trigger later).
- The alembic env needs the full `Settings`, including the pepper (M9).
- The readiness probe creates an engine per call (M9).
- Rate limits against prefix-based audit/log flooding arrive in M9.

## Decisions waiting on the human (G-ADR-019)
- Secret storage: decided for dev/CI in G-ADR-023 (delegated, 18 Dec 2026). Ratify, or choose the production KMS, before M9; no real customer credentials until then.
- Queue: resolved, Redis Streams ([G-ADR-024](../adr/G-ADR-024.md)).
- G-ADR-022 build vs integrate test library (before M6).
- Object storage (before M7); identity provider (before M8); hosting, region, residency and backups (before M9).
- Device sensor ([G-ADR-026](../adr/G-ADR-026.md), proposed 2 Jan 2027): placement chosen (after M13, 2 Jan 2027); still to decide: accept or reject, Rust or Go. Not on the milestone table until accepted.
