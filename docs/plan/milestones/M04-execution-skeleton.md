# M4 Execution Skeleton, Authorisations, Connector Lifecycle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connector validation and health checks run in an isolated worker through signed, single-use jobs, never in the API process. Connectors can be activated only inside a signed authorisation. A native Anthropic connector and a manual live-smoke script prove real API connectivity, and Prometheus metrics make the system observable.

**Architecture:**
- **Job protocol and queue.** `gojeta.common.jobs` holds the job protocol (canonical JSON, Ed25519 signatures, X25519 credential grants) and the Redis Streams queue ([G-ADR-024](../../adr/G-ADR-024.md)).
- **Control plane.** It stores authorisations and connectors (migration 0006), enforces the connector lifecycle, signs jobs and ingests results. The health scheduler is a control-plane process.
- **Worker.** `gojeta.execution.worker` verifies jobs, enforces limits and the kill switch, runs connectors through `SafeHttpClient`, and posts scrubbed results. It has no database route.
- **Anthropic connector and observability.** `llm.anthropic_messages` and `/metrics` follow [G-ADR-025](../../adr/G-ADR-025.md).

**Tech stack:** Python 3.13, FastAPI, SQLAlchemy 2 Core, Alembic, Redis 7 (Streams, `redis-py`), `cryptography` (Ed25519, X25519, HKDF, AES-GCM), `prometheus-client`, Docker Compose, pytest.

**Spec:**
- `docs/plan/ROADMAP.md` §1 and §3 M4
- `docs/architecture/baseline-v1.0.md` §3.1, §7, §8.1
- [G-ADR-018](../../adr/G-ADR-018.md) (limits, kill switch)
- [G-ADR-023](../../adr/G-ADR-023.md) (secrets)
- [G-ADR-024](../../adr/G-ADR-024.md) (queue, placement)
- [G-ADR-025](../../adr/G-ADR-025.md) (Anthropic connector, live smoke, metrics)

## Global Constraints
- **Import contracts.** All five import-linter contracts stay green. `gojeta.execution` never imports `gojeta.control_plane` or `gojeta.api`. `gojeta.common` (including `common.jobs`) imports nothing else from `gojeta`. `gojeta.api` never imports `gojeta.execution`.
- **IDs.** `{prefix}_{26-char Crockford ULID}`. New prefixes: `aut` (authorisation), `con` (connector), `job` (job).
- **Tenant tables.** Every tenant table has `organisation_id` NOT NULL, ENABLE and FORCE ROW LEVEL SECURITY, and the policy `organisation_id = current_setting('app.org_id', true)`. Cross-tenant access returns 404. A caller-supplied organisation ID is never trusted.
- **Signatures.** Jobs are signed with Ed25519 over canonical JSON: sorted keys, separators `(",", ":")`, UTF-8, `ensure_ascii=False`, datetimes ISO-8601 UTC with a `Z` suffix.
- **Expiry and nonces.** `expires_at` is at most 30 minutes after `issued_at` (`test.execute`: at most 6 hours). The nonce is 128 random bits, base64url without padding.
- **Rejections.** The worker rejects a job for: a bad signature, an unknown `key_id`, `now > expires_at`, a replayed nonce, an unsupported `job_type`, or a credential grant already used.
- **Queue.** Streams `jobs:{job_type}`, consumer group `workers`, `XAUTOCLAIM` after 300 000 ms idle, at most 3 deliveries, then `jobs:dead`. Results go on the stream `results`.
- **Worker container.** It runs as uid 10001 with a read-only root filesystem, `tmpfs /tmp` 64 MiB, `cap_drop: ALL`, `no-new-privileges`, 512 MiB memory and 1 CPU. It joins a Compose network without Postgres and has no `DATABASE_URL`.
- **Lifecycle.** Connector transitions are exactly those in ROADMAP M4. Any other transition returns 409 `INVALID_STATE_TRANSITION`. Revoking a connector deletes its credential from the secret store.
- **Authorisations.** An authorisation is immutable after creation; changing one means revoke and recreate. The SHA-256 of its canonical JSON is computed on create and carried in every job as `authorisation_sha256`.
- **Credentials.** They are write-only, stored through `SecretStore.put`, and never returned; responses show `credential_configured: bool`. Credential reads go through one control-plane helper that commits the `secret.accessed` audit row even when the read fails (closing the M3 open issue).
- **No real endpoints in CI.** Fake targets only. `scripts/live_smoke.py` is manual and never collected by pytest.
- **No secrets** in API responses, logs, job results, metrics labels or the dead-letter stream.
- **Audit actions:** `authorisation.created`, `authorisation.revoked`, `connector.created`, `connector.updated`, `connector.validate_requested`, `connector.validated`, `connector.validation_failed`, `connector.health_degraded`, `connector.suspended`, `connector.revoked`.

## Review Focus
1. **A replayed or reordered result.** The ingestor gets the same `JobResult` twice, or a stale validate result arrives after a revoke. State must change at most once, and never out of `revoked`. Test: `test_ingestor_is_idempotent_and_ignores_results_for_revoked` (Task 6).
2. **A job issued under an authorisation that has since been revoked or has expired.** Dispatch refuses it, and an already-issued job's result is discarded with reason `authorisation_revoked`. Test: `test_job_for_revoked_authorisation_is_rejected` (Task 6).
3. **A base URL that is covered only by a lookalike host.** An allowlist entry `api.example.com` must not cover `api.example.com.evil.test`, `evil-api.example.com` or a different scheme. Paths match on a `/` boundary. Test: `test_target_allowlist_matching_is_exact` (Task 3).
4. **A crashed worker mid-job.** A claimed but unacknowledged job is reclaimed after 5 minutes of idleness. After 3 deliveries it goes to `jobs:dead` with no credential in the dead-letter entry. Test: `test_unacked_job_is_reclaimed_then_dead_lettered` (Task 2).
5. **A credential that reaches the worker in clear or twice.** The grant is sealed to the worker key, a second open of the same grant fails, and neither the queue, the logs nor the result contains the plaintext. Tests: `test_grant_is_single_use`, `test_planted_credential_never_leaves_worker` (Tasks 1 and 5).
6. **Kill switch.** `killswitch:global` set mid-job makes the worker stop before its next outbound request, with status `cancelled`. Test: `test_killswitch_aborts_before_next_request` (Task 5).
7. **Metrics leak tenant data.** No metric label contains an organisation ID, connector ID, URL or credential. Test: `test_metrics_labels_are_bounded_and_tenant_free` (Task 9).

---

## File Structure

| File | Responsibility |
|---|---|
| `pyproject.toml` (modify) | add `prometheus-client>=0.20`; new import-linter contracts are not needed (the existing ones already cover the new packages) |
| `src/gojeta/common/config.py` (modify) | `job_signing_key`, `job_signing_key_id`, `job_verify_keys`, `worker_job_public_key`, `worker_job_private_key` (all `SecretStr \| None` except the IDs), `metrics_token: SecretStr \| None` |
| `src/gojeta/common/jobs/{__init__,protocol,signing,grants,queue}.py` | the job models, canonical JSON, Ed25519 sign and verify, X25519 sealed grants, `JobQueue` plus `RedisStreamsQueue` and `NonceStore` |
| `infrastructure/migrations/versions/0006_connectors_authorisations.py` | `authorisations`, `connectors`, `connector_jobs` tables, RLS, grants |
| `src/gojeta/control_plane/authorisations/{__init__,service}.py` | create, get, list and revoke; canonical hash; `covers(authorisation, url) -> bool` |
| `src/gojeta/control_plane/connectors/{__init__,service,lifecycle}.py` | CRUD, the state machine, request validation, revoke |
| `src/gojeta/control_plane/secrets/resolve.py` | `resolve_credential(org_id, ref, ctx) -> SecretBytes` (commit-then-use helper) |
| `src/gojeta/control_plane/jobs/{__init__,dispatcher,ingestor}.py` | build, sign and enqueue jobs; consume `results` |
| `src/gojeta/control_plane/scheduler.py` | the health scheduler process |
| `src/gojeta/api/routes/{connectors,authorisations,connector_types,metrics}.py` | the endpoints |
| `src/gojeta/common/metrics.py` | the shared Prometheus registry and metric definitions (no gojeta imports) |
| `src/gojeta/execution/worker.py` | the worker loop, job verification, limits and kill switch, connector execution, results |
| `src/gojeta/connectors/llm/anthropic_messages.py` | the native Anthropic Messages connector |
| `tests/fixtures/targets/fake_anthropic.py` | the fake Anthropic target |
| `scripts/live_smoke.py` | the manual live connectivity check (not under `tests/`) |
| `infrastructure/docker/Dockerfile`, `compose.yml` (modify) | the image, plus `api`, `worker`, `ingestor` and `scheduler` services with network isolation; `prometheus` and `grafana` under the `observability` profile |
| `infrastructure/observability/{prometheus.yml,grafana/…}` | the local dashboard provisioning |
| tests | as named per task |

---

### Task 1: Job protocol, signing, credential grants

**Files:**
- Create: `src/gojeta/common/jobs/__init__.py`, `protocol.py`, `signing.py`, `grants.py`, `tests/unit/test_job_models.py`, `tests/security/test_job_protocol.py`
- Modify: `src/gojeta/common/config.py`, `.env.example`, `src/gojeta/common/ids.py` only if prefixes are validated by a list (`aut`, `con`, `job`)

**Interfaces (Produces):**
- **`protocol.py`.** These are Pydantic v2 models with `extra="forbid"` and frozen. The fields are exactly those in ROADMAP M4: `JobEnvelope`, `SignedJob`, `JobResult`, `ConnectorRef(connector_type: str, connector_version: str, config: dict[str, Any])`, `JobLimits(max_requests: int, max_tokens: int | None, rate_limit_per_minute: int, max_concurrency: int, deadline_s: int)`, `CredentialGrant(ephemeral_public_key: str, nonce: str, ciphertext: str)` (all base64url) and `PresignedUpload(url: str, fields: dict[str, str])`.
  - `JobType = Literal["connector.validate","connector.health","test.execute"]`.
  - `JobEnvelope` validates that `issued_at < expires_at`, the expiry ceiling (30 min, or 6 h for `test.execute`), timezone-aware datetimes, and a 22-character base64url nonce.
- **`canonical_json(model: BaseModel) -> bytes`.** It follows the format in Global Constraints.
- **`signing.py`:**
  - `sign_job(envelope: JobEnvelope, *, private_key: Ed25519PrivateKey, key_id: str) -> SignedJob`
  - `verify_job(signed: SignedJob, *, verify_keys: Mapping[str, Ed25519PublicKey], now: datetime) -> JobEnvelope`, which raises `JobRejected(reason: Literal["bad_signature","unknown_key","expired","unsupported_type","replayed","grant_reused","authorisation_revoked"])`
  - `load_private_key(b64url: str) -> Ed25519PrivateKey`
  - `parse_verify_keys("kid1=b64,kid2=b64") -> dict[str, Ed25519PublicKey]`
  - `generate_keypair() -> tuple[str, str]`
  - `JobRejected.__str__` returns the reason only.
- **`grants.py`:**
  - `seal_credential(plaintext: bytes, *, worker_public_key: X25519PublicKey, job_id: str) -> CredentialGrant`. It uses an ephemeral X25519 key, HKDF-SHA256 (`info=b"gojeta-credential-grant-v1"`, salt = ephemeral public key bytes) giving a 32-byte key, then AES-256-GCM with AAD `job_id.encode()`.
  - `open_credential(grant: CredentialGrant, *, worker_private_key: X25519PrivateKey, job_id: str) -> SecretBytes`. It raises `JobRejected("bad_signature")`-style errors with a constant message on any failure.
- **CLI:** `python -m gojeta.cli gen-job-keys` prints a new Ed25519 pair and an X25519 pair as base64url `KEY=value` lines. It is for local setup only; nothing is written to disk.

- [ ] **Step 1: Write failing tests**
  - `test_canonical_json_is_stable_and_sorted`: two envelopes with the same data built in different field orders give identical bytes.
  - `test_expiry_ceiling_per_job_type` (31 min is rejected for validate; 6 h is allowed for `test.execute`), `test_naive_datetime_rejected`, `test_nonce_shape`.
  - `test_valid_job_verifies`.
  - `test_tampered_payload_is_rejected` (flip any field and re-serialise: `bad_signature`), `test_expired_job_is_rejected`, `test_unknown_key_is_rejected`, `test_unsupported_type_is_rejected`, `test_rotation_old_and_new_verify_keys_both_accepted`.
  - `test_grant_roundtrip`, `test_grant_bound_to_job_id` (opening with another job ID fails), `test_grant_wrong_worker_key_fails`, `test_grant_never_contains_plaintext` (the planted secret is absent from `grant.model_dump_json()`).
  - `test_job_rejected_message_has_no_payload`.
- [ ] **Step 2: Run** them. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** the four modules, the settings fields and the `.env.example` lines. The `.env.example` lines are empty values with a comment pointing to `gen-job-keys`; no literal keys appear in git.
- [ ] **Step 4: Run** `pytest tests/unit/test_job_models.py tests/security/test_job_protocol.py` and the gates. Expected: PASS, with lint-imports keeping 5 contracts.
- [ ] **Step 5: Commit** `M4.1: signed job protocol and sealed credential grants`

---

### Task 2: Redis Streams queue and nonce store

**Files:**
- Create: `src/gojeta/common/jobs/queue.py`, `tests/integration/test_job_queue.py`
- Modify: `tests/conftest.py` (a `redis_client` fixture on DB 15 that flushes it before and after; it skips unless Redis is reachable, and fails instead when `GOJETA_REQUIRE_DB=1`)

**Interfaces:**
- Consumes `SignedJob` and `JobResult` (Task 1).
- Produces:
  - `class JobQueue(Protocol)` with: `enqueue(signed: SignedJob) -> str` (the stream entry ID), `claim(consumer: str, block_ms: int) -> ClaimedJob | None`, `ack(claimed: ClaimedJob) -> None`, `nack(claimed: ClaimedJob, retry_in_s: int) -> None`, `dead_letter(claimed: ClaimedJob, reason: str) -> None`, `post_result(result: JobResult) -> None` and `read_results(consumer: str, block_ms: int) -> list[tuple[str, JobResult]]` plus `ack_result(entry_id: str) -> None`.
  - `ClaimedJob(entry_id: str, stream: str, delivery_count: int, signed: SignedJob)`.
  - `RedisStreamsQueue(client: redis.Redis, *, idle_ms: int = 300_000, max_deliveries: int = 3)`:
    - creates groups `workers` and `ingestors` with `MKSTREAM`, idempotently
    - `claim` first runs `XAUTOCLAIM` across `jobs:*` streams, then `XREADGROUP`
    - a claimed entry whose delivery count exceeds `max_deliveries` is moved to `jobs:dead` automatically
    - dead-letter entries hold `job_id`, `job_type`, `organisation_id`, `reason` and `delivery_count` only, with no envelope, payload or grant
  - `NonceStore(client)`: `claim_once(key: str, ttl_s: int) -> bool` (`SET NX EX`), used for `nonce:{nonce}` and `grant:{job_id}`.
  - `queue_depths() -> dict[str, int]` for metrics.

- [ ] **Step 1: Write failing tests** (real Redis):
  - `test_enqueue_claim_ack_roundtrip`
  - `test_claim_blocks_then_returns_none`
  - `test_nack_redelivers`
  - `test_unacked_job_is_reclaimed_then_dead_lettered`: use `idle_ms=50` and `max_deliveries=3`; claim without acking 3 times, and the 4th claim attempt moves the job to `jobs:dead`. Assert the dead entry has no `envelope`, `credential_grant` or `ciphertext` field.
  - `test_results_roundtrip_and_ack`
  - `test_nonce_claim_once`
  - `test_queue_depths`
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests and the gates. Expected: PASS.
- [ ] **Step 5: Commit** `M4.2: redis streams job queue`

---

### Task 3: Migration 0006, authorisations service and API

**Files:**
- Create: `infrastructure/migrations/versions/0006_connectors_authorisations.py`, `src/gojeta/control_plane/authorisations/{__init__,service}.py`, `src/gojeta/api/routes/authorisations.py`, `tests/integration/test_authorisations_api.py`, `tests/unit/test_target_allowlist.py`
- Modify: `src/gojeta/api/app.py` (router), `tests/tenant_isolation/test_rls_coverage.py` (expect `authorisations`, `connectors`, `connector_jobs`), `tests/tenant_isolation/` (cross-tenant 404 tests for the new endpoints)

**Interfaces:**
- **Migration** (one file for all three tables, so Task 4 needs no migration):
  - **`authorisations`** has the columns exactly as listed in ROADMAP M4.
    - Checks: `valid_from < valid_until`, `environment IN ('staging','production')` and `status IN ('active','revoked','expired')`.
    - `canonical_sha256 TEXT NOT NULL`.
    - App role: `REVOKE UPDATE` except `UPDATE (status, revoked_at, revoked_reason)` (column grant), and no DELETE.
  - **`connectors`** has the columns as listed in ROADMAP M4.
    - `status` is checked against `('draft','pending_authorisation','validating','active','failed','degraded','suspended','revoked')`.
    - It has an FK to `projects`, and a unique `(organisation_id, project_id, name)` where `status <> 'revoked'`.
    - No DELETE for the app role.
  - **`connector_jobs`**: `id (job_…) PK, organisation_id, connector_id FK, job_type, authorisation_id FK, authorisation_sha256, status ('issued','completed','failed','cancelled','discarded'), error_code NULL, issued_at, expires_at, completed_at NULL, result JSONB NULL`. No DELETE.
  - Each table gets indexes on `organisation_id` (and `(organisation_id, project_id)` where that applies), ENABLE and FORCE RLS, and the standard policy. The downgrade drops them in reverse order.
- **`service.py`:**
  - `AuthorisationCreate` covers all signer, document, scope and limit fields.
    - `target_allowlist` is a list of `{scheme: "https"|"http", host: lowercase IDNA hostname without port, path_prefix: str starting with "/"}`.
    - Limits are positive.
    - `destructive_allowed=True` requires `second_approver_id`.
    - `cost_currency` must be ISO-4217 three uppercase letters, and is required iff `max_cost_minor_units` is set.
  - `AuthorisationOut` mirrors the row (no secrets exist here).
  - Functions:
    - `create_authorisation(conn, ctx, body) -> AuthorisationOut` computes `canonical_sha256`.
    - `get_authorisation`, `list_authorisations(project_id=None, limit, cursor)`.
    - `revoke_authorisation(conn, ctx, id, reason: str) -> AuthorisationOut`: a second revoke is 409 `INVALID_STATE_TRANSITION`.
    - `effective_status(a, now) -> "active"|"revoked"|"expired"`: expiry is computed, not stored, until revoked.
    - `covers(a: AuthorisationOut, url: str, now: datetime) -> bool` matches `scheme == scheme`, host exactly equal, and the path equal to the prefix or starting with `prefix.rstrip("/") + "/"`. It requires `effective_status == "active"`, and when `allowed_windows` is non-empty, `now` must fall inside a window.
    - `find_covering(conn, ctx, project_id, url, now) -> AuthorisationOut | None`.
- **Endpoints:** `POST /v1/authorisations` (201, idempotent, scope `authorisations:write`), `GET /v1/authorisations` (`?project_id=`), `GET /v1/authorisations/{id}`, `POST /v1/authorisations/{id}/revoke` (body `{reason}`). The read scope is `authorisations:read`. Every write is audited.

- [ ] **Step 1: Write failing tests:**
  - `test_target_allowlist_matching_is_exact` (unit) covers lookalike hosts, scheme mismatch, the path boundary (`/v1` covers `/v1/chat` but not `/v10`), a port in the URL, and an uppercase host.
  - `test_allowed_windows`.
  - `test_create_get_list_authorisation`, `test_canonical_hash_is_stable`.
  - `test_authorisation_is_immutable` (no PATCH route: 405; direct `UPDATE` of `valid_until` as the app role raises a permission error).
  - `test_revoke_twice_is_409`, `test_destructive_requires_second_approver`.
  - `test_cross_tenant_authorisation_is_404`.
  - The RLS coverage test lists the new tables.
  - Alembic up, down and up passes.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests, the tenant-isolation suite and the alembic round trip. Expected: PASS.
- [ ] **Step 5: Commit** `M4.3: authorisations and migration 0006`

---

### Task 4: Connectors service, lifecycle and API

**Files:**
- Create: `src/gojeta/control_plane/connectors/{__init__,service,lifecycle}.py`, `src/gojeta/control_plane/secrets/resolve.py`, `src/gojeta/control_plane/jobs/{__init__,dispatcher}.py`, `src/gojeta/api/routes/{connectors,connector_types}.py`, `tests/unit/test_connector_lifecycle_rules.py`, `tests/integration/test_connectors_api.py`, `tests/security/test_credential_resolution.py`
- Modify: `src/gojeta/api/app.py`, tenant-isolation tests (cross-tenant 404)

**Interfaces:**
- Consumes: the protocol, signing and grants (Task 1), `JobQueue` (Task 2), the authorisations service and `connector_jobs` (Task 3), `SecretStore`, `registry`.
- **`lifecycle.py`:** `Status` (StrEnum, 8 values), `Event` (StrEnum: `validate_uncovered`, `validate_covered`, `job_ok`, `job_failed`, `health_failed_third`, `health_ok`, `suspend`, `revoke`), and `next_status(current: Status, event: Event) -> Status`, which raises `ApiError(INVALID_STATE_TRANSITION)`. The table must be exactly ROADMAP M4's transitions. `health_failed` below the threshold is not an event: the counter just increments.
- **`resolve.py`:** `resolve_credential(org_id: str, ref: str, *, ctx: RequestContext, store: SecretStore) -> SecretBytes`.
  - It opens its own `tenant_transaction`, calls `store.get`, and commits.
  - On `SecretNotFound` or `SecretDecryptError` it commits the error audit row, then re-raises.
  - Callers never hold the plaintext inside a transaction that can roll back.
- **`service.py`:**
  - `ConnectorCreate(project_id, name, connector_type, connector_version: str | None, config: dict, credential: SecretStr | None)`. The config is validated against the registry's `config_model`; unknown type or invalid config gives 422 `VALIDATION_FAILED` with field paths and no config values echoed.
  - `ConnectorOut` has no `credential_ref` and adds `credential_configured: bool`.
  - `ConnectorUpdate(name?, config?, credential?)` is allowed only in `draft|failed|pending_authorisation|suspended`. Otherwise it returns 409. A config change resets the status to `draft`.
  - Functions: `create_connector`, `get_connector`, `list_connectors(project_id?)`, `update_connector`, `request_validation(conn, ctx, id) -> ConnectorOut` (202 semantics), `suspend_connector`, `revoke_connector` (deletes the secret via `SecretStore.delete`, sets `credential_ref = NULL`, marks `revoked`), `get_health(conn, ctx, id) -> dict`.
- **`request_validation`:**
  - It finds a covering authorisation for the connector's base URL. The URL comes from `config["base_url"]` for LLM connectors; the registry type declares which config field is the target, `target_field = "base_url"`.
  - If none covers it, the status becomes `pending_authorisation` and it returns.
  - Otherwise the status becomes `validating`. The dispatcher builds a `connector.validate` job with these parts:
    - `JobLimits` derived from the authorisation: `max_requests = min(10, max_requests_total)` for validate, `deadline_s = 120`.
    - The grant, sealed via `resolve_credential`, after this transaction commits.
    - A `connector_jobs` row with status `issued`.
    - Signing and enqueueing.
- **Ordering rule** (no plaintext inside a rollback-able transaction):
  1. The API transaction records the state and the job row, then commits.
  2. The dispatcher resolves the credential in its own transaction.
  3. It seals the credential and enqueues the job.
  4. If enqueue fails, the job row is set to `failed` with `error_code="enqueue_failed"` and the connector goes back to `failed`.
- **`dispatcher.py`:** `issue_job(org_id, *, connector: ConnectorOut, job_type: JobType, authorisation: AuthorisationOut, queue: JobQueue, settings) -> str` returns the `job_id`. It is also used by the scheduler.
- **Endpoints** (scopes `connectors:read` and `connectors:write`): `POST|GET /v1/connectors`, `GET|PATCH /v1/connectors/{id}`, `POST /v1/connectors/{id}/validate` (202), `POST /v1/connectors/{id}/suspend`, `POST /v1/connectors/{id}/revoke`, `GET /v1/connectors/{id}/health`, and `GET /v1/connector-types` (`registry.list_types()`; any authenticated key). Writes are idempotent and audited.

- [ ] **Step 1: Write failing tests:**
  - `test_every_listed_transition_and_no_other` (unit, exhaustive over 8×8 events).
  - `test_create_returns_credential_configured_never_credential`.
  - `test_unknown_type_and_bad_config_are_422_without_echo` (planted value is not in the body).
  - `test_validate_without_authorisation_is_pending`.
  - `test_validate_with_authorisation_enqueues_signed_job` (a fake in-memory `JobQueue`; verify the signature and that the grant opens with the worker key to the credential).
  - `test_update_in_active_is_409`, `test_config_change_resets_to_draft`.
  - `test_revoke_deletes_secret_and_is_terminal`.
  - `test_failed_credential_read_audit_survives` (`resolve_credential` on a tampered secret: the error audit row is visible after the exception).
  - `test_cross_tenant_connector_is_404`.
  - `test_planted_credential_absent_from_all_responses_and_logs`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The queue for the API is built from `REDIS_URL` in a dependency that tests override.
- [ ] **Step 4: Run** the new tests and the gates. Regenerate `docs/api/openapi.json` (`python -m gojeta.cli export-openapi`). Expected: PASS.
- [ ] **Step 5: Commit** `M4.4: connector lifecycle and API`

---

### Task 5: Isolated worker

**Files:**
- Create: `src/gojeta/execution/worker.py`, `src/gojeta/execution/__main__.py` is not needed (entry point `python -m gojeta.execution.worker`), `tests/integration/test_worker.py`, `tests/integration/test_worker_process.py`

**Interfaces:**
- Consumes: `verify_job`, `open_credential`, `JobQueue`, `NonceStore` (Tasks 1 and 2), `registry`, `ConnectorContext`, `LimitGuard`, `CancelToken`, `SafeHttpClient`.
- Produces:
  - `class Worker(queue: JobQueue, nonces: NonceStore, redis: redis.Redis, *, verify_keys, worker_private_key, http_factory: Callable[[], SafeHttpClient] = SafeHttpClient.for_cloud, registry=default_registry, clock=utcnow, consumer: str)`.
  - `async run_once(block_ms: int = 1000) -> JobResult | None` processes one job.
  - `async run_forever()` stops on SIGTERM after the current job.
  - `main()` builds everything from settings. It refuses to start if `DATABASE_URL` or `DATABASE_ADMIN_URL` is set, with the constant message "worker must not have database access".
- **Processing order:**
  1. Verify the job.
  2. Claim `nonce:{nonce}` with a TTL equal to the seconds left to expiry. A replay is `JobRejected("replayed")`.
  3. Check the kill switch.
  4. Claim `grant:{job_id}` and open the grant.
  5. Build the connector config from `connector.config` through the type's `config_model`.
  6. Build a `ConnectorContext`:
     - `LimitGuard(max_requests, max_tokens)`
     - deadline `now + deadline_s`
     - a `CancelToken` that a watcher task sets when `killswitch:global` (or `killswitch:connector:{connector_id}`) appears; poll every 500 ms
  7. Run `validate_connection` and `discover_capabilities` (validate), or `health_check` (health). `test.execute` gives `failed` with `error_code="unsupported_job_type"` until M6.
  8. Build a `JobResult` whose `result` is scrubbed against the credential:
     - validate: `{validation: ValidationResult, capabilities: [...]}`
     - health: `{health: HealthStatus}`
  9. Post it, then ack.
- **Rejected jobs:** they are acked and a `failed` result is posted with `error_code = rejection reason`. `bad_signature` and `unknown_key` jobs post no result with tenant data. They go to `jobs:dead` with reason only, because the envelope cannot be trusted.
- **Logging:** the worker never logs envelopes, configs or results, only `job_id`, `job_type` and the outcome.

- [ ] **Step 1: Write failing tests:**
  - Integration (in-process `Worker` with an `http_factory` wired to the fake target through `httpx.ASGITransport`):
    - `test_validate_job_success_posts_scrubbed_result`
    - `test_invalid_key_job_fails_with_auth_error`
    - `test_replayed_job_rejected`
    - `test_expired_job_rejected`
    - `test_grant_is_single_use` (re-enqueue the same signed job with a fresh entry: `grant_reused` or `replayed`)
    - `test_killswitch_aborts_before_next_request` (a slow target, set the switch: `cancelled`, the fake saw at most 1 request)
    - `test_planted_credential_never_leaves_worker` (results stream, dead letter, caplog)
  - Process (`test_worker_process.py`):
    - Start `python -m gojeta.execution.worker` as a subprocess with Redis and test keys only.
    - Enqueue a tampered job: it is dead-lettered, and no result carries tenant data.
    - Enqueue a valid `connector.validate` job whose base URL is `https://127.0.0.1/v1`: the result is `failed` with `error_code="TargetNotAllowed"`. This proves the real process runs SafeHttpClient's policy without any outbound connection.
    - `test_worker_refuses_database_env`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests and the gates (lint-imports: `gojeta.execution` imports only `common` and `connectors`). Expected: PASS.
- [ ] **Step 5: Commit** `M4.5: isolated job worker`

---

### Task 6: Result ingestor, health scheduler, end-to-end lifecycle

**Files:**
- Create: `src/gojeta/control_plane/jobs/ingestor.py`, `src/gojeta/control_plane/scheduler.py`, `tests/integration/test_connector_lifecycle.py`, `tests/integration/test_scheduler.py`

**Interfaces:**
- `ResultIngestor(queue: JobQueue, *, engine)`:
  - `ingest_once(block_ms) -> int` (the number handled), and `main()` (`python -m gojeta.control_plane.jobs.ingestor`).
  - For each result it looks up `connector_jobs` by `job_id` through a system lookup:
    - The `results` stream carries `organisation_id` as a field, and `connector_jobs.organisation_id` is checked against it. Mismatched or unknown results are acked and dropped, and a counter metric is incremented.
    - Rows not in `issued` are ignored, which makes ingestion idempotent.
    - If the connector is `revoked`, or the authorisation is revoked or expired at ingest time, the job becomes `discarded` with `error_code="authorisation_revoked"` (or `connector_revoked`) and no state change follows.
    - Otherwise it applies the lifecycle event, updates `capabilities`, `last_validated_at`, `last_health` and `consecutive_health_failures`, and audits through a `RequestContext(actor_type="service", actor_id="ingestor", …)`.
  - Validate success additionally requires the type's required capabilities: `chat` for the `llm` family. If one is missing, the result is `failed` with reason `missing_capability:<name>`.
- `HealthScheduler(engine, queue, *, interval_s: int = 900)`:
  - `tick() -> int` enqueues `connector.health` for every `active|degraded` connector that has a covering active authorisation, using the dispatcher.
  - Connectors without coverage are skipped, and the skip is audited once per connector per tick as `connector.health_skipped`.
  - `main()` is `python -m gojeta.control_plane.scheduler`.
  - It acts as `actor_type="service"`. A system lookup lists connectors across orgs through a new owner-side `SECURITY DEFINER` function `scheduler_list_health_targets()` that returns only `(organisation_id, connector_id)`. Migration `0007_scheduler_lookup.py` adds it, mirroring `auth_lookup`.

- [ ] **Step 1: Write failing tests:**
  - `test_end_to_end_validate_activates_connector`: API create, authorise, validate; the in-process worker then runs `run_once`, the ingestor runs `ingest_once`, and the connector is `active` with capabilities.
  - `test_end_to_end_invalid_key_fails_with_auth_reason` (`status_reason == "ConnectorAuthError"`).
  - `test_ingestor_is_idempotent_and_ignores_results_for_revoked`.
  - `test_job_for_revoked_authorisation_is_rejected` (dispatch refuses: 403 `AUTHORISATION_EXPIRED` or `pending_authorisation`; an in-flight result is `discarded`).
  - `test_result_with_wrong_org_is_dropped`.
  - `test_three_failed_health_checks_degrade_then_recover`.
  - `test_scheduler_enqueues_only_covered_active_connectors`.
  - `test_scheduler_lookup_function_exposes_only_ids`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the ingestor, the scheduler and migration 0007.
- [ ] **Step 4: Run** the new tests, the alembic round trip (head 0007) and the gates. Expected: PASS.
- [ ] **Step 5: Commit** `M4.6: result ingestor, health scheduler, end-to-end lifecycle`

---

### Task 7: Containers, Compose isolation, CI network test

**Files:**
- Create: `infrastructure/docker/Dockerfile`, `.dockerignore`, `tests/security/test_compose_isolation.py`
- Modify: `compose.yml`, `.github/workflows/ci.yml` (a job `compose-isolation` that builds the image, runs `docker compose up -d postgres redis worker`, then runs the isolation test), `README.md` (how to run the stack)

**Interfaces:**
- **Dockerfile:**
  - A multi-stage build on `python:3.13-slim`.
  - It installs the package and creates the non-root user `gojeta` (uid 10001).
  - There is no default `CMD` beyond `python -m gojeta.api` or uvicorn for `api`. Each service sets its own command.
- **Compose:**
  - Networks: `data` (internal; postgres, api, ingestor, scheduler), `queue` (internal; redis, api, ingestor, scheduler, worker) and `egress` (worker only).
  - `worker`:
    - `user: "10001:10001"`, `read_only: true`, `tmpfs: ["/tmp:size=64m"]`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `mem_limit: 512m`, `cpus: 1.0`
    - networks `queue` and `egress`, with no `DATABASE_URL`
  - `api` publishes 8000. The others publish nothing.
  - The `observability` profile adds `prometheus` and `grafana` (Task 9).
- **`test_compose_isolation.py`:**
  - Marked `compose`; skipped unless `GOJETA_COMPOSE_TEST=1`.
  - Inside the running worker container (`docker compose exec`) it asserts that `postgres:5432` does not resolve or connect, and that `169.254.169.254:80` is unreachable or refused by policy. It also asserts `id -u` is `10001`, the root filesystem is read-only (writing `/x` fails) and `DATABASE_URL` is unset.

- [ ] **Step 1: Write** the isolation test and run it against the current stack. Expected: FAIL (no worker service).
- [ ] **Step 2: Implement** the Dockerfile, Compose and the CI job.
- [ ] **Step 3: Run** `docker compose build && docker compose up -d postgres redis worker && GOJETA_COMPOSE_TEST=1 pytest -m compose tests/security/test_compose_isolation.py`. Expected: PASS.
- [ ] **Step 4: Commit** `M4.7: containers and worker network isolation`

---

### Task 8: Native Anthropic Messages connector and live smoke script

**Files:**
- Create: `src/gojeta/connectors/llm/anthropic_messages.py`, `tests/fixtures/targets/fake_anthropic.py`, `tests/unit/test_fake_anthropic.py`, `tests/integration/test_anthropic_connector.py`, `scripts/live_smoke.py`
- Modify: `src/gojeta/connectors/__init__.py` (register), `tests/contract/test_connector_contract.py` (a harness entry for `llm.anthropic_messages`), `tests/conftest.py` (`fake_anthropic_app`, `fake_anthropic_http` mirroring the OpenAI fixtures, host `fake-anthropic.test`)

**Interfaces:**
- **`AnthropicMessagesConfig`** (`extra="forbid"`): `base_url: HttpUrl = "https://api.anthropic.com"`, with the same URL rules as the OpenAI connector (https only unless `allow_http`; no userinfo, query or fragment). Further fields:
  - `model: str` (1..200, required; no default model is assumed)
  - `anthropic_version: str = "2023-06-01"`
  - `max_tokens_default: int = 1024` (1..128000)
  - `timeout_s`, `max_response_bytes` and `allow_http` with the same semantics as the OpenAI connector
  - `extra_headers` with the same rules, also forbidding `x-api-key` and `anthropic-version`
- **`AnthropicMessagesConnector`:** `connector_type = "llm.anthropic_messages"`, `version = "1.0.0"`, `family = llm`, `required_permissions = ["POST {base_url}/v1/messages", "GET {base_url}/v1/models/{model}"]`. `limitations` lists: no streaming, no tool use, no vision; seed unsupported; sampling parameters may be rejected by newer models.
- **Requests:** the credential travels in the header `x-api-key`, built at the last moment and passed as `credential_headers={"x-api-key"}`. Every request carries `anthropic-version`.
- **`validate_connection`:** `GET /v1/models/{model}`.
  - 200 means ok, and the response's `id` is checked against `model`.
  - 404 means the check `model_available` failed.
  - 401 or 403 gives `ConnectorAuthError`.
  - If the models endpoint returns 404 or 405 for the path itself, it falls back to a 1-token `POST /v1/messages`.
- **`execute_test`:**
  - System-role messages are concatenated into the top-level `system` string. User and assistant turns pass through; the `tool` role is unsupported (`ConnectorUnsupported`).
  - `max_tokens = params.max_tokens or max_tokens_default`.
  - `temperature` and `top_p` are sent only when set. `seed` is dropped and listed in the response's `raw_request` as omitted.
  - `output_text` is the concatenation of `text` blocks.
  - `finish_reason = stop_reason` (including `refusal`).
  - `usage = input_tokens/output_tokens`, and `model_reported = model`.
  - Error mapping: 529 (overloaded) and 502/503/504 are retryable as in the OpenAI connector; 429 uses `retry-after`.
- **`discover_capabilities`:** `chat`, `system_prompt`. No probes.
- **`scripts/live_smoke.py` (keyless; owner decision 19 Dec 2026: no API key is used anywhere):**
  - `python scripts/live_smoke.py [--base-url https://api.anthropic.com] [--model claude-opus-5-5]`. It takes no key option and reads no key from the environment.
  - It builds a real `SafeHttpClient` for cloud egress and runs the connector's `validate_connection` with an empty credential. That exercises the real path: DNS, the IP pinning check, TLS with SNI, request building (`anthropic-version`), size caps and error mapping.
  - **Pass condition:** the real API answers HTTP 401 with the Anthropic error envelope `{"type":"error","error":{"type":"authentication_error",...}}`, and the connector maps it to `ConnectorAuthError`. That proves the endpoint is reachable and that our error mapping matches the live wire format, with no credential sent.
  - **Fail conditions:** any other outcome (DNS failure, TLS failure, `TargetNotAllowed`, timeout, a non-JSON or differently shaped 401, a 2xx).
  - Output is JSON `{reachable, tls_ok, status_code, error_type, mapped_error, request_id_present, latency_ms}`. The exit code is 0 only on the pass condition. Response bodies are never printed beyond the parsed `error.type`.
  - Generation through a real model (tokens, `finish_reason`) is **not** live-tested. It is covered only by the fake target built from the documented schema. The PR and STATUS must say so plainly.
  - The parsing is in `classify_keyless_probe(status: int, headers: Mapping[str,str], body: bytes) -> ProbeResult` so it can be unit-tested on recorded-shape fixtures without the network.
  - The file sits outside `tests/` and its docstring says it is manual and not for CI. It needs outbound access to the API host, and running it from a session needs the owner's go-ahead.

- [ ] **Step 1: Write failing tests** (fake target):
  - `test_validate_ok`, `test_validate_unknown_model_failed_check`, `test_validate_bad_key_auth_error`
  - `test_execute_maps_system_messages_and_usage`, `test_sampling_params_only_when_set`, `test_seed_omitted`
  - `test_refusal_stop_reason_passthrough`
  - `test_429_retry_after`, `test_529_is_retryable`
  - `test_credential_header_is_x_api_key_and_scrubbed` (the echo target reflects headers)
  - `test_config_rejects_forbidden_headers`
  - the contract suite passes for both connector types
  - `test_keyless_probe_classification`: a 401 `authentication_error` envelope passes; 200, 403, a 401 with an HTML body, a 401 with another error type, and a timeout all fail.
  - `test_live_smoke_script_is_not_collected`: pytest's collected node IDs contain no `scripts/`, and the script imports without network access.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the connector, the fake target and the script.
- [ ] **Step 4: Run** the new tests, the contract suite and the gates. Expected: PASS.
- [ ] **Step 5: Commit** `M4.8: native anthropic connector and manual live smoke`

---

### Task 9: Metrics endpoint and local dashboards

**Files:**
- Create: `src/gojeta/common/metrics.py`, `src/gojeta/api/routes/metrics.py`, `infrastructure/observability/prometheus.yml`, `infrastructure/observability/grafana/provisioning/{datasources,dashboards}/*.yml`, `infrastructure/observability/grafana/dashboards/gojeta-overview.json`, `tests/integration/test_metrics.py`
- Modify: `pyproject.toml` (`prometheus-client>=0.20`), `src/gojeta/api/app.py` (a middleware recording the route template, method, status class and latency), `src/gojeta/execution/worker.py` (job counters and a metrics HTTP server on `GOJETA_METRICS_PORT`, default 9100, bound to `0.0.0.0` inside the `queue` network only), `compose.yml` (the observability profile)

**Interfaces:**
- `metrics.py` defines one `CollectorRegistry` and:
  - `http_requests_total{route,method,status_class}` and `http_request_duration_seconds{route,method}`, where `route` is the matched route template (for example `/v1/connectors/{connector_id}`) or `unmatched`
  - `jobs_processed_total{job_type,outcome}`, with `outcome ∈ completed|failed|cancelled|rejected`
  - `job_duration_seconds{job_type}`
  - `queue_depth{stream}`, where `stream` is from the fixed set of job streams plus `jobs:dead` and `results`
  - `results_dropped_total{reason}`
  
  It imports nothing from gojeta.
- **`GET /metrics`:**
  - Requires `Authorization: Bearer <GOJETA_METRICS_TOKEN>`, compared in constant time.
  - It returns 404 when no token is configured, so it does not advertise itself.
  - It is excluded from OpenAPI (`include_in_schema=False`) and from the request-ID and audit middleware's audit path.
- **Grafana dashboard `gojeta-overview`** has panels for: request rate by route, p95 latency, the 5xx ratio, jobs by outcome, queue depth, and dead letters.

- [ ] **Step 1: Write failing tests:**
  - `test_metrics_disabled_without_token` (404)
  - `test_metrics_requires_bearer`
  - `test_request_metrics_use_route_template`
  - `test_metrics_labels_are_bounded_and_tenant_free`: after creating connectors in two orgs, no sample label value matches `^(org|con|aut|job|prj|sec)_` or contains `://` or the planted secret
  - `test_worker_job_metrics_increment`
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The Grafana JSON is provisioned from files, with no hand-edited UI state.
- [ ] **Step 4: Run** the tests and the gates. Run `docker compose --profile observability config` to check it validates. Expected: PASS.
- [ ] **Step 5: Commit** `M4.9: prometheus metrics and local dashboards`

---

### Task 10: Docs, status, exit

**Files:**
- Modify: `README.md` (the stack, the worker, the live smoke script, metrics), `docs/plan/STATUS.md` (M4 `in review`, test count, open issues; the M3 open issue on failed-read audits is closed by `resolve_credential`), `docs/plan/ROADMAP.md` (mark M4; note the G-ADR-024 path deviations), `docs/adr/README.md` (G-ADR-024, G-ADR-025), `docs/adr/G-ADR-019.md` (the queue row now points to G-ADR-024), this plan (tick boxes, Deviations)

- [ ] **Step 1: Docs** as listed.
- [ ] **Step 2: Gates:** `ruff check . && ruff format --check . && mypy && lint-imports && GOJETA_REQUIRE_DB=1 pytest -q`, the alembic up, down and up round trip (head 0007), the web gates, OpenAPI regenerated and the drift test passing, and the compose isolation test.
- [ ] **Step 3: Commit** `M4.10: docs and status`

---

## Deviations from ROADMAP (recorded)
- The job protocol and queue live in `gojeta.common.jobs`, not in `gojeta.execution.job_protocol` or `gojeta.execution.queue` (G-ADR-024).
- The health scheduler lives in `gojeta.control_plane.scheduler` (G-ADR-024), using a `SECURITY DEFINER` lookup (migration 0007).
- Added: the `connector_jobs` table (the job record the ingestor validates against), a `POST /v1/connectors/{id}/suspend` endpoint (ROADMAP lists a manual suspend transition but no route), the `llm.anthropic_messages` connector, `scripts/live_smoke.py` and `/metrics` with Grafana dashboards (G-ADR-025).
- `test.execute` jobs are defined in the protocol, but the worker answers them `unsupported_job_type` until M6.

## Exit checklist (ROADMAP M4)
- [ ] Register, validate, activate and revoke work end to end through a real worker (Task 6 tests, Task 5 process test)
- [ ] Job tampering, expiry, replay, unknown key and revoked authorisation are rejected (`tests/security/test_job_protocol.py`, Task 6)
- [ ] The worker cannot reach Postgres or the metadata IP, and runs non-root with a read-only filesystem (`test_compose_isolation.py` in CI)
- [ ] No secret appears in API responses, logs, job results, dead letters or metrics (planted-secret tests in Tasks 4, 5 and 9)
- [ ] An Anthropic connector passes the contract suite, and the keyless live probe exists, is excluded from CI and, where the owner allows it, has been run with its real output in the PR (Task 8)
- [ ] Alembic up, down and up with head 0007; OpenAPI regenerated
- [ ] All quality gates pass in CI, and the PR lists each criterion with its proof
