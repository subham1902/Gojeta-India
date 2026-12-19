# G-ADR-024: Job queue and job-protocol placement

**Status:** Accepted, 19 Dec 2026. The human owner chose Redis Streams when asked (G-ADR-019 item "Queue / orchestration, before M4").

## Context
M4 moves connector validation and health checks into an isolated worker that receives signed jobs (ROADMAP §3 M4, baseline 3.1). G-ADR-019 left the queue technology open, with Redis Streams as the interim default. ROADMAP places the job protocol in `gojeta.execution.job_protocol`. However, the control plane must build and sign jobs, and the import-linter contract "API layer does not reach into workers" forbids `gojeta.api` from importing `gojeta.execution`, including indirectly through `gojeta.control_plane`.

## Decision
1. **Queue:** Redis Streams behind the `JobQueue` protocol, exactly as ROADMAP §3 M4 specifies:
   - streams `jobs:{job_type}`, consumer group `workers`
   - `XAUTOCLAIM` after 5 min idle, max 3 deliveries, then the dead-letter stream `jobs:dead`
   - results on the stream `results`
   - nonces recorded with `SET nonce:{nonce} 1 NX EX <ttl>`
2. **Placement (deviation from ROADMAP's module path):** the job protocol (models, canonical JSON, Ed25519 signing and verification, credential grants) and the queue live in `gojeta.common.jobs`.
   - That package imports nothing else from `gojeta`, so the existing "common imports nothing else" contract keeps it pure.
   - The control plane, the worker (`gojeta.execution.worker`) and the later runner (M13) all import it from there.
   - `gojeta.execution` still never imports `gojeta.control_plane` or `gojeta.api`.
3. **Health scheduler placement (deviation):** the scheduler that enqueues `connector.health` jobs needs the database, the signing key and the secret store to issue credential grants. It therefore lives in the control plane (`gojeta.control_plane.scheduler`) and runs as its own process, acting with `actor_type="service"`. M3's STATUS open issue anticipated this: execution code cannot issue grants.
4. **Credential grants:** a credential travels to the worker only inside the job, as an X25519 sealed box:
   - an ephemeral X25519 key agreement with the worker's public job key
   - HKDF-SHA256 key derivation
   - AES-256-GCM encryption with associated data `job_id`
   
   The grant is single use: the worker records `grant:{job_id}` with `SET NX`. Keys come from `GOJETA_WORKER_JOB_PUBLIC_KEY` (control plane) and `GOJETA_WORKER_JOB_PRIVATE_KEY` (worker only).

## Alternatives
- *Postgres-backed queue.* Simpler to operate, but the worker would need a database route, which baseline 3.1 forbids.
- *Celery.* Heavier, adds its own serialisation and retry semantics, and hides delivery counts behind its own model.
- *Keep `gojeta.execution.job_protocol` and add an import-linter exception for the API.* Rejected because it weakens a boundary contract to make code compile (AGENTS.md §3).

## Impact
- The ROADMAP M4 module paths change as above. The M4 plan records this.
- Swapping the queue later means writing a new `JobQueue` implementation. Callers do not change.
