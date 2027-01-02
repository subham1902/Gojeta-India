# G-ADR-028: Provisional decisions for M7–M11 (object storage, identity, hosting, evidence transport)

**Status:** Proposed, adopted provisionally on 2 Jan 2027 so M7–M11 could be built without stopping (owner instruction, see G-ADR-027). Each item is swappable behind an interface. **Nothing here creates cloud resources, spends money or touches DNS:** those steps wait for the owner (AGENTS.md §7).

## 1. Object storage (G-ADR-019, before M7)
- Evidence, report manifests and PDFs go through an `ObjectStore` protocol (`put`, `get`, `head`, `presign_get`).
- Implementations: `S3ObjectStore` (boto3; MinIO in Compose, a managed S3 in production) and `LocalObjectStore` (filesystem, dev and CI only; refuses to start when `GOJETA_ENV=production`).
- Object Lock: MinIO bucket `gojeta-evidence` created with object lock, GOVERNANCE 30 days in dev (ROADMAP M7). COMPLIANCE mode and retention periods: M9 decision, still open.
- **Amended in M9:** the local S3-compatible store is SeaweedFS (Apache-2.0, Compose profile `storage`), not MinIO: MinIO's community edition went into maintenance mode in late 2025 and is AGPL. Object Lock is configured in the production bucket (OpenTofu skeleton: GOVERNANCE in staging, COMPLIANCE in production, default 365 days); it is not exercised locally. Retention periods are proposed in `docs/security/data-handling.md`, owner to ratify.
- Integrity never depends on the store: every object's SHA-256 is recorded in Postgres and re-verified on read (`POST /v1/evidence/{id}/verify`).

## 2. Evidence transport (deviation from ROADMAP M7)
- ROADMAP M7 has the worker upload to presigned PUT URLs. Until the customer-side runner (M13), the worker instead returns each trial's redacted request and response **inside its job result**, with the SHA-256 it computed. The ingestor recomputes the hash, rejects a mismatch (`EVIDENCE_INTEGRITY`), and writes the object.
- Why: the cloud worker holds no storage credentials and needs no second egress route (its HTTP client only reaches the authorisation's allowlist). The result stream cap for `test.execute` rises to 1 MiB, and the per-trial body is capped (64 KiB each side, truncation recorded).
- Presigned uploads return with the runner in M13, where the runner is outside Gojeta's network.

**As built in M7:** the stored object is the canonical JSON of the trial evidence (the bytes the worker hashed), so `POST /v1/evidence/{id}/verify` is a plain re-hash. The ingestor additionally refuses evidence looser than the organisation's `evidence_mode` (`EVIDENCE_POLICY`). The authorisation document upload takes a raw `application/pdf` body instead of multipart.

## 3. Identity provider (G-ADR-019, before M8)
- Standard OIDC authorisation code + PKCE against any compliant issuer, configured by `GOJETA_OIDC_ISSUER`, `GOJETA_OIDC_CLIENT_ID`, `GOJETA_OIDC_CLIENT_SECRET`, `GOJETA_OIDC_REDIRECT_URI`.
- Reference deployment: Keycloak (Apache-2.0), Compose profile `identity`. Tests use an in-process fake issuer with its own JWKS; no real IdP is called in CI.
- MFA is read from the ID token's `amr`/`acr` claims, so any IdP that enforces MFA works.
- **As built in M8 (migration 0011).** `users` is global: the app role can only see itself (`app.user_id`) or members of the current organisation, and cannot write it. Sign-in runs before any tenant is known, so six IDs-only `SECURITY DEFINER` functions do the cross-tenant lookups: `auth_find_user`, `auth_claim_user` (binds an IdP identity to an invited user once, only for a verified email), `auth_user_memberships`, `auth_operator_grants`, `auth_is_operator` and `invite_user`. Each returns ids, roles and expiry only. **Needs owner acceptance** like the earlier RLS bypasses.
- Sessions are opaque ids in Redis (`session:<sha256(id)>`), 8 h absolute and 30 min idle; CSRF is a per-session token compared in constant time. The browser reaches the API through the web origin (`next.config.ts` rewrites `/v1/*`), so cookies stay first-party and no CORS is needed.
- The Keycloak Compose profile moves to M9 with the other Compose services.

## 4. Hosting, region, residency, backups (G-ADR-019, before M9) — proposal only
- Proposal: AWS `ap-south-1` (Mumbai) primary, backups copied to `ap-south-2` (Hyderabad), so data stays in India for DPDP-sensitive clients. RDS PostgreSQL 16 with point-in-time recovery, ElastiCache Redis with AOF, S3 with Object Lock COMPLIANCE, KMS for the secret-store KEK, ECS Fargate for api/worker/scheduler/ingestor, the web app on Vercel (G-ADR-025).
- RPO ≤ 15 min, RTO ≤ 4 h (ROADMAP proposal).
- IaC is written in OpenTofu under `infrastructure/deployment/` and **not applied**. A restore drill is run locally against Postgres as a rehearsal; the real drill runs on the chosen cloud.

## 5. Scheduler lookup for assessment expiry
- The M6 scheduler expires `pending_approval`/`queued` assessments whose authorisation lapsed. This needs one more IDs-only `SECURITY DEFINER` function, `scheduler_list_expiring_assessments()`, returning `(organisation_id, assessment_id)`, in the style of migration 0007. Needs owner acceptance like the earlier two.
- The ingestor's expiry sweep covers `execution_jobs` too by extending `ingestor_list_expired_jobs()` (same IDs-only shape).

## Alternatives
- Stop and ask at each decision: rejected by the owner's instruction for this stretch.
- Presigned uploads now: needs storage reachable from the worker and a storage egress exception; deferred to M13.

## Impact
- STATUS lists each item as "provisional, owner to ratify". The M11 report repeats them.
