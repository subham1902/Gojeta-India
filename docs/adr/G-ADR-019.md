# G-ADR-019: Deadlines for open decisions

**Status:** Accepted. Each open item from baseline section 2.1 must have its own ADR before the milestone shown. Until then, the interim default applies, for development only.

| Open decision | Decide before | Interim default (dev only) |
|---|---|---|
| Secret storage and key management | M3 | Decided for dev/CI in [G-ADR-023](G-ADR-023.md) (`LocalEncryptedSecretStore`); KMS-backed store at M9 |
| Queue / orchestration | M4 | **Resolved:** Redis Streams behind a `JobQueue` protocol ([G-ADR-024](G-ADR-024.md)) |
| Object storage provider | M7 | MinIO (S3 API, object lock enabled) in Compose |
| Judge-model provider and data terms | First use of `llm_judge` | `llm_judge` disabled |
| Identity provider (OIDC) | M8 | Scoped API keys only |
| Hosting cloud, region, data residency, subprocessors | M9 (before any real customer data) | none: no customer data allowed |
| Backup, RPO/RTO, retention periods | M9 | n/a |
| Runner packaging and update channel | M13 | n/a |
| Commercial quotas and pricing tiers | M14 | n/a |
| SSO, customer-managed keys, multi-region | M16 | n/a |
A milestone may not start while a decision listed for it is still open.
