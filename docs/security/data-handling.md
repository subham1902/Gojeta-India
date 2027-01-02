# Data handling

**Status:** describes what the code does today (M2–M9) and proposes retention periods for the owner to ratify.

## What Gojeta stores
| Class | Examples | Where | Protection |
|---|---|---|---|
| Account data | organisation names, user names and emails, memberships, operator grants | PostgreSQL | Row-level security per organisation (`ENABLE` + `FORCE`); users visible only to themselves and their organisations. |
| Engagement records | projects, authorisations (with signed PDF), AI-system inventory, assessments | PostgreSQL + object store | RLS; authorisation PDF hash-checked and attachable once. |
| Connector credentials | target API keys, optional attacker-model key | PostgreSQL `secrets` table | AES-256-GCM envelope encryption (G-ADR-023); only the worker decrypts, per job, via a sealed grant; never logged or returned. |
| Test evidence | prompts sent, responses received, detector results | Object store, hash recorded in PostgreSQL | Redacted by default (`redacted` mode masks emails, phone numbers, PAN, Aadhaar, cards, tokens); `metadata_only` keeps no text; credentials are scrubbed before hashing. Write-once. |
| Findings and reports | findings, review history, signed report PDFs and manifests | PostgreSQL + object store | Append-only history; published reports frozen by trigger and signed (Ed25519). |
| Audit log | who did what, when, from where | PostgreSQL | Append-only; the app role cannot update or delete. |
| Operational logs and traces | request ids, organisation ids, job ids | Log pipeline | Every message, extra field, exception and span attribute passes the scrubber (`gojeta.observability`). |

## Evidence modes (per organisation policy)
- `redacted` (default): personal data and secrets masked before storage.
- `full`: raw text kept, matches still counted; for customers who need verbatim evidence and accept the risk in writing.
- `metadata_only`: no prompt or response text, only outcomes, timings and hashes.
The ingestor refuses evidence looser than the organisation's current policy.

## Where data goes
- Test traffic goes only to targets on the authorisation's allowlist, through `SafeHttpClient` (SSRF guard, DNS pinning, size caps).
- No Gojeta-held model keys exist. Adaptive tests use an attacker model the customer chooses (G-ADR-029).
- Processing location: proposed India regions (see `subprocessors.md`).

## Retention (proposal, owner to ratify)
| Class | Proposed period |
|---|---|
| Test evidence and reports | `organisations.policy.retention_days` (default 365 days), then deleted; Object Lock keeps objects immutable until then. |
| Audit log | 3 years. |
| Operational logs | 90 days. |
| Backups | 35 days of point-in-time recovery, 12 monthly snapshots. |
| Account data | While the contract lasts, then 90 days. |
Automatic deletion jobs are not built yet; they are listed as remaining work.

## Customer rights
Export: the API returns every record an organisation owns. Deletion on request: manual until the deletion job exists; audit rows are kept for the audit retention period.
