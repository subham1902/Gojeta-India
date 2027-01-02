# Incident response

Applies to any event that may affect the confidentiality, integrity or availability of customer data, tests run against customer systems, or Gojeta's own keys.

> **Legal timelines are not set here.** Reporting duties (for example CERT-In directions and the DPDP Act and Rules) must be confirmed from the official sources and recorded by the owner before the first engagement. Until then the internal target below is a goal, not a statement of any statutory deadline.

## Roles
- **Incident lead:** the on-call engineer until the owner appoints someone else.
- **Owner:** decides on customer and regulator notification.
- **Scribe:** keeps the timeline (UTC and IST) in the incident record.

## 1. Detect
Signals: alerts on error rate, queue depth, job latency and limit hits (`docs/operations/observability.md`); `EVIDENCE_INTEGRITY` discards in the ingestor; failed report or evidence verification; unexpected `operator` actions in the audit log; gitleaks or image-scan failures; a customer report.

## 2. Triage (target: within 1 hour of detection)
Classify:
- **SEV1:** customer data exposed or altered, a test ran outside its authorisation, or a signing key or KEK leaked.
- **SEV2:** a control failed without known exposure (for example tenant isolation test failure in production, scrubber gap).
- **SEV3:** degraded service, no data impact.

## 3. Contain
- Stop testing: engage the global kill switch (`POST /v1/admin/killswitch {"scope":"global","engaged":true}` or the `redis-cli` fallback in `kill-switch.md`). For one engagement: cancel the assessment or revoke its authorisation.
- Revoke exposed API keys and connectors; rotate keys per `key-rotation.md`.
- Revoke operator grants that are not needed (`POST /v1/operator-grants/{id}/revoke`).
- Do not delete anything: audit rows and evidence are append-only by design and are the record of what happened.

## 4. Preserve evidence
- Snapshot the database and copy the relevant object-store prefixes; note the hashes.
- Export the audit log for the affected organisations (`GET /v1/audit-events`) and the service logs for the window. Logs are scrubbed, so they can be shared with investigators.
- Record the release (image digests from the GitHub release notes).

## 5. Notify
- The owner decides, with the facts from steps 2–4. Internal target: an initial notice to affected customers within 6 hours of classifying a SEV1.
- The notice says what happened, which data and systems, what Gojeta has done, and what the customer should do. It never includes secrets or other customers' data.

## 6. Recover
Restore from backup if data was altered (`backup-restore.md`), verify published reports and evidence, release the kill switch, and watch the signals for 24 hours.

## 7. Review (within 5 working days)
Blameless write-up: timeline, root cause, what detected it, what slowed the response, and actions with owners. Add a test for the failure where one can be written.
