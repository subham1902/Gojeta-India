---
name: Release checklist
about: Manual release gates that CI cannot check (baseline 14.2)
title: "Release vX.Y.Z checklist"
labels: release
---

Automated by `.github/workflows/release.yml` (must be green): lint and types, unit, integration, contract, security and tenant-isolation tests, migrations up and down, OpenAPI drift, web checks, image scan (no critical), SBOM, secret scan, IaC validation, signing.

Manual:
- [ ] Deployment smoke test on staging: `/v1/health/ready`, sign-in, Slice A demo against the staging fake target, report verifies.
- [ ] Backup and restore: latest drill recorded in `docs/operations/backup-restore.md` within the last 90 days, and within the RTO.
- [ ] No open critical security findings in release scope (`docs/security/` review, image scan report).
- [ ] New or changed ADRs accepted by the owner.
- [ ] Subprocessor list and data-handling statement still accurate.
- [ ] Framework references used in client-facing text verified against their sources.
- [ ] Release notes list image digests and cosign verification command.
