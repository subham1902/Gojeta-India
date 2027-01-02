# Backup and restore

**Status:** procedure written and rehearsed locally (M9). The production drill on the chosen cloud is still owed: it needs the hosting decision (G-ADR-028 §4 is a proposal) and cloud resources.

## Targets (proposal, owner to ratify)
- **RPO ≤ 15 minutes:** managed PostgreSQL with point-in-time recovery (continuous WAL archiving), evidence objects written once and never changed.
- **RTO ≤ 4 hours:** from the decision to restore until the API answers and a published report verifies.

## What must be restored together
| Data | Where | How it is protected |
|---|---|---|
| Control-plane database (tenants, assessments, findings, reports, audit log, encrypted secrets) | PostgreSQL | Point-in-time recovery; daily snapshot copied to a second region in India (proposal: `ap-south-2`). |
| Evidence objects (trial evidence, authorisation PDFs, report PDFs and manifests) | S3-compatible store | Write-once keys, versioning, Object Lock (COMPLIANCE in production), cross-region replication. |
| Secret-store KEK | KMS (production) / `GOJETA_SECRET_KEK` (local) | Key material never in backups; without it the `secrets` table cannot be decrypted. |
| Job, report and pepper keys | Secret manager | Same. Restoring data with a different pepper invalidates every API key. |
| Redis | Queue, sessions, kill-switch markers | Not restored. After a restore: users sign in again, in-flight jobs expire and are re-run, operators re-check kill switches (`docs/operations/kill-switch.md`). |

The database rows and the objects must come from the same point in time or later objects: a row whose object is missing fails verification (`POST /v1/evidence/{id}/verify`).

## Restore procedure (production, once hosting exists)
1. Declare the incident and freeze writes: engage the global kill switch and scale the API to zero.
2. Restore PostgreSQL to the chosen time into a **new** instance. Never overwrite the damaged one; it is evidence.
3. Point the object store at the replica bucket if the primary is lost (objects are immutable, so a newer replica is safe).
4. Run `alembic current` and confirm the head matches the release.
5. Start the API against the new instance with the same KEK, pepper and signing keys.
6. Verify: `GET /v1/health/ready`; re-verify a sample of published reports (`POST /v1/reports/{id}/verify`) and evidence (`POST /v1/evidence/{id}/verify`).
7. Release the kill switch, then record the timings here.

## Local rehearsal
`scripts/restore_drill.py` dumps the database (`pg_dump --format=custom`), restores it into a scratch database, compares every table's row count, re-hashes every evidence object the restored rows point to, prints timings and drops the scratch database.

```bash
set -a; . ./.env; set +a
python scripts/restore_drill.py   # GOJETA_PG_BIN=/usr/lib/postgresql/16/bin if the default client is newer than the server
```

It also runs in CI after the Slice A demo (`tests/end_to_end/test_slice_a.py::test_restore_drill_after_slice_a`), so a schema change that breaks dump and restore fails the build.

### Recorded run (2 Jan 2027, cloud sandbox, PostgreSQL 16.16)
After a full Slice A run (findings confirmed, report published):

```json
{
  "dump_bytes": 175625,
  "dump_seconds": 0.12,
  "restore_seconds": 0.4,
  "total_seconds": 0.52,
  "tables": 29,
  "rows": 138,
  "tables_with_mismatched_counts": [],
  "evidence_objects_checked": 15,
  "evidence_objects_failed": [],
  "result": "PASS"
}
```

This shows the procedure and the checks work. It says nothing about production timings, which depend on data volume and the managed service. The RTO exit criterion is met only by the cloud drill.
