# Key rotation

Every key below is generated locally and lives only in the environment or a secret manager. None is ever committed, logged or shown again after creation.

| Key | Used for | Rotation effect | Overlap mechanism |
|---|---|---|---|
| API keys (`gjk_…`) | Machine access per organisation | New key shown once | `POST /v1/api-keys/{id}/rotate`: the old key keeps working for 24 h, then expires. |
| `GOJETA_JOB_SIGNING_KEY` / `_ID` | Control plane signs job envelopes | Worker must trust the new key first | `GOJETA_JOB_VERIFY_KEYS=new=…,old=…` on workers. |
| `GOJETA_WORKER_JOB_PRIVATE_KEY` / `GOJETA_WORKER_JOB_PUBLIC_KEY` | Sealing per-job credential grants to the worker | In-flight jobs sealed to the old key fail | Drain the queue (or wait past the job TTL) before switching. |
| `GOJETA_REPORT_SIGNING_KEY` / `_ID` | Signing report manifests | Old reports must still verify | `GOJETA_REPORT_VERIFY_KEYS=old-id=<public key>` keeps old signatures verifiable. |
| `GOJETA_SECRET_KEK` (local) / KMS key (production) | Envelope encryption of connector credentials | Secrets must be re-encrypted | `GOJETA_SECRET_KEK_OLD` + `_OLD_VERSION`, then `python -m gojeta.cli rotate-kek`. |
| `GOJETA_API_KEY_PEPPER` | Hashing API keys | **Every API key stops working** | None by design. Rotate only after a suspected leak, then re-issue keys. |
| OIDC client secret | Sign-in | Sign-in fails until both sides match | Set the new secret in the IdP and in `GOJETA_OIDC_CLIENT_SECRET` in one change; sessions already issued continue. |

`python -m gojeta.cli gen-job-keys --key-id k2` prints a new job signing pair, worker grant pair and report signing key to stdout only.

## Job signing key (no downtime)
1. Generate `k2` with `gen-job-keys --key-id k2`.
2. Workers: `GOJETA_JOB_VERIFY_KEYS=k2=<pub>,k1=<pub>`; restart workers.
3. API and scheduler: `GOJETA_JOB_SIGNING_KEY=<k2 private>`, `GOJETA_JOB_SIGNING_KEY_ID=k2`; restart.
4. After the longest job TTL has passed, remove `k1` from the workers' list.

## Report signing key
1. Note the current key id and public key: `GET /v1/report-signing-key`.
2. Set the new `GOJETA_REPORT_SIGNING_KEY` and a new `GOJETA_REPORT_SIGNING_KEY_ID`.
3. Add the old one to `GOJETA_REPORT_VERIFY_KEYS` (`old-id=<public key>`). Keep it there for as long as any report signed with it may be checked, in practice for the retention period.
4. Tested by `tests/end_to_end/test_m7_reports.py::test_reports_signed_before_a_key_rotation_still_verify`.

## Secret-store KEK
1. Move the current key to `GOJETA_SECRET_KEK_OLD` / `GOJETA_SECRET_KEK_OLD_VERSION`.
2. Set a new `GOJETA_SECRET_KEK` with a higher `GOJETA_SECRET_KEK_VERSION`.
3. Run `python -m gojeta.cli rotate-kek` with the owner database URL. It re-encrypts every secret.
4. Remove the old key once the command reports success.

## After a suspected leak
Rotate the affected key immediately, revoke API keys that may have been seen (`POST /v1/api-keys/{id}/revoke`), and follow `docs/operations/incident-response.md`.
