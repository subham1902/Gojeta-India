# G-ADR-023: Secret storage and key management (interim implementation)

**Status:** Accepted for development and CI, 18 Dec 2026. The human owner asked the agent to continue with the recommended option instead of deciding themselves, so this is a delegated decision: ratify or replace it before M9. It resolves the G-ADR-019 item "Secret storage and key management (before M3)" for M3 only. It does not approve storing real customer credentials (see Constraints).

## Context
M3 introduces connector credentials (API keys for customer LLM endpoints). The baseline requires that credentials are held only as references (`sec_…`), never returned by the API, never logged and never placed in evidence. The hosting cloud, and so any cloud KMS, is not decided until M9 (G-ADR-019).

## Decision
1. All code depends on the `SecretStore` protocol in `gojeta.control_plane.secrets` (`put`, `get`, `delete`; each takes the caller's transaction connection and `RequestContext`, so the audit write shares the transaction). Rotation is an operation of the local store and the `rotate-kek` CLI, not of the protocol. No other module touches ciphertext or keys.
2. M3 ships one implementation, `LocalEncryptedSecretStore`:
   - AES-256-GCM through the `cryptography` package, a random 96-bit nonce per secret, associated data `organisation_id|secret_id`.
   - Each secret is encrypted directly under the KEK. This is a data key, not envelope encryption with a per-secret data key; a KMS-backed store at M9 may add one.
   - The key-encryption key (KEK) is 32 random bytes, base64url, supplied only by the environment variable `GOJETA_SECRET_KEK` (`Settings.secret_kek: SecretStr`). It is never stored in the database, logs, responses or git.
   - Rows carry `kek_version`; the store holds a keyring of versions, encrypts with the current one and decrypts by the row's version. Rotation (`python -m gojeta.cli rotate-kek`) re-encrypts rows still on the old version as `gojeta_owner`, idempotently, and returns the row count.
   - Every `get` writes the audit event `secret.accessed`; `put` and `delete` write `secret.created` and `secret.deleted`. Audit details hold the secret id and purpose, never the value.
3. A KMS-backed store (cloud KMS envelope encryption) implements the same protocol in M9, once the hosting ADR is decided. Migration path: read through the old store, write through the new one, then drop the local store.

## Constraints
- `LocalEncryptedSecretStore` is for development, CI and the fake targets only. No real customer credential may be stored by it. This matches the G-ADR-019 rule "no customer data" before M9. It is enforced in code: the store refuses to build when `GOJETA_ENV=live`.
- Callers must commit the transaction before using the plaintext returned by `get`, so the `secret.accessed` audit row cannot be lost to a rollback.
- The application refuses to start the secret store without a valid KEK. Tests use a fixed throwaway KEK defined in `tests/conftest.py`, never the value in `.env.example`.
- Plaintext is handled as `SecretBytes` (repr hidden) and converted to a header value only when the request is built. Python cannot guarantee the bytes are cleared from memory afterwards.

## Alternatives considered
- **Cloud KMS now:** right for production but blocked by the open hosting decision.
- **HashiCorp Vault:** strong, but an extra stateful service before there is any production environment.
- **Postgres `pgcrypto`:** the key would travel in SQL, where logs and `pg_stat_statements` can capture it.
- **Customer-managed secrets only:** pushes the problem into the runner (M13) and leaves the cloud connector without credentials.

## Impact and migration
- New table `secrets` (migration 0005), new settings `GOJETA_SECRET_KEK` (plus version and old-key settings for rotation), new dependency `cryptography`.
- Replacing the store at M9 needs no schema change to `connectors` or `systems`, which hold only the `sec_…` reference.
