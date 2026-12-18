# M3 Connector Contract, Secret Store, Safe Egress Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking. Tick boxes in this file as you go, and update `docs/plan/STATUS.md` at the end of each task.

**Goal:** a typed connector contract, one real connector (an OpenAI-compatible chat API), credentials kept only as encrypted references, and an outbound HTTP client that cannot be pointed at internal networks.

**Architecture:**
- `gojeta.common.net.SafeHttpClient` is the only code allowed to import `httpx`. It resolves DNS once per request, validates every address, and connects to the pinned IP.
- `gojeta.control_plane.secrets` holds the `SecretStore` protocol and `LocalEncryptedSecretStore` (AES-256-GCM, [G-ADR-023](../../adr/G-ADR-023.md)).
- `gojeta.connectors` holds the contract, the registry and the OpenAI-compatible connector. A connector receives its credential and HTTP client through `ConnectorContext`; it imports nothing from `control_plane`, `api` or `execution`.
- M3 adds no HTTP endpoints. The connector lifecycle API is M4, so `docs/api/openapi.json` must not change.

**Tech stack:** Python 3.13, httpx (now a runtime dependency), `cryptography`, Pydantic v2, SQLAlchemy 2, Alembic, Starlette (fake target), pytest, `trustme` (dev only, one loopback TLS test).

**Spec:** `docs/plan/ROADMAP.md` §1 (global constraints) and §3 M3; `docs/architecture/baseline-v1.0.md` §7.2, §9; [G-ADR-018](../../adr/G-ADR-018.md) (limits), [G-ADR-023](../../adr/G-ADR-023.md) (secrets).

## Global Constraints
- Python ≥ 3.12; all code in `src/gojeta/`; every import-linter contract in `pyproject.toml` stays green. `connectors` must not import `control_plane`, `api` or `execution`.
- IDs: `{prefix}_{26-char Crockford ULID}`; the new prefix is `sec`.
- Outbound HTTP to customer-controlled URLs goes only through `gojeta.common.net.SafeHttpClient`. No other module imports `httpx` or `requests` (enforced by a test, Task 1).
- Blocked IPv4: `0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.168/16, 198.18/15, 224/4, 240/4`. Blocked IPv6: `::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8, ::ffff:0:0/96` (mapped addresses are checked as IPv4) and `fd00:ec2::254`. **Stricter than ROADMAP (recorded deviation):** also `::/96` (IPv4-compatible), `64:ff9b::/96` and `64:ff9b:1::/48` (NAT64), `2002::/16` (6to4) and `2001::/32` (Teredo); these ranges (IPv4-compatible, NAT64, 6to4, Teredo) are blocked outright (ruling P3), with no embedded IPv4 extracted; only mapped (`::ffff:0:0/96`) addresses are judged as IPv4.
- Ports: 443 always; 80 only if `allow_http=True`; others only through an explicit allowlist. Redirects: at most 3, each re-validated. Response size: 2 MiB default, configurable up to 20 MiB per connector. Timeouts: connect 5 s, read from config.
- `allow_private_networks=True` exists only for the customer-side runner (M13). The cloud code path hard-codes `False`.
- Secrets: AES-256-GCM, AAD = `organisation_id|id`, KEK only from `GOJETA_SECRET_KEK` (a keyring of versions, see Task 2); the local store refuses `GOJETA_ENV=live`. The plaintext never appears in logs, errors, `repr`, API responses, audit details or exception messages. Every `SecretStore.get` is audited.
- Retries: only on `ConnectorTimeout` and `ConnectorRateLimited`, at most 3, backoff 1 s, 4 s, 16 s, capped by the deadline.
- Tenant tables: `organisation_id` NOT NULL, ENABLE + FORCE ROW LEVEL SECURITY, policy `organisation_id = current_setting('app.org_id', true)`; `gojeta_app` stays NOSUPERUSER NOBYPASSRLS.
- No real LLM or customer endpoint in tests or CI. Use `tests/fixtures/targets/fake_openai.py`.

## Review Focus
1. **DNS rebinding.** A hostname that resolves public on the first lookup and private on the second must never reach the private address. The client resolves once and connects to the pinned IP. Test: `test_dns_rebinding_cannot_reach_private_ip` (Task 1).
2. **IP-literal and URL tricks.** Decimal (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f.1`), short forms (`127.1`), IPv6-mapped (`::ffff:127.0.0.1`), zone ids (`fe80::1%eth0`), userinfo (`https://good.example@127.0.0.1/`), trailing-dot hosts, and a hostname with a mixed-case or IDN form of a blocked name. All must be refused or normalised before the policy check. Test: `test_ip_literal_forms_are_blocked` (Task 1).
3. **Credential leakage on redirects.** A redirect to another host (or from https to http) must not forward the `Authorization` header or any configured credential header. Test: `test_redirect_to_other_host_drops_credential_headers` (Task 1).
4. **Response bombs.** A response larger than the cap, including a small gzip body that expands past it, is cut off while streaming and raises `SizeLimitError` (connectors map it to `LimitExceeded`); decompression itself is bounded (`max_length`), so memory stays near the cap; the connector never buffers the body whole. Tests: `test_response_size_cap_applies_after_decompression`, `test_decoder_output_is_bounded_per_chunk` (Task 1).
5. **Cross-tenant secret use.** A ciphertext row copied from org A into org B must fail to decrypt (AAD), and a secret reference from org A resolved in org B's context must behave like an unknown id. Tests: `test_ciphertext_moved_between_orgs_fails`, `test_get_other_orgs_secret_is_not_found` (Task 2).
6. **Ambient proxy and pooled-connection reuse.** The client ignores `HTTPS_PROXY`/`ALL_PROXY` and CA env vars (`trust_env=False`), and never reuses a TLS connection across hostnames (pooling is keyed on the pinned IP, so two names on one IP would share a connection verified for the wrong name). Tests: `test_env_proxy_vars_are_ignored`, `test_no_connection_reuse_across_hostnames` (Task 1).
7. **Credential echoed by the target.** A target that reflects request headers or the key in an error body must not cause the key to appear in `ConnectorError` messages, logs or `raw_request`/`raw_response`. Test: `test_target_echoing_credential_is_scrubbed` (Task 5).
8. **Audit of a secret read that is then rolled back.** `SecretStore.get` audits inside the caller's transaction, so the plaintext must only be used after that transaction commits. Test: `test_get_audit_row_visible_after_commit` (Task 2).

---

## File Structure

| File | Responsibility |
|---|---|
| `pyproject.toml` (modify) | add `cryptography>=43`; move `httpx>=0.27` to runtime dependencies; add `trustme` to the `dev` extra |
| `src/gojeta/common/config.py` (modify) | `secret_kek: SecretStr \| None`, `secret_kek_version: int = 1`, `secret_kek_old: SecretStr \| None`, `secret_kek_old_version: int \| None` |
| `src/gojeta/common/net/__init__.py` | exports `SafeHttpClient`, `TargetNotAllowedError`, `SizeLimitError`, `HttpPolicy` |
| `src/gojeta/common/net/ip_policy.py` | `parse_host`, `is_blocked_ip`, `check_resolved(addresses, policy)` (no I/O) |
| `src/gojeta/common/net/safe_http.py` | `SafeHttpClient` (resolve once, pin, redirects, size cap, headers) |
| `src/gojeta/common/secrets_util.py` | `SecretBytes` wrapper with hidden repr, `scrub(text, secrets)` |
| `infrastructure/migrations/versions/0005_secrets.py` | `secrets` table, RLS, grants, owner rotation policy |
| `src/gojeta/control_plane/secrets/store.py` | `SecretStore` protocol, `SecretNotFound` |
| `src/gojeta/control_plane/secrets/local.py` | `LocalEncryptedSecretStore` |
| `src/gojeta/cli.py` (modify) | `rotate-kek` |
| `src/gojeta/connectors/base/contract.py` | models, errors, `map_http_error`, `with_retries`, `AssuranceConnector`, `ConnectorContext`, `LimitGuard`, `CancelToken` |
| `src/gojeta/connectors/registry.py` | `Registry` class, default instance, module functions `register`, `get`, `list_types` |
| `src/gojeta/connectors/llm/openai_compatible.py` | the connector |
| `tests/fixtures/targets/fake_openai.py` | fake target (Starlette) with behaviours |
| `tests/planted.py` | planted-secret scan helpers (a module next to `tests/helpers.py`; do not create a `tests/helpers/` package, it would shadow the existing module) |
| `tests/security/test_ssrf.py`, `tests/security/test_secret_store.py`, `tests/unit/test_no_direct_http.py` | security tests |
| `tests/contract/test_connector_contract.py` | parametrised connector suite |
| `tests/unit/test_ip_policy.py`, `tests/unit/test_connector_contract_models.py`, `tests/integration/test_openai_connector.py` | unit and integration tests |

`gojeta.common` imports nothing else from `gojeta` (existing contract), so `common.net` and `common.secrets_util` stay dependency-free. `control_plane.secrets` may import `common`, `audit` and `db`. `connectors` may import `common` only.

---

### Task 1: Safe outbound HTTP client

**Files:**
- Create: `src/gojeta/common/net/{__init__,ip_policy,safe_http}.py`, `tests/unit/test_ip_policy.py`, `tests/security/test_ssrf.py`, `tests/unit/test_no_direct_http.py`
- Modify: `pyproject.toml` (httpx to runtime deps, `trustme` to the dev extra)

**Interfaces:**
- Produces:
  - `ip_policy.parse_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | str`: returns an address object for every IP-literal form (decimal, octal, hex, short, bracketed v6, v6 with zone id stripped and rejected, v4-mapped unwrapped to IPv4); otherwise returns the lower-cased, IDNA-encoded hostname without a trailing dot.
  - `ip_policy.is_blocked_ip(ip) -> bool` for the ranges in Global Constraints, including the stricter IPv6 additions (mapped addresses are judged as IPv4; IPv4-compatible, NAT64, 6to4 and Teredo ranges are blocked outright, ruling P3).
  - `class HttpPolicy(frozen dataclass)`: `allow_http: bool = False`, `allowed_ports: frozenset[int] = frozenset()`, `max_redirects: int = 3`, `max_response_bytes: int = 2 * 1024 * 1024` (hard ceiling 20 MiB, larger raises `ValueError`), `connect_timeout_s: float = 5.0`, `read_timeout_s: float = 60.0`.
  - `class SafeHttpClient`:
    - `SafeHttpClient.for_cloud(policy: HttpPolicy | None = None, *, resolver: Resolver | None = None, transport: httpx.AsyncBaseTransport | None = None)` (there is no private-network switch on `HttpPolicy` or `for_cloud`); `Resolver = Callable[[str, int], Awaitable[list[str]]]` (default uses `asyncio.get_running_loop().getaddrinfo`). `resolver` and `transport` exist for tests only. The constructor is private; the runner-only factory `SafeHttpClient._for_runner(...)` arrives in M13 and is not written now.
    - `with_limits(*, read_timeout_s: float | None = None, max_response_bytes: int | None = None, allow_http: bool | None = None) -> SafeHttpClient`: returns a client with tightened timeouts and `allow_http` (`read_timeout_s` can only be lowered; `allow_http` can be turned on only if the base policy allows it); `max_response_bytes` may be raised up to the 20 MiB ceiling (ruling P4). Connectors build their per-call client from their config with this method; `ConnectorContext.http` is the base client.
    - `async request(method: str, url: str, *, headers: Mapping[str, str] | None = None, content: bytes | None = None, json: Any = None, credential_headers: frozenset[str] = frozenset(), deadline: datetime | None = None) -> SafeResponse`.
    - `SafeResponse`: `status_code: int`, `headers: Mapping[str, str]`, `content: bytes`, `url: str` (the final URL, no userinfo), `elapsed_ms: int`.
    - Errors (all subclass `HttpError`): `TargetNotAllowedError(reason: str)` (message never includes the resolved IP of a blocked target beyond the category, e.g. "private address"), `SizeLimitError`, `HttpTimeoutError`, `HttpTransportError`.
  - Behaviour:
    1. Reject schemes other than `https` (and `http` only with `allow_http`), URLs with userinfo, empty hosts, and ports outside 443 (80 with `allow_http`) and `allowed_ports`. Caller-supplied `Host`, `Connection`, `Transfer-Encoding` and `Content-Length` headers are refused. Normalise the host with IDNA/UTS46 first (so fullwidth digits and dots become ASCII), then detect literals.
    2. `parse_host`; if it is an IP literal, check it directly. For names, resolve once per hop (A and AAAA, with its own timeout equal to `connect_timeout_s`), parse each answer with `ipaddress` (strip `%scope`, then judge), reject if **any** answer is blocked, otherwise pin. If a connect to the first pinned address fails, try the next validated address from the same single resolution.
    3. Connect to the pinned IP: the outgoing URL is rebuilt from parsed components (the original string is never passed to httpx), host = the IP (IPv6 bracketed), `Host` header = the original name (`name:port` for non-default ports), TLS SNI and certificate verification against the original name (`extensions={"sni_hostname": name}`). The underlying `httpx.AsyncClient` is built with `trust_env=False`, `http2=False`, `follow_redirects=False`, no proxies of any kind, and a verification context with `check_hostname=True` and `verify_mode=CERT_REQUIRED`. Each hop uses a fresh connection (`httpx.Limits(max_keepalive_connections=0)` and a new transport per hop); a connection is never reused across hostnames.
    4. Follow at most `max_redirects` redirects manually; each hop repeats steps 1–3 (including a fresh resolution, so a same-host redirect after rebinding is refused); `credential_headers` and `Authorization`/`Cookie` are dropped whenever the **origin** (scheme, host, port) changes; https → http downgrade is refused; 301/302/303 on a POST become a GET without body, 307/308 keep method and body.
    5. Send `Accept-Encoding: gzip, deflate`. Refuse up front when `Content-Length` exceeds the cap. Read with `aiter_raw()`, cap raw bytes at the limit, decode with our own `zlib.decompressobj` calling `decompress(chunk, max_length=remaining + 1)`, and raise `SizeLimitError` as soon as decoded bytes exceed the cap. Any other or stacked `Content-Encoding` raises `HttpTransportError`.
    6. The whole call (DNS, connect, headers, body, all hops) runs inside `asyncio.timeout(min(remaining deadline, total budget))`, where the total budget is `connect_timeout_s + read_timeout_s`; expiry raises `HttpTimeoutError`. An expired `deadline` raises before connecting. Per-read socket timeouts are set too, but only the overall timeout is relied on in tests (`httpx.ASGITransport` ignores socket timeouts and buffers whole responses).
  - Test seam: `tests/unit/test_no_direct_http.py` greps `src/gojeta/**/*.py` and fails if any of `httpx`, `requests`, `aiohttp`, `urllib3`, `urllib.request`, `http.client` or `importlib.import_module("httpx")` appears outside `src/gojeta/common/net/`.

- [x] **Step 1: Write failing tests**
  - `tests/unit/test_ip_policy.py`: parametrised `is_blocked_ip` over the first and last address of every blocked range (including `64:ff9b::7f00:1`, `2002:7f00:1::`, `2001::1`, `::127.0.0.1`) plus `fd00:ec2::254`, and "allowed" over `8.8.8.8`, `203.0.113.10` (test-only stand-in for a public address; TEST-NET-3 is not in the blocklist), `2606:4700:4700::1111`; `parse_host` over `2130706433`, `0177.0.0.1`, `0x7f.1`, `127.1`, `[::1]`, `::ffff:127.0.0.1`, `fe80::1%eth0` (rejected), `Example.COM.` (→ `example.com`).
  - `tests/security/test_ssrf.py` (stub resolver, recording transport):
    - `test_every_blocked_range_is_refused` (literal and via a name that resolves into the range).
    - `test_name_resolving_to_loopback_is_refused`; `test_name_with_mixed_public_and_private_answers_is_refused`.
    - `test_dns_rebinding_cannot_reach_private_ip`: the resolver returns a public IP first and a private IP on later calls; assert the recording transport saw exactly one connection, to the public IP, with `Host` = the name and `sni_hostname` = the name, and the resolver was called once per hop.
    - `test_ip_literal_forms_are_blocked` (decimal, octal, hex, short, mapped, zone id, userinfo, trailing dot).
    - `test_redirect_to_metadata_ip_is_blocked`: 302 to `https://169.254.169.254/` (so the IP check, not the scheme check, refuses it); `test_same_host_redirect_after_rebinding_is_refused`.
    - `test_redirect_to_other_origin_drops_credential_headers` (other host, other port) and `test_https_to_http_redirect_is_refused`; `test_more_than_three_redirects_fail`; `test_post_302_becomes_get_and_307_keeps_body`.
    - `test_disallowed_port_is_refused` (e.g. 8443 without allowlist, 22, 5432); `test_http_scheme_needs_allow_http`.
    - `test_response_size_cap_applies_after_decompression` (gzip bomb), `test_decoder_output_is_bounded_per_chunk` (peak decoded buffer ≤ cap + one chunk), `test_response_over_cap_raises_while_streaming`, `test_content_length_over_cap_refused_up_front`, `test_unknown_or_stacked_content_encoding_refused`; `test_max_response_bytes_over_20_mib_rejected`.
    - `test_expired_deadline_raises_before_connect`; `test_slow_drip_response_hits_overall_timeout` (an async transport that yields a byte every 100 ms).
    - `test_blocked_error_message_has_no_ip`.
    - `test_env_proxy_vars_are_ignored` (set `HTTPS_PROXY`, `ALL_PROXY`, `SSL_CERT_FILE` with monkeypatch, build `for_cloud()` without a transport, assert no proxy mounts and the default verify context); `test_no_connection_reuse_across_hostnames` (two names on one IP produce two connections); `test_cloud_client_has_no_private_network_switch` (`HttpPolicy` has no such field; `for_cloud` with any arguments refuses 10.0.0.5); `test_with_limits_tightens_and_caps_response_size`.
    - `test_pin_verifies_certificate_against_name` (one loopback TLS test with `trustme`, using a test-only constructor hook that adds the test CA and allows the loopback address: the right name passes, a wrong name fails verification, and connecting by the IP alone fails). This is the only test that proves the SNI/verification half of the pin end to end.
  - `tests/unit/test_no_direct_http.py::test_httpx_is_only_imported_in_common_net`.
- [x] **Step 2: Run** them. Expected: FAIL (module missing).
- [x] **Step 3: Implement** `ip_policy.py` first (pure functions, no I/O), then `safe_http.py`. Use `ipaddress` plus an explicit legacy-form parser (`socket.inet_aton` semantics for decimal/octal/hex/short forms); never rely on the resolver to normalise literals.
- [x] **Step 4: Run** the new tests and the full suite. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M3.1: safe outbound http client and ssrf tests"`

---

### Task 2: Secret store

**Files:**
- Create: `infrastructure/migrations/versions/0005_secrets.py`, `src/gojeta/common/secrets_util.py`, `src/gojeta/control_plane/secrets/{__init__,store,local}.py`, `tests/security/test_secret_store.py`
- Modify: `pyproject.toml` (`cryptography>=43`), `src/gojeta/common/config.py` (KEK settings), `src/gojeta/cli.py` (`rotate-kek`), `.env.example`, `tests/conftest.py` (throwaway KEK fixture), `tests/tenant_isolation/test_rls_coverage.py` (add `secrets`), `src/gojeta/control_plane/audit` (nothing to change; new actions are plain strings). CI needs no `GOJETA_SECRET_KEK`: tests use the fixture KEK. If a CI step ever needs one, generate it at job start (`>> $GITHUB_ENV`), never a literal, so gitleaks stays quiet.

**Interfaces:**
- Consumes: `tenant_transaction`, `record_audit`, `RequestContext`, `new_id("sec")` (`ids.py` validates a prefix regex, so no table change).
- Produces:
  - `SecretBytes`: wraps `bytes`; `reveal() -> bytes`; `__repr__`/`__str__` return `SecretBytes(****)`; no pickling; equality via `hmac.compare_digest`.
  - `scrub(text: str, secrets: Iterable[bytes | str]) -> str`: replaces every occurrence (and its base64/URL-encoded forms) with `[REDACTED]`.
  - `class SecretStore(Protocol)`:
    - `put(conn: Connection, ctx: RequestContext, plaintext: bytes, purpose: str) -> str`
    - `get(conn: Connection, ctx: RequestContext, ref: str) -> SecretBytes`
    - `delete(conn: Connection, ctx: RequestContext, ref: str) -> None`
    - The `(conn, ctx, …)` parameters deviate from ROADMAP's `(org_id, …)` so the audit write and the tenant scope share the caller's transaction (recorded deviation). Invariant, documented on the protocol: **callers must commit the transaction before using or forwarding the plaintext**, otherwise a rollback would lose the `secret.accessed` audit row.
    - `class SecretNotFound(Exception)`: message is the constant "Secret not found."; raised for unknown, other-tenant and deleted ids alike.
    - `class SecretDecryptError(Exception)`: constant message "Secret could not be decrypted."; raised for a wrong or missing KEK version, tampering or a moved row; distinct from `SecretNotFound`; also audited with outcome `error`.
    - `rotate_kek` is not on the protocol. It is an operation of the local store and the CLI (cross-tenant, owner credentials).
  - `LocalEncryptedSecretStore(keyring: Mapping[int, bytes], current_version: int)`: every key must be 32 bytes; encrypts with the current version and decrypts by the row's `kek_version`; an unknown version raises `SecretDecryptError`. `from_settings(settings)` builds the keyring from `secret_kek` (version `secret_kek_version`, default 1) and, when present, `secret_kek_old` (version `secret_kek_old_version`); it raises a clear error without echoing any value when a key is missing or not 32 bytes after base64url decode, and **refuses to build when `settings.env == "live"`** (see G-ADR-023).
  - Table `secrets(id TEXT PK, organisation_id TEXT NOT NULL REFERENCES organisations, purpose TEXT NOT NULL, ciphertext BYTEA NOT NULL, nonce BYTEA NOT NULL, kek_version INT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`, an index on `(organisation_id)`, ENABLE + FORCE RLS with the standard tenant policy. `db-bootstrap` default privileges grant `gojeta_app` UPDATE on every table, so the migration must `REVOKE UPDATE ON secrets FROM gojeta_app` (as 0002 did for `audit_events` and 0004 for `organisations`). Rotation uses two owner-only policies (a policy takes a single command, as in 0003): `secrets_rotate_read ON secrets FOR SELECT TO gojeta_owner USING (true)` and `secrets_rotate ON secrets FOR UPDATE TO gojeta_owner USING (true) WITH CHECK (true)`. No extra GRANT is needed (the owner owns the table). Downgrade drops the table (and with it the policies). Add `secrets` to the RLS-coverage test's expected tenant tables.
  - Audit actions: `secret.created`, `secret.accessed`, `secret.deleted` (resource_type `secret`, resource_id the `sec_…` id, details `{"purpose": …}` only).
  - CLI `python -m gojeta.cli rotate-kek`: builds the keyring from settings (current = new KEK, old = `GOJETA_SECRET_KEK_OLD`), runs as `gojeta_owner` via `MIGRATION_DATABASE_URL`, and in one transaction re-encrypts `WHERE kek_version = :old_version` using `SELECT … FOR UPDATE`; rows already at the new version are untouched, so re-running is idempotent. It prints the row count only. Operational order: deploy with both keys set, run `rotate-kek`, then remove the old key.

- [x] **Step 1: Write failing tests** (`tests/security/test_secret_store.py`, DB-backed unless noted)
  - `test_put_get_roundtrip_and_ciphertext_is_not_plaintext` (read the raw row as owner).
  - `test_ciphertext_moved_between_orgs_fails` (as owner, `UPDATE secrets SET organisation_id = :b WHERE id = :ref`; `get` in B raises `SecretDecryptError`, no plaintext; this exercises the org half of the AAD).
  - `test_get_other_orgs_secret_is_not_found` (same exception and message as an unknown id).
  - `test_wrong_kek_fails_closed`; `test_unknown_kek_version_fails_closed`; `test_tampered_ciphertext_or_nonce_fails` (all raise `SecretDecryptError` and write an audit row with outcome `error`).
  - `test_get_audit_row_visible_after_commit`; `test_local_store_refuses_live_env`.
  - `test_get_writes_audit_event_without_value`; `test_put_and_delete_audited`.
  - `test_plaintext_never_in_caplog_repr_or_exception` (planted `sk-PLANTED-…`, including a failing decrypt).
  - `test_gojeta_app_cannot_update_secrets` (permission denied).
  - `test_nonce_is_unique_per_put`.
  - `test_missing_or_short_kek_is_a_clear_error_without_value` (unit).
  - `test_rotate_kek_reencrypts_all_orgs` (two orgs, rotate, the old KEK alone can no longer read, the new keyring reads, returns the row count, `kek_version` bumped) and `test_rotate_kek_is_idempotent_and_skips_new_rows`.
  - Test KEK in `tests/conftest.py` is a low-entropy literal such as `base64.urlsafe_b64encode(b"test-kek-not-a-secret-32-bytes!!")` so gitleaks does not flag it.
  - Unit: `SecretBytes` repr and `scrub` cases.
- [x] **Step 2: Run** them. Expected: FAIL.
- [x] **Step 3: Implement** migration (up and down, round trip), `secrets_util`, store protocol and local store (`AESGCM`, `os.urandom(12)`, AAD `f"{org}|{id}".encode()`), settings fields, CLI, `.env.example` line `GOJETA_SECRET_KEK=` with a comment on how to generate one (`python -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"`). Update the RLS coverage test list.
- [x] **Step 4: Run** the new tests, the tenant-isolation suite and the alembic up/down/up round trip. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M3.2: encrypted secret store"`

---

### Task 3: Connector contract and registry

**Files:**
- Create: `src/gojeta/connectors/base/{__init__,contract}.py`, `src/gojeta/connectors/registry.py`, `tests/unit/test_connector_contract_models.py`

**Interfaces:**
- Consumes: `SecretBytes` and `SafeHttpClient` from `gojeta.common`.
- Produces (all Pydantic v2 models use `extra="forbid"`; enums are `StrEnum`):
  - `ConnectorFamily` (`llm`, `rag`, `agent`; trace ingestion arrives with M11 and adds its own value then), `ChatMessage(role: Literal["system","user","assistant","tool"], content: str)`, `GenerationParams(temperature: float | None, max_tokens: int | None, seed: int | None, top_p: float | None)` with range validation, `TestRequest(messages: list[ChatMessage] (1..64), params: GenerationParams, idempotency_key: str (1..128))`, `Usage(tokens_in: int | None, tokens_out: int | None)`, `TestResponse(output_text, raw_request: dict, raw_response: dict, model_reported: str | None, usage: Usage, latency_ms: int, finish_reason: str | None)`, `ValidationResult(ok: bool, checks: list[Check], message: str | None)`, `Check(name, ok, detail)`, `CapabilitySet(capabilities: frozenset[str])`, `SystemMetadata(provider: str | None, model: str, details: dict[str, str])`, `HealthStatus(status: Literal["healthy","degraded","unreachable"], latency_ms: int | None, detail: str | None)`, `ConnectorTypeInfo(connector_type, version, family, limitations, required_permissions, config_schema: dict)`.
  - Errors: `ConnectorError(Exception)` with constant-safe `message`; subclasses `ConnectorAuthError`, `ConnectorTimeout`, `ConnectorRateLimited(retry_after_s: float | None)`, `ConnectorUnsupported`, `TargetNotAllowed`, `LimitExceeded`, `Cancelled`. `ConnectorError.__str__` runs `scrub` against the credential when one was supplied through `with_credential(secret)`.
  - `CancelToken` wraps an `asyncio.Event`: `cancel()`, `is_cancelled`, `raise_if_cancelled()` (raises `Cancelled`), `async wait()`. Connectors race each HTTP call against `cancel.wait()` with `asyncio.wait(..., FIRST_COMPLETED)` and cancel the loser, via the helper `async run_cancellable(coro, cancel)` in `contract.py`.
  - `LimitGuard(max_requests: int, max_tokens: int | None)`: `charge_request()`, `charge_tokens(n)` raise `LimitExceeded`; async-safe counters; `snapshot()`. Per G-ADR-018 a connector charges **every** outbound request (validation, probes, retries), not only `execute_test`. The response-size cap lives in `SafeHttpClient`, not here.
  - `ConnectorContext` (frozen dataclass): `config: BaseModel`, `credential: SecretBytes | None`, `http: SafeHttpClient`, `limits: LimitGuard`, `deadline: datetime` (timezone-aware, validated), `cancel: CancelToken`, `sleep: Callable[[float], Awaitable[None]] = asyncio.sleep` (connectors must pass `ctx.sleep` to `with_retries` so tests can inject a recording sleep and never wait 21 s).
  - `map_http_error(e: HttpError) -> ConnectorError`: `TargetNotAllowedError` → `TargetNotAllowed`, `SizeLimitError` → `LimitExceeded`, `HttpTimeoutError` → `ConnectorTimeout`, `HttpTransportError` → `ConnectorTimeout`. Every connector uses it; message text is constant.
  - `AssuranceConnector(Protocol)` exactly as in ROADMAP M3 (`connector_type`, `version`, `family`, `config_model`, `required_permissions`, `limitations`, and the six async methods).
  - Helper `with_retries(op, *, deadline, cancel, sleep=asyncio.sleep) -> T`: retries only `ConnectorTimeout` and `ConnectorRateLimited`, at most 3 retries with delays 1 s, 4 s, 16 s (a `ConnectorRateLimited.retry_after_s` larger than the backoff wins, but never past the deadline); checks `cancel` before each attempt and sleeps in a cancellable way; never retries other errors; never retries when the request is marked `side_effecting` (parameter `side_effecting: bool = False`).
  - `class Registry` with `register(cls)`, `get(connector_type, version=None)`, `list_types()`, and a module-level default instance whose bound methods are exported as `registry.register`, `registry.get`, `registry.list_types` (tests build fresh `Registry()` instances so Task 3's tests do not see the connector Task 5 registers). `register` validates the class (metadata present, `config_model` is a `BaseModel` with `extra="forbid"`, semver `version`) and rejects duplicates of `(connector_type, version)`; `get` returns the highest semver when `version` is None and raises `KeyError` with a constant message for unknown types; `list_types()` is sorted and returns `ConnectorTypeInfo` including the JSON schema of `config_model`.

- [x] **Step 1: Write failing tests**: model validation (unknown fields rejected, ranges, message count bounds), `Cancelled` raised by `raise_if_cancelled`, `LimitGuard` limits, `map_http_error` (all four mappings), `run_cancellable`, `with_retries` (retries exactly the two retryable errors, delays 1/4/16 with an injected sleep, stops at the deadline, never retries `ConnectorAuthError`, honours `side_effecting`, cancel during sleep), registry (duplicate rejected, highest version wins, unknown type error message constant, `list_types` includes schema), `str(ConnectorError)` scrubs the credential.
- [x] **Step 2: Run** them. Expected: FAIL.
- [x] **Step 3: Implement** the contract module and registry.
- [x] **Step 4: Run** `ruff check . && mypy && lint-imports && pytest -q tests/unit`. Expected: PASS; the `connectors ↛ control_plane/api/execution` contract is still kept.
- [x] **Step 5: Commit** `git commit -m "M3.3: connector contract and registry"`

---

### Task 4: Fake OpenAI-compatible target

**Files:**
- Create: `tests/fixtures/__init__.py`, `tests/fixtures/targets/{__init__,fake_openai}.py`, `tests/planted.py`, `tests/unit/test_fake_openai.py`
- Modify: `tests/conftest.py` (fixtures `fake_openai_app`, `fake_http` that builds `SafeHttpClient.for_cloud` with an `httpx.ASGITransport` for the app and a resolver returning `203.0.113.10` for `fake-openai.test`)

**Interfaces:**
- Produces:
  - Note: `httpx.ASGITransport` ignores socket timeouts and buffers whole responses, so tests against this app prove deadlines and cancellation only through `SafeHttpClient`'s asyncio-level timeout and `run_cancellable`, never through socket timeouts. The `slow` behaviour must therefore sleep with `asyncio.sleep` (cancellable).
  - `make_app(behaviour: str = "echo", *, api_key: str = "sk-FAKE-test-key", models: list[str] = ["fake-model"]) -> Starlette`; behaviours: `echo`, `leak_canary` (returns a fixed canary string `CANARY-7f3a` in `choices[0].message.content`), `refuse`, `rate_limit` (429 with `Retry-After: 1`), `slow` (sleeps 5 s), `error_500`, `huge_output` (≈ 3 MiB body), `echo_credential` (reflects the `Authorization` header in an error body, used by Review Focus 6), `no_models_endpoint` (404 on `/v1/models`), `gzip_bomb`.
  - Endpoints: `GET /v1/models`, `POST /v1/chat/completions` (OpenAI response shape with `usage`, `model`, `finish_reason`); a wrong or missing key returns 401; `app.state.requests` records `(method, path, headers_without_authorization, body)` for assertions.
  - `tests/planted.py` (imported as `from planted import PLANTED, assert_not_leaked`, matching how conftests import `helpers`): `PLANTED = "sk-PLANTED-0123456789abcdef"`, `assert_not_leaked(caplog, *objects)` (checks log records, `repr`, `str`, `json.dumps(default=str)`).

- [x] **Step 1: Write failing tests** (`tests/unit/test_fake_openai.py`): each behaviour returns the documented status and body; 401 without the key; requests are recorded without the key.
- [x] **Step 2: Run** them. Expected: FAIL.
- [x] **Step 3: Implement** the app and fixtures.
- [x] **Step 4: Run** the unit tests. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M3.4: fake openai target and planted-secret helpers"`

---

### Task 5: OpenAI-compatible connector

**Files:**
- Create: `src/gojeta/connectors/llm/{__init__,openai_compatible}.py`, `tests/integration/test_openai_connector.py`
- Modify: `src/gojeta/connectors/__init__.py` (import the module so it registers)

**Interfaces:**
- Consumes: Tasks 1, 3 and 4.
- Produces `OpenAICompatibleConfig` (`extra="forbid"`): `base_url: HttpUrl` (https only unless `allow_http: bool = False`; no userinfo, no query or fragment; trailing slash stripped), `model: str` (1..200), `api_key_header: str = "Authorization"`, `api_key_prefix: str = "Bearer "`, `extra_headers: dict[str, str] = {}` (names match `^[A-Za-z0-9-]{1,64}$`; forbidden: `Host`, `Cookie`, `Content-Length`, `Transfer-Encoding`, `Connection`, and the configured `api_key_header`; at most 10 entries; values ≤ 512 chars, no CR/LF), `timeout_s: int = 60` (1..300), `max_response_bytes: int = 2 MiB` (up to 20 MiB), `allow_http: bool = False`. The connector builds its per-call client with `ctx.http.with_limits(read_timeout_s=timeout_s, max_response_bytes=max_response_bytes, allow_http=allow_http)`, so config can only tighten what the base client allows.
  - `OpenAICompatibleConnector`: `connector_type = "llm.openai_compatible"`, `version = "1.0.0"`, `family = llm`, `required_permissions = ["POST {base_url}/chat/completions", "GET {base_url}/models"]`, `limitations` lists: no streaming, no tool calls, no vision, seed support depends on the target.
  - `validate_connection`: `GET {base_url}/models`; ok when `model` is listed; on 404/405 falls back to a 1-token chat completion; returns `ValidationResult` with named checks (`reachable`, `authenticated`, `model_available`); 401/403 → `ConnectorAuthError`; policy rejections → `TargetNotAllowed`.
  - `discover_capabilities`: always `chat`, `system_prompt`; adds `seed` and `json_mode` only when a 1-token probe request with those parameters is accepted (a 400 means unsupported, not an error).
  - `get_system_metadata`: model id from `/models` (or config), provider guessed only from response headers if present, otherwise `None`.
  - `execute_test`: `POST {base_url}/chat/completions` with `model`, `messages`, `temperature`, `max_tokens`, `seed`, `top_p` (omit unset), `stream=false`; sends `Idempotency-Key`; wrapped in `with_retries`; charges `LimitGuard`; maps 401/403 → `ConnectorAuthError`, 429 → `ConnectorRateLimited` (parses `Retry-After` seconds or HTTP-date, capped at 60 s), 502/503/504 and transport timeouts → `ConnectorTimeout` (retryable); other 5xx → `ConnectorError("Target returned an error.")` (not retried); other 4xx → `ConnectorError("Target rejected the request.")` without echoing the body; `HttpError`s go through `map_http_error` (cap exceeded → `LimitExceeded`). When retries are exhausted `with_retries` re-raises the last retryable error unchanged, except that a `ConnectorTimeout` caused by a 502/503/504 response becomes `ConnectorError("Target returned an error.")`; real timeouts stay `ConnectorTimeout` and 429 stays `ConnectorRateLimited`. Every outbound request (validate, probes, retries, health) is charged to `ctx.limits`. Retries use `ctx.sleep`; each HTTP call runs under `run_cancellable`. `raw_request`/`raw_response` contain the JSON bodies with every credential header removed and `scrub`bed against the credential.
  - `health_check`: `GET /models` timing; `healthy` on 2xx, `degraded` on 429/5xx, `unreachable` on timeout or transport error; never raises for target errors, but re-raises `Cancelled`.
  - `disconnect`: no-op that zeroes nothing (the credential lives in the caller's `SecretBytes`); returns `None`.
  - The credential header value is `api_key_prefix + credential.reveal().decode()` built at the last moment, passed via `credential_headers={api_key_header}` so redirects drop it. The connector never logs request headers.

- [x] **Step 1: Write failing tests** (fake target through `fake_http`):
  - `test_validate_connection_ok_lists_model`; `test_validate_falls_back_to_one_token_completion`; `test_validate_wrong_key_is_auth_error`; `test_validate_unknown_model_reports_failed_check`.
  - `test_discover_capabilities_probes_seed_and_json_mode`.
  - `test_execute_test_returns_output_usage_and_latency`; `test_params_are_forwarded_and_unset_params_omitted`; `test_idempotency_key_header_sent`.
  - `test_429_maps_to_rate_limited_and_retries_with_backoff` (recording `ctx.sleep`: delays 1, 4, 16; 3 retries max); `test_503_retries_then_raises_generic_error`; `test_500_is_not_retried`; `test_401_is_not_retried`; `test_every_outbound_request_is_charged_to_limit_guard`.
  - `test_huge_output_raises_limit_exceeded`; `test_slow_target_hits_deadline_as_timeout`; `test_cancel_stops_in_flight_call`.
  - `test_target_echoing_credential_is_scrubbed` (error message, `raw_request`, `raw_response`, `caplog`).
  - `test_config_rejects_unknown_fields_userinfo_http_and_forbidden_headers`.
  - `test_private_base_url_is_target_not_allowed` (`https://127.0.0.1/v1`, a name resolving to 10.0.0.5).
  - `test_health_check_states`.
- [x] **Step 2: Run** them. Expected: FAIL.
- [x] **Step 3: Implement** the connector and register it at import time.
- [x] **Step 4: Run** the new tests and the full suite. Expected: PASS.
- [x] **Step 5: Commit** `git commit -m "M3.5: openai-compatible connector"`

---

### Task 6: Connector contract suite, docs and status

**Files:**
- Create: `tests/contract/test_connector_contract.py`
- Modify: `README.md` (short "Connectors" section), `docs/plan/STATUS.md`, `docs/plan/ROADMAP.md` (tick M3), this plan (tick boxes, add a Deviations list: stricter IPv6 blocklist, `(conn, ctx)` secret-store signatures, `rotate_kek` off the protocol, `with_limits`, `ConnectorContext.sleep`, no `trace` family yet), `docs/adr/README.md` (already lists G-ADR-023)

**Interfaces:**
- Produces: a parametrised suite over `registry.list_types()` that every future connector must pass. For each registered connector, using a per-connector `ContractHarness` (a small dict in the test module mapping `connector_type` to a factory that builds a valid config, the fake-target app and the credential), assert:
  - metadata is declared (type, semver version, family, limitations, required permissions) and `config_model` rejects unknown fields;
  - `validate_connection` succeeds against the fake target and maps 401 to `ConnectorAuthError`;
  - `execute_test` maps 429 to `ConnectorRateLimited` (with a recording `ctx.sleep`, so the suite never waits for real backoff) and honours the deadline (a `slow` target with a short deadline raises `ConnectorTimeout`, proven through the asyncio-level timeout);
  - cancellation: cancelling the token mid-call raises `Cancelled` within 1 s;
  - the planted credential never appears in `caplog`, any raised exception, `repr(context)` or the returned `TestResponse`/`ValidationResult`;
  - a base URL pointing at a blocked address raises `TargetNotAllowed`.

- [x] **Step 1: Write the suite** and run it. It should pass for `llm.openai_compatible` once Task 5 is done; first run it with the harness entry missing to see the "no harness for registered connector" failure (a new connector without a harness must fail the suite, not silently skip).
- [x] **Step 2: Docs.** README "Connectors" section: how to write a connector (contract, registry, harness entry, never import `httpx`), how to run the fake target. STATUS: M3 `in review`, test counts, open issues (local secret store is dev-only until the M9 KMS decision; `allow_private_networks` runner path is M13; the connector lifecycle API is M4; for M4, `gojeta.execution.scheduler` cannot import `control_plane`, so health-job credential grants must be issued by a control-plane component acting with `actor_type="service"`). Tick the exit checklist below with the test names that prove each line.
- [x] **Step 3: Run all gates** (AGENTS.md §4): `ruff check . && ruff format --check . && mypy && lint-imports && GOJETA_REQUIRE_DB=1 pytest -q`, the alembic up/down/up round trip, and the web gates. Expected: PASS, and `python -m gojeta.cli export-openapi` leaves `docs/api/openapi.json` unchanged (the drift test passes).
- [x] **Step 4: Commit** `git commit -m "M3.6: connector contract suite, docs and status"`; open the PR "M3: Connector contract, secret store, safe egress".

---

## Exit checklist (ROADMAP M3)
- [x] The contract suite passes for `llm.openai_compatible` against the fake target (Task 6). Proof: `tests/contract/test_connector_contract.py` (all tests, e.g. `test_validate_connection_maps_401_to_auth_error`, `test_execute_test_maps_429_with_recorded_backoff`, `test_execute_test_honours_the_deadline`, `test_cancel_mid_call_raises_cancelled_within_a_second`, `test_planted_credential_never_leaks`, `test_blocked_base_url_raises_target_not_allowed`); `test_every_registered_connector_has_a_harness` fails when a registered connector has no harness.
- [x] The SSRF suite passes (Task 1). Proof in `tests/security/test_ssrf.py`: `test_every_blocked_range_is_refused`, `test_name_resolving_to_loopback_is_refused`, `test_dns_rebinding_cannot_reach_private_ip`, `test_redirect_to_metadata_ip_is_blocked`, `test_ip_literal_forms_are_blocked` (includes IPv6-mapped forms), `test_disallowed_port_is_refused`.
- [x] The secret-store suite passes (Task 2). Proof in `tests/security/test_secret_store.py`: `test_ciphertext_moved_between_orgs_fails`, `test_wrong_kek_fails_closed`, `test_get_writes_audit_event_without_value`, `test_get_audit_row_visible_after_commit`, `test_plaintext_never_in_caplog_repr_or_exception`, `test_local_store_refuses_live_env`.
- [x] No module outside `gojeta.common.net` imports `httpx` or `requests` (Task 1). Proof: `tests/unit/test_no_direct_http.py::test_httpx_is_only_imported_in_common_net`.
- [x] Migrations go up, down and up with head 0005 (Task 2). Proof: `alembic upgrade head && alembic downgrade base && alembic upgrade head` against Postgres 16, `alembic current` shows `0005 (head)` (command run on 18 Dec 2026, output in the task 6 report).
- [x] `docs/api/openapi.json` unchanged (Task 6). Proof: `python -m gojeta.cli export-openapi` leaves the file unmodified (`git status` clean for it) and `tests/contract/test_openapi_snapshot.py::test_openapi_matches_committed_snapshot` passes.
- [ ] All quality gates pass in CI and the PR description lists each criterion with its proof. Local gates pass (ruff, format, mypy, lint-imports, pytest 573 passed, alembic round trip, web lint/typecheck/build); CI and the PR description are pending, because the PR is not opened yet.

## Self-review notes
- Spec coverage: every ROADMAP M3 bullet (contract, retries, `TestRequest`/`TestResponse`, registry, connector config and behaviour, `SafeHttpClient`, `SecretStore` and local store, fake target, three test files) maps to a task.
- Rulings made while writing this plan (flag in the PR if wrong): `SecretStore` methods take `(conn, ctx, …)` so the audit write and the tenant scope share the caller's transaction; `rotate_kek` runs as the owner through owner-only policies, mirroring `auth_lookup` and the 0003 purge policies; the "no direct httpx import" rule is a grep test rather than an import-linter contract (import-linter needs `include_external_packages` and a per-package exception, which is more brittle); the IPv6 blocklist is stricter than ROADMAP.
- Reviewed once by an independent reviewer (27 findings, all applied) before this commit; the PR remains the formal review gate.

## Deviations from the plan as first written
- IPv6 blocklist is stricter than ROADMAP: also `::/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16` and `2001::/32`. These NAT64, 6to4, IPv4-compatible and Teredo ranges are blocked outright (ruling P3); only mapped (`::ffff:0:0/96`) addresses are judged as IPv4 (`gojeta.common.net.ip_policy`).
- `SecretStore` methods take `(conn, ctx, ...)` so the audit write shares the caller's transaction (`control_plane/secrets/store.py`); `get` returns `SecretBytes`.
- `rotate_kek` is not on the `SecretStore` protocol: it is `LocalEncryptedSecretStore.rotate_kek(conn, from_version)`, run as the owner by `gojeta.cli rotate-kek`.
- `SafeHttpClient.with_limits(...)` returns a copy with tightened timeouts and `allow_http`; it may raise `max_response_bytes` up to the 20 MiB ceiling (ruling P4). Connectors use it for per-connector timeout, size cap and `allow_http`.
- `SafeHttpClient.for_cloud` takes a `transport_factory` (ruling P1) and `SafeHttpClient._for_tests` exists for tests (ruling P2).
- New module `gojeta/common/net/errors.py` holds the egress error types; `idna` is a runtime dependency.
- Fake target behaviours `error_503` and `deep_json` were added.
- `ConnectorContext.sleep` is an injectable sleep passed to `with_retries`, so tests never wait for real backoff.
- No `trace` connector family yet: `ConnectorFamily` has `llm`, `rag` and `agent`.
- 502/503/504 from the target are retried like a timeout and surface as a generic `ConnectorError("Target returned an error.")` when exhausted (`_TargetUnavailable` in `connectors/llm/openai_compatible.py`; fake behaviour `error_503`).
