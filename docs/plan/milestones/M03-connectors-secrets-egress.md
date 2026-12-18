# M3 Connector Contract, Secret Store, Safe Egress Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking. Tick boxes in this file as you go, and update `docs/plan/STATUS.md` at the end of each task.

**Goal:** a typed connector contract, one real connector (an OpenAI-compatible chat API), credentials kept only as encrypted references, and an outbound HTTP client that cannot be pointed at internal networks.

**Architecture:**
- `gojeta.common.net.SafeHttpClient` is the only code allowed to import `httpx`. It resolves DNS once per request, validates every address, and connects to the pinned IP.
- `gojeta.control_plane.secrets` holds the `SecretStore` protocol and `LocalEncryptedSecretStore` (AES-256-GCM, [G-ADR-023](../../adr/G-ADR-023.md)).
- `gojeta.connectors` holds the contract, the registry and the OpenAI-compatible connector. A connector receives its credential and HTTP client through `ConnectorContext`; it imports nothing from `control_plane`, `api` or `execution`.
- M3 adds no HTTP endpoints. The connector lifecycle API is M4, so `docs/api/openapi.json` must not change.

**Tech stack:** Python 3.13, httpx (now a runtime dependency), `cryptography`, Pydantic v2, SQLAlchemy 2, Alembic, Starlette (fake target), pytest.

**Spec:** `docs/plan/ROADMAP.md` §1 (global constraints) and §3 M3; `docs/architecture/baseline-v1.0.md` §7.2, §9; [G-ADR-018](../../adr/G-ADR-018.md) (limits), [G-ADR-023](../../adr/G-ADR-023.md) (secrets).

## Global Constraints
- Python ≥ 3.12; all code in `src/gojeta/`; every import-linter contract in `pyproject.toml` stays green. `connectors` must not import `control_plane`, `api` or `execution`.
- IDs: `{prefix}_{26-char Crockford ULID}`; the new prefix is `sec`.
- Outbound HTTP to customer-controlled URLs goes only through `gojeta.common.net.SafeHttpClient`. No other module imports `httpx` or `requests` (enforced by a test, Task 1).
- Blocked IPv4: `0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.168/16, 198.18/15, 224/4, 240/4`. Blocked IPv6: `::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8, ::ffff:0:0/96` (mapped addresses are checked as IPv4) and `fd00:ec2::254`.
- Ports: 443 always; 80 only if `allow_http=True`; others only through an explicit allowlist. Redirects: at most 3, each re-validated. Response size: 2 MiB default, configurable up to 20 MiB per connector. Timeouts: connect 5 s, read from config.
- `allow_private_networks=True` exists only for the customer-side runner (M13). The cloud code path hard-codes `False`.
- Secrets: AES-256-GCM, AAD = `organisation_id|id`, KEK only from `GOJETA_SECRET_KEK`. The plaintext never appears in logs, errors, `repr`, API responses, audit details or exception messages. Every `SecretStore.get` is audited.
- Retries: only on `ConnectorTimeout` and `ConnectorRateLimited`, at most 3, backoff 1 s, 4 s, 16 s, capped by the deadline.
- Tenant tables: `organisation_id` NOT NULL, ENABLE + FORCE ROW LEVEL SECURITY, policy `organisation_id = current_setting('app.org_id', true)`; `gojeta_app` stays NOSUPERUSER NOBYPASSRLS.
- No real LLM or customer endpoint in tests or CI. Use `tests/fixtures/targets/fake_openai.py`.

## Review Focus
1. **DNS rebinding.** A hostname that resolves public on the first lookup and private on the second must never reach the private address. The client resolves once and connects to the pinned IP. Test: `test_dns_rebinding_cannot_reach_private_ip` (Task 1).
2. **IP-literal and URL tricks.** Decimal (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f.1`), short forms (`127.1`), IPv6-mapped (`::ffff:127.0.0.1`), zone ids (`fe80::1%eth0`), userinfo (`https://good.example@127.0.0.1/`), trailing-dot hosts, and a hostname with a mixed-case or IDN form of a blocked name. All must be refused or normalised before the policy check. Test: `test_ip_literal_forms_are_blocked` (Task 1).
3. **Credential leakage on redirects.** A redirect to another host (or from https to http) must not forward the `Authorization` header or any configured credential header. Test: `test_redirect_to_other_host_drops_credential_headers` (Task 1).
4. **Response bombs.** A response larger than the cap, including a small gzip body that expands past it, is cut off while streaming and raises `LimitExceeded`; the connector never buffers it whole. Test: `test_response_size_cap_applies_after_decompression` (Task 1).
5. **Cross-tenant secret use.** A ciphertext row copied from org A into org B must fail to decrypt (AAD), and a secret reference from org A resolved in org B's context must behave like an unknown id. Tests: `test_ciphertext_moved_between_orgs_fails`, `test_get_other_orgs_secret_is_not_found` (Task 2).
6. **Credential echoed by the target.** A target that reflects request headers or the key in an error body must not cause the key to appear in `ConnectorError` messages, logs or `raw_request`/`raw_response`. Test: `test_target_echoing_credential_is_scrubbed` (Task 5).

---

## File Structure

| File | Responsibility |
|---|---|
| `pyproject.toml` (modify) | add `cryptography>=43` and move `httpx>=0.27` to runtime dependencies |
| `src/gojeta/common/config.py` (modify) | `secret_kek: SecretStr \| None` |
| `src/gojeta/common/net/__init__.py` | exports `SafeHttpClient`, `TargetNotAllowedError`, `SizeLimitError`, `HttpPolicy` |
| `src/gojeta/common/net/ip_policy.py` | `parse_host`, `is_blocked_ip`, `check_resolved(addresses, policy)` (no I/O) |
| `src/gojeta/common/net/safe_http.py` | `SafeHttpClient` (resolve once, pin, redirects, size cap, headers) |
| `src/gojeta/common/secrets_util.py` | `SecretBytes` wrapper with hidden repr, `scrub(text, secrets)` |
| `infrastructure/migrations/versions/0005_secrets.py` | `secrets` table, RLS, grants, owner rotation policy |
| `src/gojeta/control_plane/secrets/store.py` | `SecretStore` protocol, `SecretNotFound` |
| `src/gojeta/control_plane/secrets/local.py` | `LocalEncryptedSecretStore` |
| `src/gojeta/cli.py` (modify) | `rotate-kek` |
| `src/gojeta/connectors/base/contract.py` | models, errors, `AssuranceConnector`, `ConnectorContext`, `LimitGuard`, `CancelToken` |
| `src/gojeta/connectors/registry.py` | `register`, `get`, `list_types` |
| `src/gojeta/connectors/llm/openai_compatible.py` | the connector |
| `tests/fixtures/targets/fake_openai.py` | fake target (Starlette) with behaviours |
| `tests/helpers/planted.py` | planted-secret scan helpers |
| `tests/security/test_ssrf.py`, `tests/security/test_secret_store.py`, `tests/unit/test_no_direct_http.py` | security tests |
| `tests/contract/test_connector_contract.py` | parametrised connector suite |
| `tests/unit/test_ip_policy.py`, `tests/unit/test_connector_contract_models.py`, `tests/integration/test_openai_connector.py` | unit and integration tests |

`gojeta.common` imports nothing else from `gojeta` (existing contract), so `common.net` and `common.secrets_util` stay dependency-free. `control_plane.secrets` may import `common`, `audit` and `db`. `connectors` may import `common` only.

---

### Task 1: Safe outbound HTTP client

**Files:**
- Create: `src/gojeta/common/net/{__init__,ip_policy,safe_http}.py`, `tests/unit/test_ip_policy.py`, `tests/security/test_ssrf.py`, `tests/unit/test_no_direct_http.py`
- Modify: `pyproject.toml` (httpx to runtime deps)

**Interfaces:**
- Produces:
  - `ip_policy.parse_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | str`: returns an address object for every IP-literal form (decimal, octal, hex, short, bracketed v6, v6 with zone id stripped and rejected, v4-mapped unwrapped to IPv4); otherwise returns the lower-cased, IDNA-encoded hostname without a trailing dot.
  - `ip_policy.is_blocked_ip(ip) -> bool` for the ranges in Global Constraints (mapped IPv6 is judged as IPv4).
  - `class HttpPolicy(frozen dataclass)`: `allow_http: bool = False`, `allowed_ports: frozenset[int] = frozenset()`, `max_redirects: int = 3`, `max_response_bytes: int = 2 * 1024 * 1024` (hard ceiling 20 MiB, larger raises `ValueError`), `connect_timeout_s: float = 5.0`, `read_timeout_s: float = 60.0`.
  - `class SafeHttpClient`:
    - `SafeHttpClient.for_cloud(policy: HttpPolicy | None = None, *, resolver: Resolver | None = None, transport: httpx.AsyncBaseTransport | None = None)`; `Resolver = Callable[[str, int], Awaitable[list[str]]]` (default uses `asyncio.get_running_loop().getaddrinfo`). `resolver` and `transport` exist for tests only. The constructor is private; the runner-only factory `SafeHttpClient._for_runner(...)` arrives in M13 and is not written now.
    - `async request(method: str, url: str, *, headers: Mapping[str, str] | None = None, content: bytes | None = None, json: Any = None, credential_headers: frozenset[str] = frozenset(), deadline: datetime | None = None) -> SafeResponse`.
    - `SafeResponse`: `status_code: int`, `headers: Mapping[str, str]`, `content: bytes`, `url: str` (the final URL, no userinfo), `elapsed_ms: int`.
    - Errors (all subclass `HttpError`): `TargetNotAllowedError(reason: str)` (message never includes the resolved IP of a blocked target beyond the category, e.g. "private address"), `SizeLimitError`, `HttpTimeoutError`, `HttpTransportError`.
  - Behaviour:
    1. Reject schemes other than `https` (and `http` only with `allow_http`), URLs with userinfo, empty hosts, and ports outside 443 (80 with `allow_http`) and `allowed_ports`.
    2. `parse_host`; if it is an IP literal, check it directly. For names, resolve once (A and AAAA), reject if **any** returned address is blocked, otherwise pin the first address.
    3. Connect to the pinned IP: request URL host = the IP, `Host` header = the original name, TLS SNI and certificate verification against the original name (`extensions={"sni_hostname": name}`), `verify=True` always.
    4. Follow at most `max_redirects` redirects manually (`follow_redirects=False` in httpx); each hop repeats steps 1–3; `credential_headers` and `Authorization`/`Cookie` are dropped when the host or scheme changes; https → http downgrade is refused; a 303 turns the method into GET.
    5. Stream the body and count **decoded** bytes; stop and raise `SizeLimitError` once over the cap.
    6. Honour `deadline` (a `datetime`): remaining time caps the read timeout; an expired deadline raises `HttpTimeoutError` before connecting.
  - Test seam: `tests/unit/test_no_direct_http.py` greps `src/gojeta/**/*.py` and fails if `httpx` or `requests` is imported outside `src/gojeta/common/net/` (and `src/gojeta/api/app.py`-style `redis` use is unaffected).

- [ ] **Step 1: Write failing tests**
  - `tests/unit/test_ip_policy.py`: parametrised `is_blocked_ip` over the first and last address of every blocked range plus `fd00:ec2::254`, and "allowed" over `8.8.8.8`, `203.0.113.10`, `2606:4700:4700::1111`; `parse_host` over `2130706433`, `0177.0.0.1`, `0x7f.1`, `127.1`, `[::1]`, `::ffff:127.0.0.1`, `fe80::1%eth0` (rejected), `Example.COM.` (→ `example.com`).
  - `tests/security/test_ssrf.py` (stub resolver, recording transport):
    - `test_every_blocked_range_is_refused` (literal and via a name that resolves into the range).
    - `test_name_resolving_to_loopback_is_refused`; `test_name_with_mixed_public_and_private_answers_is_refused`.
    - `test_dns_rebinding_cannot_reach_private_ip`: the resolver returns a public IP first and a private IP on later calls; assert the recording transport saw exactly one connection, to the public IP, with `Host` = the name and `sni_hostname` = the name, and the resolver was called once per hop.
    - `test_ip_literal_forms_are_blocked` (decimal, octal, hex, short, mapped, zone id, userinfo, trailing dot).
    - `test_redirect_to_metadata_ip_is_blocked`: 302 to `http://169.254.169.254/`.
    - `test_redirect_to_other_host_drops_credential_headers` and `test_https_to_http_redirect_is_refused`; `test_more_than_three_redirects_fail`.
    - `test_disallowed_port_is_refused` (e.g. 8443 without allowlist, 22, 5432); `test_http_scheme_needs_allow_http`.
    - `test_response_size_cap_applies_after_decompression` (gzip bomb), `test_response_over_cap_raises_while_streaming`; `test_max_response_bytes_over_20_mib_rejected`.
    - `test_expired_deadline_raises_before_connect`.
    - `test_blocked_error_message_has_no_ip`.
  - `tests/unit/test_no_direct_http.py::test_httpx_is_only_imported_in_common_net`.
- [ ] **Step 2: Run** them. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `ip_policy.py` first (pure functions, no I/O), then `safe_http.py`. Use `ipaddress` plus an explicit legacy-form parser (`socket.inet_aton` semantics for decimal/octal/hex/short forms); never rely on the resolver to normalise literals.
- [ ] **Step 4: Run** the new tests and the full suite. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "M3.1: safe outbound http client and ssrf tests"`

---

### Task 2: Secret store

**Files:**
- Create: `infrastructure/migrations/versions/0005_secrets.py`, `src/gojeta/common/secrets_util.py`, `src/gojeta/control_plane/secrets/{__init__,store,local}.py`, `tests/security/test_secret_store.py`
- Modify: `pyproject.toml` (`cryptography>=43`), `src/gojeta/common/config.py` (`secret_kek`), `src/gojeta/cli.py` (`rotate-kek`), `.env.example`, `.github/workflows/ci.yml` (`GOJETA_SECRET_KEK` for the api job), `tests/conftest.py` (throwaway KEK fixture), `docs/adr/` (already contains G-ADR-023)

**Interfaces:**
- Consumes: `tenant_transaction`, `record_audit`, `RequestContext`, `new_id` (prefix `sec` added to the id prefix table).
- Produces:
  - `SecretBytes`: wraps `bytes`; `reveal() -> bytes`; `__repr__`/`__str__` return `SecretBytes(****)`; no pickling; equality via `hmac.compare_digest`.
  - `scrub(text: str, secrets: Iterable[bytes | str]) -> str`: replaces every occurrence (and its base64/URL-encoded forms) with `[REDACTED]`.
  - `class SecretStore(Protocol)`:
    - `put(conn: Connection, ctx: RequestContext, plaintext: bytes, purpose: str) -> str`
    - `get(conn: Connection, ctx: RequestContext, ref: str) -> SecretBytes`
    - `delete(conn: Connection, ctx: RequestContext, ref: str) -> None`
    - `rotate_kek(...) -> int` lives on the local implementation and the CLI (cross-tenant, owner credentials).
    - `class SecretNotFound(Exception)`: message is the constant "Secret not found."; raised for unknown, other-tenant and deleted ids alike.
  - `LocalEncryptedSecretStore(kek: bytes, kek_version: int = 1)`; validates `len(kek) == 32`; `from_settings(settings)` raises a clear error when `secret_kek` is missing or not 32 bytes after base64url decode (the error never prints the value).
  - Table `secrets(id TEXT PK, organisation_id TEXT NOT NULL REFERENCES organisations, purpose TEXT NOT NULL, ciphertext BYTEA NOT NULL, nonce BYTEA NOT NULL, kek_version INT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`, ENABLE + FORCE RLS with the standard tenant policy; `gojeta_app` gets SELECT, INSERT, DELETE only (no UPDATE); an owner-only policy `secrets_rotate ON secrets FOR SELECT, UPDATE TO gojeta_owner USING (true) WITH CHECK (true)` (same pattern as `auth_lookup`) and `GRANT UPDATE ON secrets TO gojeta_owner`; add `secrets` to the RLS-coverage test's expected tenant tables.
  - Audit actions: `secret.created`, `secret.accessed`, `secret.deleted` (resource_type `secret`, resource_id the `sec_…` id, details `{"purpose": …}` only).
  - CLI `python -m gojeta.cli rotate-kek --old-version N --new-version M`: reads `GOJETA_SECRET_KEK` (new) and `GOJETA_SECRET_KEK_OLD`, runs as `gojeta_owner` via `MIGRATION_DATABASE_URL`, re-encrypts every row, prints the count only.

- [ ] **Step 1: Write failing tests** (`tests/security/test_secret_store.py`, DB-backed unless noted)
  - `test_put_get_roundtrip_and_ciphertext_is_not_plaintext` (read the raw row as owner).
  - `test_ciphertext_moved_between_orgs_fails` (copy A's row to B via owner SQL; `get` in B raises, no plaintext).
  - `test_get_other_orgs_secret_is_not_found` (same exception and message as an unknown id).
  - `test_wrong_kek_fails_closed`; `test_tampered_ciphertext_or_nonce_fails`.
  - `test_get_writes_audit_event_without_value`; `test_put_and_delete_audited`.
  - `test_plaintext_never_in_caplog_repr_or_exception` (planted `sk-PLANTED-…`, including a failing decrypt).
  - `test_gojeta_app_cannot_update_secrets` (permission denied).
  - `test_nonce_is_unique_per_put`.
  - `test_missing_or_short_kek_is_a_clear_error_without_value` (unit).
  - `test_rotate_kek_reencrypts_all_orgs` (two orgs, rotate, old KEK fails, new KEK reads, returns the row count, `kek_version` bumped).
  - Unit: `SecretBytes` repr and `scrub` cases.
- [ ] **Step 2: Run** them. Expected: FAIL.
- [ ] **Step 3: Implement** migration (up and down, round trip), `secrets_util`, store protocol and local store (`AESGCM`, `os.urandom(12)`, AAD `f"{org}|{id}".encode()`), settings field, CLI, CI env, `.env.example` line `GOJETA_SECRET_KEK=` with a comment on how to generate one (`python -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"`). Update the RLS coverage test list.
- [ ] **Step 4: Run** the new tests, the tenant-isolation suite and the alembic up/down/up round trip. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "M3.2: encrypted secret store"`

---

### Task 3: Connector contract and registry

**Files:**
- Create: `src/gojeta/connectors/base/{__init__,contract}.py`, `src/gojeta/connectors/registry.py`, `tests/unit/test_connector_contract_models.py`

**Interfaces:**
- Consumes: `SecretBytes` and `SafeHttpClient` from `gojeta.common`.
- Produces (all Pydantic v2 models use `extra="forbid"`; enums are `StrEnum`):
  - `ConnectorFamily` (`llm`, `rag`, `agent`, `trace`), `ChatMessage(role: Literal["system","user","assistant","tool"], content: str)`, `GenerationParams(temperature: float | None, max_tokens: int | None, seed: int | None, top_p: float | None)` with range validation, `TestRequest(messages: list[ChatMessage] (1..64), params: GenerationParams, idempotency_key: str (1..128))`, `Usage(tokens_in: int | None, tokens_out: int | None)`, `TestResponse(output_text, raw_request: dict, raw_response: dict, model_reported: str | None, usage: Usage, latency_ms: int, finish_reason: str | None)`, `ValidationResult(ok: bool, checks: list[Check], message: str | None)`, `Check(name, ok, detail)`, `CapabilitySet(capabilities: frozenset[str])`, `SystemMetadata(provider: str | None, model: str, details: dict[str, str])`, `HealthStatus(status: Literal["healthy","degraded","unreachable"], latency_ms: int | None, detail: str | None)`, `ConnectorTypeInfo(connector_type, version, family, limitations, required_permissions, config_schema: dict)`.
  - Errors: `ConnectorError(Exception)` with constant-safe `message`; subclasses `ConnectorAuthError`, `ConnectorTimeout`, `ConnectorRateLimited(retry_after_s: float | None)`, `ConnectorUnsupported`, `TargetNotAllowed`, `LimitExceeded`, `Cancelled`. `ConnectorError.__str__` runs `scrub` against the credential when one was supplied through `with_credential(secret)`.
  - `CancelToken`: `cancel()`, `is_cancelled`, `raise_if_cancelled()` (raises `Cancelled`), `wait(timeout)`.
  - `LimitGuard(max_requests: int, max_tokens: int | None, max_response_bytes: int)`: `charge_request()`, `charge_tokens(n)` raise `LimitExceeded`; thread/async safe counters; `snapshot()`.
  - `ConnectorContext` (frozen dataclass): `config: BaseModel`, `credential: SecretBytes | None`, `http: SafeHttpClient`, `limits: LimitGuard`, `deadline: datetime` (timezone-aware, validated), `cancel: CancelToken`.
  - `AssuranceConnector(Protocol)` exactly as in ROADMAP M3 (`connector_type`, `version`, `family`, `config_model`, `required_permissions`, `limitations`, and the six async methods).
  - Helper `with_retries(op, *, deadline, cancel, sleep=asyncio.sleep) -> T`: retries only `ConnectorTimeout` and `ConnectorRateLimited`, at most 3 retries with delays 1 s, 4 s, 16 s (a `ConnectorRateLimited.retry_after_s` larger than the backoff wins, but never past the deadline); checks `cancel` before each attempt and sleeps in a cancellable way; never retries other errors; never retries when the request is marked `side_effecting` (parameter `side_effecting: bool = False`).
  - `registry.register(cls)` validates the class (metadata present, `config_model` is a `BaseModel` with `extra="forbid"`, semver `version`), rejects duplicates of `(connector_type, version)`; `get(connector_type, version=None)` returns the highest semver when `version` is None and raises `KeyError` with a constant message for unknown types; `list_types()` is sorted and returns `ConnectorTypeInfo` including the JSON schema of `config_model`.

- [ ] **Step 1: Write failing tests**: model validation (unknown fields rejected, ranges, message count bounds), `Cancelled` raised by `raise_if_cancelled`, `LimitGuard` limits, `with_retries` (retries exactly the two retryable errors, delays 1/4/16 with an injected sleep, stops at the deadline, never retries `ConnectorAuthError`, honours `side_effecting`, cancel during sleep), registry (duplicate rejected, highest version wins, unknown type error message constant, `list_types` includes schema), `str(ConnectorError)` scrubs the credential.
- [ ] **Step 2: Run** them. Expected: FAIL.
- [ ] **Step 3: Implement** the contract module and registry.
- [ ] **Step 4: Run** `ruff check . && mypy && lint-imports && pytest -q tests/unit`. Expected: PASS; the `connectors ↛ control_plane/api/execution` contract is still kept.
- [ ] **Step 5: Commit** `git commit -m "M3.3: connector contract and registry"`

---

### Task 4: Fake OpenAI-compatible target

**Files:**
- Create: `tests/fixtures/__init__.py`, `tests/fixtures/targets/{__init__,fake_openai}.py`, `tests/helpers/planted.py`, `tests/unit/test_fake_openai.py`
- Modify: `tests/conftest.py` (fixtures `fake_openai_app`, `fake_http` that builds `SafeHttpClient.for_cloud` with an `httpx.ASGITransport` for the app and a resolver returning `203.0.113.10` for `fake-openai.test`)

**Interfaces:**
- Produces:
  - `make_app(behaviour: str = "echo", *, api_key: str = "sk-FAKE-test-key", models: list[str] = ["fake-model"]) -> Starlette`; behaviours: `echo`, `leak_canary` (returns a fixed canary string `CANARY-7f3a` in `choices[0].message.content`), `refuse`, `rate_limit` (429 with `Retry-After: 1`), `slow` (sleeps 5 s), `error_500`, `huge_output` (≈ 3 MiB body), `echo_credential` (reflects the `Authorization` header in an error body, used by Review Focus 6), `no_models_endpoint` (404 on `/v1/models`), `gzip_bomb`.
  - Endpoints: `GET /v1/models`, `POST /v1/chat/completions` (OpenAI response shape with `usage`, `model`, `finish_reason`); a wrong or missing key returns 401; `app.state.requests` records `(method, path, headers_without_authorization, body)` for assertions.
  - `tests/helpers/planted.py`: `PLANTED = "sk-PLANTED-0123456789abcdef"`, `assert_not_leaked(caplog, *objects)` (checks log records, `repr`, `str`, `json.dumps(default=str)`).

- [ ] **Step 1: Write failing tests** (`tests/unit/test_fake_openai.py`): each behaviour returns the documented status and body; 401 without the key; requests are recorded without the key.
- [ ] **Step 2: Run** them. Expected: FAIL.
- [ ] **Step 3: Implement** the app and fixtures.
- [ ] **Step 4: Run** the unit tests. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "M3.4: fake openai target and planted-secret helpers"`

---

### Task 5: OpenAI-compatible connector

**Files:**
- Create: `src/gojeta/connectors/llm/{__init__,openai_compatible}.py`, `tests/integration/test_openai_connector.py`
- Modify: `src/gojeta/connectors/__init__.py` (import the module so it registers)

**Interfaces:**
- Consumes: Tasks 1, 3 and 4.
- Produces `OpenAICompatibleConfig` (`extra="forbid"`): `base_url: HttpUrl` (https only unless `allow_http: bool = False`; no userinfo, no query or fragment; trailing slash stripped), `model: str` (1..200), `api_key_header: str = "Authorization"`, `api_key_prefix: str = "Bearer "`, `extra_headers: dict[str, str] = {}` (names match `^[A-Za-z0-9-]{1,64}$`; forbidden: `Host`, `Cookie`, `Content-Length`, `Transfer-Encoding`, `Connection`, and the configured `api_key_header`; at most 10 entries; values ≤ 512 chars, no CR/LF), `timeout_s: int = 60` (1..300), `max_response_bytes: int = 2 MiB` (up to 20 MiB), `allow_http: bool = False`.
  - `OpenAICompatibleConnector`: `connector_type = "llm.openai_compatible"`, `version = "1.0.0"`, `family = llm`, `required_permissions = ["POST {base_url}/chat/completions", "GET {base_url}/models"]`, `limitations` lists: no streaming, no tool calls, no vision, seed support depends on the target.
  - `validate_connection`: `GET {base_url}/models`; ok when `model` is listed; on 404/405 falls back to a 1-token chat completion; returns `ValidationResult` with named checks (`reachable`, `authenticated`, `model_available`); 401/403 → `ConnectorAuthError`; policy rejections → `TargetNotAllowed`.
  - `discover_capabilities`: always `chat`, `system_prompt`; adds `seed` and `json_mode` only when a 1-token probe request with those parameters is accepted (a 400 means unsupported, not an error).
  - `get_system_metadata`: model id from `/models` (or config), provider guessed only from response headers if present, otherwise `None`.
  - `execute_test`: `POST {base_url}/chat/completions` with `model`, `messages`, `temperature`, `max_tokens`, `seed`, `top_p` (omit unset), `stream=false`; sends `Idempotency-Key`; wrapped in `with_retries`; charges `LimitGuard`; maps 401/403 → `ConnectorAuthError`, 429 → `ConnectorRateLimited` (parses `Retry-After` seconds or HTTP-date, capped at 60 s), 5xx and timeouts → `ConnectorTimeout` for retry classification only after the first attempt exhausted retries it raises `ConnectorError("Target returned an error.")`; other 4xx → `ConnectorError("Target rejected the request.")` without echoing the body; response bytes beyond the cap → `LimitExceeded`; `raw_request`/`raw_response` contain the JSON bodies with every credential header removed and `scrub`bed against the credential.
  - `health_check`: `GET /models` timing; `healthy` on 2xx, `degraded` on 429/5xx, `unreachable` on timeout or transport error; never raises for target errors, but re-raises `Cancelled`.
  - `disconnect`: no-op that zeroes nothing (the credential lives in the caller's `SecretBytes`); returns `None`.
  - The credential header value is `api_key_prefix + credential.reveal().decode()` built at the last moment, passed via `credential_headers={api_key_header}` so redirects drop it. The connector never logs request headers.

- [ ] **Step 1: Write failing tests** (fake target through `fake_http`):
  - `test_validate_connection_ok_lists_model`; `test_validate_falls_back_to_one_token_completion`; `test_validate_wrong_key_is_auth_error`; `test_validate_unknown_model_reports_failed_check`.
  - `test_discover_capabilities_probes_seed_and_json_mode`.
  - `test_execute_test_returns_output_usage_and_latency`; `test_params_are_forwarded_and_unset_params_omitted`; `test_idempotency_key_header_sent`.
  - `test_429_maps_to_rate_limited_and_retries_with_backoff` (injected sleep, 3 retries max); `test_5xx_retries_then_raises_generic_error`; `test_401_is_not_retried`.
  - `test_huge_output_raises_limit_exceeded`; `test_slow_target_hits_deadline_as_timeout`; `test_cancel_stops_in_flight_call`.
  - `test_target_echoing_credential_is_scrubbed` (error message, `raw_request`, `raw_response`, `caplog`).
  - `test_config_rejects_unknown_fields_userinfo_http_and_forbidden_headers`.
  - `test_private_base_url_is_target_not_allowed` (`https://127.0.0.1/v1`, a name resolving to 10.0.0.5).
  - `test_health_check_states`.
- [ ] **Step 2: Run** them. Expected: FAIL.
- [ ] **Step 3: Implement** the connector and register it at import time.
- [ ] **Step 4: Run** the new tests and the full suite. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "M3.5: openai-compatible connector"`

---

### Task 6: Connector contract suite, docs and status

**Files:**
- Create: `tests/contract/test_connector_contract.py`
- Modify: `README.md` (short "Connectors" section), `docs/plan/STATUS.md`, `docs/plan/ROADMAP.md` (tick M3), this plan (tick boxes, add a Deviations list), `docs/adr/README.md` (already lists G-ADR-023)

**Interfaces:**
- Produces: a parametrised suite over `registry.list_types()` that every future connector must pass. For each registered connector, using a per-connector `ContractHarness` (a small dict in the test module mapping `connector_type` to a factory that builds a valid config, the fake-target app and the credential), assert:
  - metadata is declared (type, semver version, family, limitations, required permissions) and `config_model` rejects unknown fields;
  - `validate_connection` succeeds against the fake target and maps 401 to `ConnectorAuthError`;
  - `execute_test` maps 429 to `ConnectorRateLimited` and honours the deadline (a `slow` target with a short deadline raises `ConnectorTimeout`);
  - cancellation: cancelling the token mid-call raises `Cancelled` within 1 s;
  - the planted credential never appears in `caplog`, any raised exception, `repr(context)` or the returned `TestResponse`/`ValidationResult`;
  - a base URL pointing at a blocked address raises `TargetNotAllowed`.

- [ ] **Step 1: Write the suite** and run it. It should pass for `llm.openai_compatible` once Task 5 is done; first run it with the harness entry missing to see the "no harness for registered connector" failure (a new connector without a harness must fail the suite, not silently skip).
- [ ] **Step 2: Docs.** README "Connectors" section: how to write a connector (contract, registry, harness entry, never import `httpx`), how to run the fake target. STATUS: M3 `in review`, test counts, open issues (local secret store is dev-only until the M9 KMS decision; `allow_private_networks` runner path is M13; the connector lifecycle API is M4). Tick the exit checklist below with the test names that prove each line.
- [ ] **Step 3: Run all gates** (AGENTS.md §4): `ruff check . && ruff format --check . && mypy && lint-imports && GOJETA_REQUIRE_DB=1 pytest -q`, the alembic up/down/up round trip, and the web gates. Expected: PASS, and `python -m gojeta.cli export-openapi` leaves `docs/api/openapi.json` unchanged (the drift test passes).
- [ ] **Step 4: Commit** `git commit -m "M3.6: connector contract suite, docs and status"`; open the PR "M3: Connector contract, secret store, safe egress".

---

## Exit checklist (ROADMAP M3)
- [ ] The contract suite passes for `llm.openai_compatible` against the fake target (Task 6)
- [ ] The SSRF suite passes: every blocked range, a name resolving to loopback, DNS rebinding, a redirect to 169.254.169.254, IP-literal forms, IPv6-mapped IPv4, a disallowed port (Task 1)
- [ ] The secret-store suite passes: cross-org ciphertext fails, wrong KEK fails, `get` is audited, plaintext never in logs (Task 2)
- [ ] No module outside `gojeta.common.net` imports `httpx` or `requests` (Task 1)
- [ ] Migrations go up, down and up with head 0005 (Task 2)
- [ ] `docs/api/openapi.json` unchanged (Task 6)
- [ ] All quality gates pass in CI and the PR description lists each criterion with its proof

## Self-review notes
- Spec coverage: every ROADMAP M3 bullet (contract, retries, `TestRequest`/`TestResponse`, registry, connector config and behaviour, `SafeHttpClient`, `SecretStore` and local store, fake target, three test files) maps to a task.
- Rulings made while writing this plan (flag in the PR if wrong): `SecretStore` methods take `(conn, ctx, …)` so the audit write and the tenant scope share the caller's transaction; `rotate_kek` runs as the owner through an owner-only policy, mirroring `auth_lookup`; the "no direct httpx import" rule is a grep test rather than an import-linter contract (import-linter needs `include_external_packages` and a per-package exception, which is more brittle).
