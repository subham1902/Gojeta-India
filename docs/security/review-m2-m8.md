# Internal security review: M2–M8 (done in M9)

**Date:** 2 Jan 2027. **Reviewer:** the build agent, reviewing its own and earlier agents' code. This is not an independent review. An independent review and the owner's sign-off are still owed before real customer data is processed.

**Scope:** tenancy kernel and API keys (M2), secret store and SafeHttpClient (M3), connectors, authorisations and the isolated worker (M4), AI-system registry (M5), assessments and execution (M6), evidence, findings and reports (M7), identity, sessions and roles (M8), plus CI and images.

**Method:** read each control against the hard rules in `AGENTS.md` §3, checked that a test exists and passes for it, and looked for gaps. Full suite: see the M9 outcome in `docs/plan/milestones/JOURNEY-M06-M11.md`.

**Result: no open critical findings.** Six findings were fixed in M9; the open ones are listed with their severity and owner.

## Findings
| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Medium | CI actions and scanner images were referenced by mutable tags (the Trivy tag hijack of March 2026, GHSA-69fq-xp46-6x23, shows the risk). | **Fixed:** every action pinned to a commit SHA, every tool image to a digest. |
| 2 | Medium | Reports signed with a rotated-out key failed verification: only the current key was checked. | **Fixed:** `GOJETA_REPORT_VERIFY_KEYS`; test `test_reports_signed_before_a_key_rotation_still_verify`. |
| 3 | Medium | No global request-body limit: routes read bodies before their own checks. | **Fixed:** 1 MiB default, 21 MiB for the document route, enforced by length and while streaming (413). |
| 4 | Medium | No rate limiting. | **Fixed:** per principal (600/min) and per IP on sign-in (30/min), 429 with `Retry-After`. |
| 5 | Low | Exception text and log arguments could carry credentials. | **Fixed:** every process logs JSON through the scrubber; spans are scrubbed too. |
| 6 | Low | Interactive API docs served in production. | **Fixed:** off when `GOJETA_ENV=live`. |
| 7 | Medium | The rate limiter fails open when Redis is down. | Accepted (availability over throttling; authentication does not depend on Redis for API keys). Revisit at the owner review. |
| 8 | Medium | No automatic retention or deletion jobs; evidence and reports are kept until deleted by hand. | Open, remaining work (`docs/security/data-handling.md`). |
| 9 | Medium | IDs-only `SECURITY DEFINER` lookups bypass RLS by design (0007, 0009, 0011). Each sets `search_path = public`, returns ids only and is revoked from `PUBLIC`. | Open: the owner must accept `scheduler_list_expiring_assessments()` and the M8 `auth_*` / `invite_user` functions. |
| 10 | Medium | Web hosting on Vercel: data residency of proxied requests not verified. | Open, owner decision (`docs/security/subprocessors.md`). |
| 11 | Low | The workbench's Content-Security-Policy restricts framing, base URI and form targets but not scripts (Next.js inline runtime). | Open: add nonce-based `script-src` when the UI stabilises. |
| 12 | Low | The browser smoke test of triage → publish is not written (browser automation is not allowed in the build sandbox). | Open, remaining work. |
| 13 | Info | This review is not independent. | Open: independent review before the engagement gate. |

## Controls confirmed, with the tests that prove them
- **Tenant isolation:** every tenant table has `organisation_id`, `ENABLE` and `FORCE` RLS (`tests/tenant_isolation/test_rls_coverage.py`); cross-tenant reads return 404 (`test_*_cross_tenant.py`, M7 and M8 tests); `app.org_id` is transaction-local (`test_pool_context.py`).
- **Authentication:** API keys hashed with a pepper, prefix lookup through one definer function (`tests/security/test_api_key_auth.py`); sessions opaque and server-side, CSRF on unsafe methods, MFA for privileged roles, idle and absolute expiry (`tests/integration/test_identity.py`); role × route matrix (`tests/security/test_rbac_matrix.py`).
- **Operator access:** 404 without a grant, grants expire within 30 days, actions audited as `operator` (`test_identity.py`).
- **Secrets:** AES-256-GCM envelope encryption with KEK rotation (`tests/security/test_secret_store.py`); credentials never in snapshots or evidence (`test_system_snapshot_secrets.py`, `test_m7_evidence.py`).
- **Egress:** customer URLs only through `SafeHttpClient` with SSRF guard and pinning (`tests/security/test_ssrf.py`, `tests/unit/test_no_direct_http.py`); the worker has no database access and signed, sealed job envelopes (`test_job_protocol.py`, `test_compose_isolation.py` in CI).
- **Integrity:** audit log, evidence and finding history append-only for the app role (`test_kernel_hardening.py`); evidence hashes verified end to end and published reports frozen and signed (`tests/end_to_end/test_slice_a.py`, `test_m7_reports.py`).
- **HTTP:** security headers, CORS allowlist, body limit, rate limits (`tests/security/test_http_hardening.py`).
- **Supply chain:** gitleaks full-history scan, image scan failing on critical, SBOMs, keyless signing in the release workflow (has not run yet).
