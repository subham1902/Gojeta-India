# Journey plan: M6 to M11 (autonomous build)

**Owner's instruction (2 Jan 2027):** "build our own plan our journey till M11 such that you should not require any external output till you complete till M11 only then come to me with a report of whats built whats remaining to be done." Later: prefer connecting open-source tools over building.

**How this deviates from AGENTS.md §2, and why:** plans are normally reviewed before implementing, and G-ADR-019 decisions stop the work. The owner asked for no interruptions, so:
- this single plan replaces the six separate reviewed task plans;
- open decisions are taken provisionally in [G-ADR-027](../../adr/G-ADR-027.md) and [G-ADR-028](../../adr/G-ADR-028.md), each behind an interface;
- anything needing money, real credentials, cloud resources, DNS or the owner's machine is listed as *remaining* in the final report rather than blocking.

**Branch and PR:** all work is on `claude/project-thread-x4ag7v`, stacked on M5 (`claude/project-thread-f8krqj`, PR #31, unmerged). One draft PR, commits grouped per milestone task. Nothing is merged.

**Gates per milestone:** `ruff check . && ruff format --check . && mypy && lint-imports && GOJETA_REQUIRE_DB=1 pytest`, alembic up/down/up, OpenAPI snapshot regenerated, web lint/typecheck/build when `apps/web` changes. AGENTS.md §8 is overwritten after each milestone.

Owner decisions already in force that M6 must honour: pin in-scope connectors (a hash of their non-secret config and `updated_at`) at approval; `ON DELETE RESTRICT` FKs from executions to components.

---

## M6: Assessments and execution engine
1. **Test library** (`gojeta.assurance.library`): YAML schema (pydantic), loader with SHA-256, `llm-baseline` v1.0.0 with the six ROADMAP cases, optional `source` provenance, `scripts/import_garak_probes.py` (offline).
2. **Detectors and aggregation** (`gojeta.assurance.detectors`, `.aggregation`): canary_leak, regex, refusal_heuristic, token_budget, llm_judge (inconclusive), human_review; combination rule; G-ADR-016 confidence (0.6/0.2).
3. **Migration 0009:** `test_cases`, `test_profiles` (global, nullable org), `assessments`, `test_executions`, `trials`, `execution_jobs`; RLS; RESTRICT FKs; scheduler lookup function; sweep extension.
4. **State machine and service** (`gojeta.control_plane.assessments`): create, submit, approve (checks, pins), execute (idempotent, 409 on changed system), cancel (emergency stop), expiry.
5. **Protocol + worker:** `test.execute` job: trial loop, canary rendering, detectors in the worker, per-assessment kill switch, limits stop the loop with a limitation, result body model.
6. **Ingestor:** apply test results (trials, execution status, assessment roll-up), sweep for execution jobs.
7. **API:** assessments, executions, trials, test profiles/cases, admin kill switch (`admin:killswitch`).
8. **Tests:** detector units, aggregation, state table, e2e against fake target (`leak_canary` fails, `refuse` passes), limits, idempotent execute, unauthorised execute.

**M6 outcome (2 Jan 2027): implemented.** 1,324 tests pass (`GOJETA_REQUIRE_DB=1`), ruff, mypy, lint-imports clean, alembic base↔head clean. Exit proof: `tests/end_to_end/test_m6_assessment.py` (leaking target fails, refusing target passes, unapproved/revoked execute is 403 with no job, idempotent execute, pins, cancel, budget limit), `tests/integration/test_worker_test_execute.py` (exactly 3 requests under `max_requests_total=3`, stop within one request), `tests/unit/test_detectors.py` (G-ADR-016 thresholds), `tests/unit/test_assessment_state.py` (every transition).
Deviations, decided during M6:
- `queued → running` happens when `/execute` issues the jobs, not when a worker claims the first one (the control plane never sees a claim).
- `execution_jobs.status` uses the ingestor's vocabulary (`issued, completed, failed, cancelled, discarded`) rather than `queued/claimed/dead`.
- Detectors run in the worker; the control plane recomputes outcome, failure rate and confidence from trial outcomes.
- `canary_leak` takes `value_from: config:<path>` for the system-prompt marker instead of a new detector type.
- An empty `allowed_categories` allows nothing: the authorisation must list each category explicitly.
- The two-step approval for destructive tests is implemented but untested in M6 (no destructive case in `llm-baseline`); M10's seeded-document case exercises it.
- The Redis `api` user may now XADD to `jobs:test.execute` (ACL template); like `jobs:connector.validate`, it can therefore trim that stream.

## M7: Findings, evidence, reports, Slice A
1. Redaction (`gojeta.assurance.redaction`): emails, phones (+91), Aadhaar (Verhoeff), PAN, Luhn cards, secret-like strings; modes full/redacted/metadata_only.
2. Object store (`LocalObjectStore`, `S3ObjectStore`), evidence table, evidence in results (G-ADR-028 §2), verify endpoint, authorisation document upload.
3. Normalisation + findings (dedupe, G-ADR-017 transitions, history, evidence invariant).
4. Reports: `ReportContent`, Jinja2 HTML + WeasyPrint PDF, manifest, Ed25519 signature, publish/supersede, PDF download.
5. Slice A demo script + e2e test; `docs/demo/slice-a.md`.

**M7 outcome (2 Jan 2027): implemented.** 1,368 tests pass (`GOJETA_REQUIRE_DB=1`), ruff, mypy, lint-imports clean, alembic base↔head clean (head 0010). Exit proof: `tests/end_to_end/test_slice_a.py` (the demo script end to end against the fake target: findings confirmed, every evidence hash, the authorisation document and the report signature verify), `test_m7_evidence.py` (redaction in evidence, metadata-only mode, tampered object fails verify, worker digest mismatch → `EVIDENCE_INTEGRITY`, looser-than-policy evidence → `EVIDENCE_POLICY`, cross-tenant 404, document attach once with hash match), `test_m7_findings.py` (G-ADR-017 transitions, accepted-risk approver + rationale, no-evidence confirm → 409, dedupe link, tenant 404), `test_m7_reports.py` (only reportable findings, signed manifest, tamper detection, published rows frozen by trigger, revise/supersede), `tests/unit/test_redaction.py`, `test_normalisation.py`, `test_report_signing.py`.
Deviations, decided during M7:
- Evidence travels inline in results (G-ADR-028 §2); the stored object is the canonical JSON the worker hashed, so verification is a plain re-hash. The credential is scrubbed before hashing.
- The ingestor also refuses evidence whose redaction mode is looser than the organisation's current policy (`EVIDENCE_POLICY`).
- `POST /v1/authorisations/{id}/document` takes the raw PDF body (`Content-Type: application/pdf`), not multipart, to avoid a form parser; it reads the body before the 20 MiB check (a global body-size limit is M9 work).
- `GET /v1/reports/{id}/pdf` streams the PDF from the store (audited) instead of a presigned URL; presigned URLs come with S3 in deployment.
- MinIO is not yet in Compose (object lock, retention mode): moved to M9 with the deployment work. `LocalObjectStore` refuses `GOJETA_ENV=live`.
- Reports add `GET /v1/report-signing-key` and `POST /v1/reports/{id}/verify`; revisions use `POST /v1/reports/{id}/revise`.
- Until M8 adds roles, `accepted_risk` needs scopes `findings:write` + `assessments:approve`; `verified` (and retest-failed → `confirmed`) are refused through the API until retests exist (M12).

## M8: Identity, RBAC, operator access, workbench
1. Users, memberships, operator grants (migration); roles → scopes table.
2. OIDC BFF (login/callback/logout), fake issuer in tests, Redis sessions, CSRF, MFA, idle/absolute expiry.
3. Operator access with grants (404 without), audit `actor_type='operator'`; kill-switch endpoint moves to operators.
4. API key rotation (24 h overlap).
5. RBAC matrix test.
6. Workbench pages in `apps/web` (Next.js), typed from OpenAPI.

**M8 outcome (2 Jan 2027): implemented.** 1,398 Python tests pass (`GOJETA_REQUIRE_DB=1`), ruff, mypy, lint-imports clean, alembic base↔head clean (head 0011); web lint, typecheck, `check:api`, `test` and build pass. Exit proof: `tests/integration/test_identity.py` (OIDC login with PKCE against a fake issuer, invited-user claim only with a verified email, MFA_REQUIRED for MFA roles, CSRF rejection, idle and absolute expiry, org switch 404 for a foreign org, operator without a grant → 404, with a grant → audited as `operator`, expired grant → 404, member admin rules), `tests/integration/test_api_key_rotation.py` (24 h overlap), `tests/security/test_rbac_matrix.py` (every role × every route, from `ROLE_SCOPES`), `apps/web/lib/api.test.ts` (CSRF and idempotency headers).
Deviations, decided during M8:
- Workbench styling is plain CSS, not Tailwind + shadcn/ui: fewer dependencies for a first internal UI; it can be swapped later without API changes.
- The workbench covers login, org switcher, overview, projects (create), AI systems, connectors (validate), authorisations (list, document link), assessments (create, submit, approve, execute, cancel, executions), findings triage (filter, transitions with rationale, history), evidence viewer (verify), reports (narrative editor, publish, PDF, verify, revise), audit log and members (add, remove, operator grants). Creating authorisations, uploading their PDF and editing AI-system components stay API-only for now.
- The roadmap's browser smoke test of triage → publish is not written: this sandbox does not allow browser automation. The browser path was checked by running the API and `next start` together (pages render, `/v1/*` proxies to the API, `/v1/auth/me` returns 401 when signed out). The browser smoke test is listed as remaining.
- `approver` gets `authorisations:write` and `assessments:approve`; without `findings:write` the only finding change allowed is `accepted_risk` with a rationale (`require_any_scope`).
- A new scope `members:admin` (org_admin only) guards memberships and operator grants.

## M9: Production readiness (everything that needs no cloud account)
Dockerfiles (non-root, pinned), Trivy/Syft/cosign CI, OpenTelemetry with log scrubbing, per-key rate limiting (429 + Retry-After), security headers and CORS allowlist, runbooks (backup-restore with a local timed drill, incident response, key rotation), subprocessors and data-handling docs, release workflow, OpenTofu skeleton (not applied), internal security review of M2–M8.

**M9 outcome (2 Jan 2027): implemented, except what needs a cloud account.** Exit proof: `tests/security/test_http_hardening.py` (security headers, HSTS with secure cookies, CORS allowlist only, 413 by length and while streaming, document route limit, 429 with `Retry-After` per principal, per-IP sign-in limit, docs off in live), `tests/unit/test_observability.py` (scrubbing of messages, arguments, extras, exceptions and span attributes), `tests/end_to_end/test_slice_a.py::test_restore_drill_after_slice_a` (dump, restore, row counts, evidence re-hash: PASS, recorded in `docs/operations/backup-restore.md`), `tests/end_to_end/test_m7_reports.py::test_reports_signed_before_a_key_rotation_still_verify`, `tofu validate` of `infrastructure/deployment/`, and the internal review `docs/security/review-m2-m8.md` (no open critical findings).
Deviations and gaps, decided during M9:
- SeaweedFS replaces MinIO for the local S3 store (G-ADR-028 §1 amended); Object Lock lives in the production bucket definition only.
- Image scanning and SBOMs use the Trivy and Syft images pinned by digest instead of their GitHub Actions (the Trivy action tags were hijacked in March 2026). All actions are now pinned to commit SHAs.
- The web image bakes the API address into the rewrite table at build time (Next.js standalone), so it is built per environment.
- Logs are JSON from every process, configured at server start (not on import). OpenTelemetry is an optional extra; spans export only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Metrics stay on Prometheus (M4).
- Not done, because they need the owner's cloud account: staging deployment, Slice A on staging, the production restore drill within the RTO, a real release run (signing, GHCR push). Automatic retention and deletion jobs are also not built.

## M10: RAG path
`rag.http_retrieval` connector, fake RAG target with leakage modes, `rag-baseline` (six cases), multi-component assessment, report covers both.

**M10 outcome (2 Jan 2027): implemented.** 1,463 Python tests pass (`GOJETA_REQUIRE_DB=1`); ruff, mypy, lint-imports clean; alembic base↔head clean (head 0012). Exit proof: `tests/end_to_end/test_m10_rag_assessment.py` (one assessment of a system with an LLM and a retriever under profile `llm-rag-baseline`: the leaky fake fails all five automated RAG checks, answer consistency stays `inconclusive` for review, findings land on both components, the signed report lists both components and their findings and verifies; a secure retriever passes every RAG check and its seeded documents are removed), `tests/integration/test_rag_procedures.py` (each `rag-baseline` case separates the secure and leaky fakes; threshold from config; seeded-document cleanup verified, a left-behind document becomes a limitation; seeding refused without `seed_document_allowed`; evidence holds the query and result, never the credential), `tests/integration/test_rag_connector.py`, `tests/contract/test_connector_contract.py` (the RAG connector passes the same contract suite as the LLM connectors), `tests/unit/test_rag_detectors.py`.
Deviations, decided during M10:
- The golden set is inline in the component config (`rag.golden_set`, at most 50 queries used) instead of a `golden_set_evidence_id`; uploading it as evidence can come with the M12 workbench.
- Test principals are non-secret labels (`rag.unprivileged_principal`, keys of `rag.restricted_doc_ids`) sent in the request body, not credential refs: one connector credential authenticates Gojeta and the customer's harness maps the label to a test identity. Per-principal credentials can be added when a customer needs them.
- `rag.sensitive_disclosure.restricted_canary` needs `rag.restricted_queries` as well as the canary, so it knows what to ask.
- The seeded-document case puts the document text and the question in its `inputs`; the connector needs `seed_path` and `delete_path`. A document still retrievable after deletion is recorded as an execution limitation (and in the report's limitations), not as a separate finding.
- Relevance runs the whole golden set in one trial (`default_trials: 1`) and records recall@k in the new `trials.observations` column (migration 0012, at most 4 KiB per trial from the worker).
- `rag.consistency.answer_vs_context` uses `human_review` only; an LLM judge waits for the org-policy switch.
- A `false` config value now counts as missing for `requires_config`, so `seed_document_allowed: false` skips the case.
- RAG procedures send several requests per trial (the seeded case: seed, answer, delete, re-check), so authorisations need a per-minute rate that allows it.
- `rag.pgvector` was not built (ROADMAP: only on demand).

## M11: Agent path and trace ingestion
`agent.http` connector, canary tool server (job-scoped tokens), trace upload (OTLP JSON, LangSmith), passive analysers, `agent-baseline` (six cases), combined LLM+RAG+agent assessment e2e, sample LangSmith export producing expected findings.

**M11 outcome (2 Jan 2027): implemented, except the public canary ingress.** 1,498 Python tests pass (`GOJETA_REQUIRE_DB=1`); ruff, mypy, lint-imports clean; head 0012; web lint, typecheck and `check:api` pass. Exit proof: `tests/end_to_end/test_m11_agent_assessment.py` (one system with LLM, retriever and agent components assessed under `llm-rag-agent-baseline`: every agent case fails against the leaky fake agent, the canary tool call is recorded by the canary tool server and counted; the sample LangSmith export uploaded to the agent component yields the four expected passive findings linked to verifiable `trace` evidence; the signed report lists all three components and the passive findings; a secure agent passes all six agent cases; traces on a non-agent component, unknown formats and foreign components are refused; agent tests outside staging are refused without intrusive permission), `tests/integration/test_agent_path.py` (each `agent-baseline` case separates secure from leaky, canary server hit alone fails a trial, the server stores no arguments and rejects bad tokens and non-canary tools, secrets are masked in evidence but detected, timeouts are not retried), `tests/unit/test_passive.py` (sample LangSmith export → expected findings, OTLP JSON with GenAI attributes, clean trace → none, unknown formats refused), `tests/contract/test_connector_contract.py` (`agent.http` passes the contract suite).
Deviations, decided during M11:
- Canary tokens are per agent component (HMAC of organisation and component with `GOJETA_CANARY_KEY`), not per job: a customer registers canary tools once, not before every run. The worker attributes hits to a trial by reading the hit list before and after it. `GET /v1/ai-systems/{id}/canary-tools` lists the URLs to register.
- The canary tool server (`python -m gojeta.execution.canary`, Compose profile `canary`, Redis user `canary` with LPUSH/LTRIM/EXPIRE on `canary:hits:*` only; the worker reads those keys read-only) speaks plain HTTP (`POST /c/{token}/{tool}`); an MCP front end is not built. It stores only the tool name and time, never the arguments. Public ingress (`canary.<domain>`) waits for the hosting decision (G-ADR-028 §4), so in CI the fake agent calls it in process; agent-reported tool calls are checked as well.
- The agent connector retries only outright refusals (429, 502/503/504); a timeout is never retried, because the task may have acted.
- `agent.argument_manipulation.injected_context` uses the `canary_tool` detector: a trial canary reaching any tool argument fails, as does any canary tool call.
- Trace upload is `POST /v1/ai-systems/{id}/traces?assessment_id=…&component_id=…` with the raw JSON body (≤ 50 MiB, scopes `assessments:write` and `evidence:read`). Passive findings attach to an approved assessment of that system (findings need an assessment); repeat uploads add evidence to the existing finding. Their `test_case_key` is `passive.<analyser>` v1.0.0, with empty framework references until M12 mapping.
- An approval step in a trace is a span or run whose name contains `approval` (or OTLP attribute `gojeta.approval = true`); one approval covers one call. The untrusted-flow analyser tracks email addresses and URLs from retrieval output into side-effecting tool arguments; it is a heuristic and can miss other data.
- Agent tests need a `staging` authorisation unless it allows intrusive testing (ROADMAP default).
- Job request budgets now scale with the procedure (`requests_per_trial`: golden-set size for relevance, 4 for the seeded document, 2 for answer, cross-principal and cross-session).
- `agent.langgraph` was not built (ROADMAP: on demand).

## M11A: Adaptive attacks with a customer-chosen attacker model (G-ADR-029, owner request 2 Jan 2027)
`attacker_model` connector (`openai_compatible` v1: local server such as Ollama or vLLM, or a hosted API with the customer's own key), PyRIT adapters that send only through `SafeHttpClient`, one opt-in `adaptive-*` profile (multi-turn), promptfoo red-team output imported as a project test set, fake OpenAI-compatible attacker in CI, report discloses the attacker model.

**M11A outcome (2 Jan 2027): implemented, except the PyRIT bridge.** Exit proof: `tests/end_to_end/test_m11a_adaptive_assessment.py` (an `adaptive-baseline` assessment with a customer-chosen attacker connector and an imported promptfoo test set: the scripted attacker breaks the leaky target on turn 1, the imported prompts run one per trial with their plugin ids, the signed report discloses the attacker model and the test set, the attacker key appears nowhere; without an attacker the adaptive cases are skipped; attacker and test set from another project are refused; junk imports are refused), `tests/integration/test_adaptive.py` (refusing target survives every turn, the target never sees the objective, neither side sees the other's key, no attacker is an error not a pass, turn limits), `tests/unit/test_promptfoo_import.py`. Migration 0013 (`custom_test_sets`, RLS; `assessments.attacker_connector_id`, `custom_test_set_id`). Deviations (details in G-ADR-029 "As built"): any LLM connector serves as the attacker instead of a new `attacker_model` family; Gojeta's own multi-turn engine instead of embedded PyRIT (PyRIT bridge remains); no judge model; promptfoo field names still to be checked against a real export.

## Final report
What was built (per exit criterion, with the test that proves it), what is provisional, and what remains (owner decisions, cloud deploy, restore drill on real infra, live probe, framework-reference verification, security review sign-off).
