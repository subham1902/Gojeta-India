# G-ADR-027: Test library (decides G-ADR-022) and reuse of open-source tools

**Status:** Accepted provisionally, 2 Jan 2027. The owner delegated the open choices for M6–M11 ("you should not require any external output till you complete till M11") and asked to "connect [an open source tool] instead of building" where one fits. Ratify or amend at the M11 review.

## Context
- G-ADR-022 must be decided before M6 (build vs integrate the test library).
- The owner prefers existing open-source tools over custom builds.
- Hard rules limit what can run inside the execution plane: every outbound request to a customer URL goes through `SafeHttpClient` (SSRF guard, allowlist, pinning, size caps), the worker is isolated (G-ADR-012), no real model API keys exist (G-ADR-025), and every result must be normalised into the G-ADR-016 trial model with its evidence.

Licences and dependencies below were checked on 2 Jan 2027 against PyPI/npm metadata and the projects' READMEs.

| Tool | Licence | Fit |
|---|---|---|
| garak (NVIDIA) | Apache-2.0 | Large probe corpus and detectors. Runtime pulls PyTorch, transformers and ~15 provider SDKs (openai, anthropic, cohere, litellm, boto3, …) that open their own connections. |
| PyRIT (Microsoft) | MIT | Orchestrators expect an attacker LLM; heavy dependencies. |
| promptfoo | MIT (npm) | Node CLI; red-team plugins generate attacks with an LLM. |
| inspect-ai (UK AISI) | MIT | Evaluation framework, not an attack corpus. |
| deepteam | Apache-2.0 | LLM-generated attacks; needs a model key. |
| Firecrawl | server AGPL-3.0, SDKs MIT | Web crawler. No M6–M11 milestone crawls websites; hosted API would send customer data to a third party. |

## Decision
1. **G-ADR-022 is decided: hybrid, own canonical library.** Gojeta owns the test-case YAML schema, detectors, aggregation and evidence model (ROADMAP M6). Third-party corpora are *imported*, not executed.
   - Each test case carries optional `source: {engine, reference, version, licence}` provenance.
   - `scripts/import_garak_probes.py` converts garak probe prompts into Gojeta YAML test cases offline, on a developer machine with garak installed. Imported cases keep Apache-2.0 attribution in `src/gojeta/assurance/test_library/THIRD_PARTY.md` and are reviewed before they join a profile.
   - No engine runs inside the worker: their HTTP stacks would bypass `SafeHttpClient`, and their dependency weight breaks worker isolation. An engine adapter interface may be revisited with the customer-side runner (M13).
   - Attack generation by an LLM (PyRIT, promptfoo, deepteam) waits until an owner-approved judge/attacker model exists (G-ADR-016 leaves the judge vendor open).
2. **Reuse, not build, elsewhere in M6–M11:**
   - PDF rendering: WeasyPrint (BSD) and Jinja2 (BSD) (already in the roadmap).
   - Object storage: the S3 API. MinIO (AGPL-3.0 server, used unmodified as a separate dev service over the S3 API) in Compose; a managed S3 in production (G-ADR-028). Client: boto3 (Apache-2.0).
   - Identity: any OIDC provider; Keycloak (Apache-2.0) as the reference deployment; token verification with PyJWT (MIT). See G-ADR-028.
   - Observability: OpenTelemetry SDK (Apache-2.0).
   - Supply chain: Trivy, Syft, cosign (Apache-2.0) in CI.
   - Infrastructure as code: OpenTofu (MPL-2.0) rather than Terraform (BUSL since 2023).
   - Traces: OTLP JSON (OpenTelemetry spec) and LangSmith run exports are parsed as formats; no vendor SDK.
3. **Firecrawl is not used in M6–M11.** Revisit for a future "discover AI surfaces on a client's site" feature, self-hosting only after a licence review.
4. **Built in-house because nothing fits the constraints:** detectors (small and evidence-bound), the Indian-PII redactor (Aadhaar Verhoeff, PAN, +91 numbers; Microsoft Presidio needs spaCy models and lacks these recognisers out of the box), the canary tool server (job-scoped tokens, must record every call as evidence), rate limiting (20 lines on existing Redis).

## Alternatives
- Run garak as the engine in the worker: rejected (egress bypass, isolation).
- Own library with no imports: rejected (owner preference; garak's corpus is broad and permissively licensed).

## Impact
- `TestCase` gains optional `source`. `THIRD_PARTY.md` tracks imported content.
- G-ADR-022 status becomes "Decided by G-ADR-027".
