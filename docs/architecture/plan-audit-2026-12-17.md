# Audit of the frozen architecture baseline v1.0 (17 Dec 2026)

The architecture is sound: the control-plane/execution-plane split, the connector contract, evidence-first findings and written authorisation are kept unchanged. The audit found gaps in methodology, operations and sequencing, not in the frozen decisions. The owner approved every recommendation on 17 Dec 2026.

| # | Finding | Recommendation | Addressed in |
|---|---|---|---|
| 1 | Phases build one layer at a time; first client-usable report only after Phase 5, which conflicts with services-first | Build a thin end-to-end slice first | G-ADR-015; ROADMAP M2–M7 |
| 2 | No test methodology: no pass/fail logic, no handling of LLM non-determinism, judge model not treated as a dependency, no build-vs-integrate decision | Detectors, N trials, failure-rate confidence, opt-in judge; ADR on garak/PyRIT/promptfoo/Inspect | G-ADR-016, G-ADR-022; ROADMAP M6 |
| 3 | No consultant review between automated output and client reports | Finding lifecycle with reviewer roles; only reviewed states reach reports | G-ADR-017; ROADMAP M7 |
| 4 | No cost, rate or time limits on customer targets; no emergency stop | Enforced limits in the authorisation, checked by workers; emergency-stop keys | G-ADR-018; ROADMAP M4, M6 |
| 5 | Open decisions block specific phases but had no deadlines | Deadline per open decision, with interim dev defaults | G-ADR-019 |
| 6 | API list missing organisations, users, projects, API keys, authorisations, test profiles, runners, audit export | Endpoints added | ROADMAP M2, M4, M6, M8, M13 |
| 7 | No model for Gojeta staff working across client tenants | Operator grants: time-bound, audited | ROADMAP M8 |
| 8 | RLS is bypassed if the app role owns tables or has BYPASSRLS | Separate owner and app roles; FORCE RLS; coverage test | ROADMAP §1.4, M2 |
| 9 | Authorisation not structured or bound to jobs | Structured, immutable authorisation; hash carried in every signed job | ROADMAP M4 |
| 10 | Evidence integrity relies on hashes alone; retention conflicts with DPDP | Object lock, signed report manifests, redaction modes, retention ADR | ROADMAP M7, M9 |
| 11 | Agent tests cannot safely call real tools | Canary tools, and passive trace ingestion | ROADMAP M11 |
| 12 | Runner trust model unspecified | Signed jobs and results, pinned keys, outbound only, signed images | ROADMAP M4 (protocol), M13 |
| 13 | Severity "contextual" without a rubric | Written rubric; evaluate OWASP AIVSS | ROADMAP M12 |
| 14 | Frameworks miss agent-specific references | Add MITRE ATLAS and OWASP agentic guidance (verify sources) | ROADMAP M12 |
| 15 | No performance, retention or recovery targets | RPO/RTO, retention and scale targets decided by ADR; restore drill | ROADMAP M9 |
| 16 | v0.1 Definition of Done is most of the platform | Runner, SDKs and webhooks move to v0.2 | G-ADR-021 |
| 17 | Module boundaries were documentation only | One Python package; import-linter contracts in CI | G-ADR-020; done in M1 |
| 18 | "No committed secrets" had no automated check | gitleaks full-history scan in CI; Dependabot | Done in M1 |
