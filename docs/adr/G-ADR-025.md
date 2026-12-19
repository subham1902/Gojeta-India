# G-ADR-025: Native Anthropic connector, live connectivity checks, metrics, web hosting

**Status:** Accepted, 19 Dec 2026, on the human owner's instructions: "Anthropic Claude" for the live API test, "Vercel for the web UI", and "dashboards, metrics … live".

## Context
The owner asked for:
- API connectivity tested against a real AI system (they chose Anthropic Claude)
- metrics and dashboards
- the web UI hosted on Vercel

Three things constrain this:
- The baseline forbids real LLM or customer endpoints in CI (AGENTS.md §3).
- All outbound HTTP to customer-controlled URLs must go through `SafeHttpClient`.
- Hosting the API, database and workers, along with data residency, is an open M9 decision (G-ADR-019).

## Decision
1. **Native Anthropic connector.** Add `llm.anthropic_messages`, which calls the Anthropic Messages API (`POST {base_url}/v1/messages`) through `SafeHttpClient`.
   - **No SDK or compatibility shim.** It uses neither the Anthropic SDK nor an OpenAI-compatibility endpoint. The SDK opens its own HTTP connections, which would bypass the SSRF, pinning, size-cap and credential-redirect controls that every connector must use.
   - **Contract suite.** The connector passes the same contract suite as `llm.openai_compatible`, against an in-memory fake Anthropic target.
2. **Live checks are manual and opt-in.**
   - **No API key (owner decision, 19 Dec 2026).** `scripts/live_smoke.py` is a keyless probe. It sends a real `validate_connection` through `SafeHttpClient` with no credential, and passes only when the real API answers 401 with Anthropic's `authentication_error` envelope and the connector maps that to `ConnectorAuthError`.
   - That proves DNS, egress pinning, TLS, request shape and error mapping against the live service. Generation (tokens, stop reasons) is not live-tested, only against the schema-faithful fake target, and every report says so.
   - It is never collected by pytest and never runs in CI. Its output contains status code, error type, latency and booleans only.
3. **Metrics.**
   - The API exposes Prometheus metrics at `GET /metrics`, behind `GOJETA_METRICS_TOKEN` (bearer). With no token configured the endpoint is disabled.
   - Workers expose the same format on an internal port. The metrics are request counts and latency by route template, job counts by type and outcome, and queue depth.
   - Labels never carry tenant IDs, URLs or anything secret.
   - Dashboards (Grafana in Compose for local use, and the web workbench from M7/M8) read these metrics.
4. **Web hosting.**
   - The Next.js web UI may deploy to Vercel once it has screens to show.
   - Until M9 decides API hosting, a deployed UI runs against no live backend, or against a local API. No customer data is allowed (G-ADR-019).
   - Creating Vercel projects or domains is an outward-facing action, taken only on the owner's request.

## Alternatives
- *Use the Anthropic SDK inside the connector.* Rejected because it bypasses `SafeHttpClient`.
- *Run live tests in CI with a stored key.* Rejected by the baseline: CI stays hermetic, and keys stay out of CI.
- *A hosted metrics vendor.* Deferred to M9 with hosting.

## Impact
M4 gains the Anthropic connector, the live smoke script and `/metrics`. Dashboards grow with M7/M8. Vercel deployment waits until the web app has a dashboard (M7 Slice A) or the owner asks sooner.
