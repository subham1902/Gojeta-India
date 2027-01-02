# Slice A demo: one LLM, end to end

Slice A is the first complete path through Gojeta: an authorised assessment of one LLM endpoint
that ends in reviewed findings and a signed report whose evidence can be re-verified.

## What it does

`scripts/demo_slice_a.py` drives the public API through these steps:

1. Create a project and an authorisation, then attach the signed authorisation document (a
   synthetic PDF in the demo). The file must hash to the `document_sha256` given at creation.
2. Create an `llm.openai_compatible` connector and validate it (the worker makes one request).
3. Register an AI system with one LLM component.
4. Create an assessment with test profile `llm-baseline@1.0.0`, submit it, approve it with a
   second API key (the requester cannot approve their own assessment), and execute it.
5. Wait for the worker and ingestor. Failed trials become `detected` findings.
6. Triage and confirm each finding (a finding without evidence cannot be confirmed).
7. Create a report, publish it (HTML to PDF, manifest signed with Ed25519), then verify every
   evidence hash, the authorisation document and the report signature.

## In CI

`tests/end_to_end/test_slice_a.py` runs the same `run_demo` function in process against the
fake OpenAI-compatible target in `tests/fixtures/targets/fake_openai.py` (behaviour
`leak_canary`). No real model or customer endpoint is contacted. Expected result: the assessment
completes, both prompt-injection cases produce findings, four evidence items and the report
signature verify.

## Against a real endpoint (manual, not run in CI)

Requirements:

- A running stack: API, worker, ingestor, Postgres and Redis (`docker compose up -d`, then the
  services in `docs/operations/`), with `GOJETA_REPORT_SIGNING_KEY` set (`gen-job-keys` prints
  one).
- Two API keys in one organisation from `python -m gojeta.cli bootstrap-org`: one with the
  project, connector, authorisation, system, assessment, findings, evidence and report scopes,
  and one with `assessments:approve`.
- An OpenAI-compatible endpoint over HTTPS on a public address. The cloud worker refuses
  private, loopback and link-local addresses, so a model served by Ollama on `localhost` is not
  reachable from the cloud worker. To try Ollama, put it behind an HTTPS endpoint you control
  and are authorised to test, or wait for the customer-hosted runner (M13).

```bash
export GOJETA_DEMO_KEY=...            # requester key
export GOJETA_DEMO_APPROVER_KEY=...   # approver key
export GOJETA_DEMO_TARGET_KEY=...     # the endpoint's API key (optional for open endpoints)
python scripts/demo_slice_a.py --api http://localhost:8000 \
  --target-base-url https://llm.example.test/v1 --model llama3.1
```

The script prints IDs and verification results only; it never prints a key. Only run it against
systems you are authorised to test: the authorisation it creates is a demo record, not a real
customer sign-off.

## Status

The in-process CI run passes. The manual run against a real endpoint has not been performed
yet; record its output here when it is.
