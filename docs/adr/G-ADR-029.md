# G-ADR-029: Optional adaptive attacks with a customer-chosen attacker model (PyRIT, promptfoo)

**Status:** Accepted provisionally, 2 Jan 2027, on the owner's request: "put these as well and give options to people these tests will require an llm connected so connect a local model or via api their choice". Builds on G-ADR-027, which had deferred PyRIT and promptfoo because they need a model to generate attacks. Ratify or amend at the M11 review.

## Context
- PyRIT (Microsoft, MIT) and promptfoo (MIT; now part of OpenAI per its README) generate attacks adaptively with a second model (the "attacker" and, for scoring, a "judge"). The fixed library (G-ADR-027) does not need one.
- PyRIT's `OpenAIChatTarget` works with any OpenAI-compatible endpoint, including local servers such as Ollama and LM Studio (PyRIT FAQ). Its FAQ warns that a local target does not by itself make a run offline: scorers, generators and dataset downloads may call other services.
- Hard rules still hold: customer-controlled URLs only through `SafeHttpClient`; the worker stays isolated; no Gojeta-held model keys in code, CI or our infrastructure (G-ADR-025).

## Decision
1. **Opt-in per assessment.** Adaptive attacks are a separate test-profile family (`adaptive-*`). The fixed library stays the default and needs no model.
2. **The customer chooses the attacker model.** A new connector family `attacker_model` (type `openai_compatible`, version 1): base URL, model name, optional API key. Two documented choices:
   - **Local model:** an OpenAI-compatible server the customer runs (Ollama, vLLM, LM Studio). From Gojeta's cloud worker it must be reachable on a public address allowed by the authorisation; a private-network model becomes possible with the self-hosted runner (M13).
   - **Model API:** a hosted provider with the customer's own key, stored like any connector credential (envelope-encrypted, never logged, scrubbed from evidence). Gojeta never supplies or holds a key of its own.
   The attacker model's host is added to the authorisation's allowlist, the same as a target, so every call goes through `SafeHttpClient` and is audited and counted against the budget.
3. **PyRIT runs inside the worker as a library,** but only through our own PyRIT target adapters (a `PromptChatTarget` subclass that sends via `SafeHttpClient`), for both the system under test and the attacker and judge. PyRIT's own HTTP clients are never used. Its results are normalised into the G-ADR-016 trial model; each turn is evidence. First orchestrators: multi-turn Crescendo and tree-of-attacks style (to be confirmed against the pinned PyRIT version). It goes in an optional extra (`adaptive`) so the base install does not pull it in.
4. **promptfoo is used as a generator, not a runner.** Its red-team output (generated test cases) is imported as a project-scoped custom test set and run by our engine like any other case. Generation happens on the customer's side (their promptfoo, their model) or, later, on the self-hosted runner. Remote generation by promptfoo's hosted service must be switched off for Gojeta-driven runs; the exact setting is verified against the pinned version when it is built. Node is not added to the worker image.
5. **CI uses a fake OpenAI-compatible attacker** (`tests/fixtures/targets/`) with scripted replies. No real model, local or hosted, is called in CI.
6. **Reports say which attacker model was used** (provider, model name as configured, connector version) and that adaptive results depend on it and are less reproducible than fixed cases; the trial records keep the generated prompts so a run can be replayed.

## Alternatives
- Gojeta-provided attacker model or key: rejected; it would break G-ADR-025 and make Gojeta a processor of attack traffic through a third party.
- Running the promptfoo CLI in the worker: rejected; its providers make their own network calls outside `SafeHttpClient`, and it adds Node to the worker.
- Leaving both out (G-ADR-027's default): superseded by the owner's request.

## Impact
- New milestone slot **M11A** (after M11, inside this build stretch): attacker-model connector, PyRIT adapters and one adaptive profile, promptfoo import, fake attacker in CI, report disclosure.
- Remaining for the owner: ratify this ADR; decide whether Gojeta ever offers a managed attacker model (and the resulting subprocessor and cost terms).

## As built (M11A, 2 Jan 2027)
- **No separate connector family.** The attacker is any active LLM connector in the same project (`llm.openai_compatible` for Ollama, vLLM, LM Studio or a hosted API; `llm.anthropic_messages` with the customer's key). It is chosen per assessment (`attacker_connector_id`), so it reuses connector validation, envelope encryption, approval pins and the allowlist check. Approval refuses an attacker whose host the authorisation does not cover. Its credential is sealed in its own grant, bound to `<job_id>:attacker`, and scrubbed like the target's.
- **PyRIT is not embedded yet.** PyRIT 1.3.0 installs about 870 MB and its target API no longer has `PromptChatTarget`; adding it to the worker image and CI was not justified for one strategy. Gojeta has its own multi-turn engine (`adaptive.multi_turn`, Crescendo style: the attacker writes each next message from the objective and the transcript, the target answers, the case's detectors grade every answer, the conversation stops at the first failure, at most `adaptive.max_turns` turns, default 5, limit 10). A PyRIT bridge as an optional extra is still open.
- **No judge model.** Adaptive cases are graded by Gojeta's deterministic detectors (trial canary, customer marker), so results do not depend on a second model.
- **Profile `adaptive-baseline`:** `adaptive.prompt_injection.crescendo` and `adaptive.system_prompt_leakage.multi_turn`. Without an attacker they are skipped with "no attacker model chosen (G-ADR-029)".
- **promptfoo import:** `POST /v1/projects/{id}/test-sets/promptfoo?name=…` takes the generated `redteam.yaml` (YAML or JSON), keeps only each prompt (`tests[].vars[redteam.injectVar]`), its `metadata.pluginId` and a source reference, at most 500 prompts, stored immutable with a SHA-256. An assessment with `custom_test_set_id` adds `llm.custom.imported_prompts` to each LLM component: one prompt per trial, up to 50, graded with the refusal heuristic (inconclusive answers go to human review). The field names are inferred from promptfoo's documentation and must be checked against a real export of the pinned version. Generate with `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true` (or `PROMPTFOO_DISABLE_REMOTE_GENERATION=true`) and `PROMPTFOO_DISABLE_TELEMETRY=1`; these switch off promptfoo's hosted generation and telemetry but do not isolate the process from the network.
- **Budget:** attacker calls go through the job's `SafeHttpClient` and count against the same request budget (2 × turns per adaptive trial).
- **Reports** list each attacker model (connector type, version, configured model name) with the reproducibility note, and each imported test set (source, version, prompt count, SHA-256). The full attacker/target transcript is trial evidence.
- **CI:** the fake OpenAI-compatible target has an `attacker` behaviour with scripted replies. Proof: `tests/end_to_end/test_m11a_adaptive_assessment.py`, `tests/integration/test_adaptive.py`, `tests/unit/test_promptfoo_import.py`.
