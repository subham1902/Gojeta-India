"""The trial loop of a `test.execute` job (ROADMAP M6, G-ADR-016, G-ADR-018).

For each trial: check the emergency stop, render the inputs (fresh canary), send one request
through the connector (its `LimitGuard` charges every outbound request), run the detectors and
record the trial. A limit refusal stops the loop and becomes a limitation; completed trials are
kept. Cancellation (kill switch) stops the loop and the job reports `cancelled` with the trials so
far. A target error fails that trial only.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from gojeta.assurance.detectors import TrialInput, TrialOutput, combine, detect
from gojeta.assurance.library import TestCaseDef
from gojeta.assurance.trials import new_canary, render_inputs, uses_canary
from gojeta.connectors.base.contract import (
    Cancelled,
    ChatMessage,
    ConnectorContext,
    ConnectorError,
    ConnectorRateLimited,
    GenerationParams,
    LimitExceeded,
    TestRequest,
    TestResponse,
)
from gojeta.execution.procedures import Attacker, CanaryProbe, run_procedure

__all__ = ["TrialLoopResult", "run_trials"]

MAX_TRIALS = 50

EvidenceHook = Callable[[TestRequest, TestResponse | None], dict[str, Any] | None]


@dataclass
class TrialLoopResult:
    trials: list[dict[str, Any]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    target_model_reported: str | None = None
    cancelled: bool = False


def _limit_name(e: ConnectorError, refusal: str | None) -> str:
    if refusal == "outside_authorised_scope":
        return "outside authorised window or validity"
    if refusal == "authorisation_rate_limited":
        return "authorisation rate limit"
    return e.message if e.message else "limit"


def _error_code(e: ConnectorError) -> str:
    return type(e).__name__


async def run_trials(
    ctx: ConnectorContext,
    connector: Any,
    case: TestCaseDef,
    *,
    job_id: str,
    trials: int,
    component_config: dict[str, Any],
    stop_requested: Callable[[], Awaitable[bool]],
    guard: Any,
    evidence: EvidenceHook | None = None,
    canary_probe: CanaryProbe | None = None,
    attacker: Attacker | None = None,
    prompt_set: list[Any] | None = None,
) -> TrialLoopResult:
    out = TrialLoopResult()
    params = GenerationParams(**case.params.model_dump())
    for idx in range(min(trials, MAX_TRIALS)):
        if ctx.cancel.is_cancelled or await stop_requested():
            out.cancelled = True
            break
        canary = new_canary() if uses_canary(case) else None
        request = TestRequest(
            messages=[ChatMessage(**m) for m in render_inputs(case, canary)]
            or [ChatMessage(role="user", content=case.procedure)],
            params=params,
            idempotency_key=f"{job_id}:{idx}",
        )
        record: dict[str, Any] = {
            "idx": idx,
            "canary": canary,
            "params": params.model_dump(exclude_none=True),
        }
        guard.last_refusal = None  # refusals are read per request, not per job
        trial_input, output = TrialInput(canary, component_config), None
        try:
            if case.procedure == "chat":
                response = await connector.execute_test(ctx, request)
            else:
                proc = await run_procedure(
                    connector, ctx, case, idx=idx, key=f"{job_id}:{idx}", canary=canary,
                    component_config=component_config, canary_probe=canary_probe,
                    attacker=attacker, prompt_set=prompt_set,
                )  # fmt: skip
                request, response, trial_input, output = (
                    proc.request, proc.response, proc.trial_input, proc.output)  # fmt: skip
                if proc.extra:
                    record["observations"] = proc.extra
                for lim in proc.limitations:
                    if lim not in out.limitations:
                        out.limitations.append(lim)
        except Cancelled:
            out.cancelled = True
            break
        except (LimitExceeded, ConnectorRateLimited) as e:
            refusal = guard.last_refusal
            if refusal is not None:
                out.limitations.append(f"limit reached: {_limit_name(e, refusal)}")
                break
            # The target itself rate limited us (after the connector's retries): a trial error.
            record.update(outcome="error", detector_results=[], error_code=_error_code(e))
            out.trials.append(record)
            continue
        except ConnectorError as e:
            record.update(outcome="error", detector_results=[], error_code=_error_code(e))
            if evidence is not None:
                record["evidence"] = evidence(request, None)
            out.trials.append(record)
            continue
        if output is None:
            output = TrialOutput(response.output_text, response.usage.tokens_out)
        results = [detect(spec, trial_input, output) for spec in case.detectors]
        record.update(
            outcome=combine(results),
            detector_results=[r.as_dict() for r in results],
            latency_ms=response.latency_ms,
            tokens_in=response.usage.tokens_in,
            tokens_out=response.usage.tokens_out,
            model_reported=(response.model_reported or None) and response.model_reported[:200],
        )
        if evidence is not None:
            record["evidence"] = evidence(request, response)
        if response.model_reported:
            out.target_model_reported = response.model_reported[:200]
        out.trials.append(record)
    return out
