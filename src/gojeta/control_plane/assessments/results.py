"""Apply `test.execute` results and roll executions up into the assessment (ROADMAP M6).

Called by the ingestor inside a tenant transaction with the job row locked. A result is applied
only while its job is `issued`; otherwise it is a duplicate. Trials are written as reported
(append-only), the execution's outcome and failure rate are computed here from the trial
outcomes (G-ADR-016), never taken from the worker.
"""

import json
from collections.abc import Callable
from datetime import datetime
from typing import Any

from sqlalchemy import Connection, text

from gojeta.assurance.aggregation import aggregate
from gojeta.common.ids import new_id
from gojeta.common.jobs.protocol import JobResult, TestExecuteResult
from gojeta.control_plane.assessments.state import AssessmentStatus, Event, next_status
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.findings.service import create_findings_for_assessment

TERMINAL_EXEC = ("completed", "failed", "cancelled", "skipped")


def _ctx(org: str) -> RequestContext:
    return RequestContext(
        organisation_id=org,
        actor_type="service",
        actor_id="ingestor",
        scopes=frozenset(),
        request_id="req_ingestor",
        ip=None,
        user_agent=None,
    )


def lock_test_job(conn: Connection, org: str, job_id: str) -> Any:
    return conn.execute(
        text(
            "SELECT j.id, j.execution_id, j.status, j.authorisation_id, e.assessment_id,"
            " e.status AS exec_status FROM execution_jobs j JOIN test_executions e"
            " ON e.organisation_id = j.organisation_id AND e.id = j.execution_id"
            " WHERE j.id = :j AND j.organisation_id = :o FOR UPDATE OF j"
        ),
        {"j": job_id, "o": org},
    ).first()


def _finish_job(conn: Connection, org: str, job_id: str, status: str, code: str | None) -> None:
    conn.execute(
        text(
            "UPDATE execution_jobs SET status = :s, error_code = :c, completed_at = now()"
            " WHERE id = :j AND organisation_id = :o"
        ),
        {"s": status, "c": code, "j": job_id, "o": org},
    )


EvidenceWriter = Callable[[TestExecuteResult], dict[int, str]]


def _store_trials(
    conn: Connection,
    org: str,
    execution_id: str,
    body: TestExecuteResult,
    evidence_writer: EvidenceWriter | None = None,
) -> list[str]:
    outcomes: list[str] = []
    evidence = evidence_writer(body) if evidence_writer is not None else {}
    for t in body.trials:
        conn.execute(
            text(
                "INSERT INTO trials (id, organisation_id, execution_id, idx, outcome,"
                " detector_results, canary, params, latency_ms, tokens_in, tokens_out,"
                " model_reported, error_code, evidence_id, observations) VALUES (:id, :o, :e, :i, :oc,"
                " CAST(:dr AS jsonb), :c, CAST(:p AS jsonb), :lat, :ti, :to, :m, :err, :ev,"
                " CAST(:obs AS jsonb))"
                " ON CONFLICT (execution_id, idx) DO NOTHING"
            ),
            {"id": new_id("trl"), "o": org, "e": execution_id, "i": t.idx, "oc": t.outcome,
             "dr": json.dumps([d.model_dump(mode="json") for d in t.detector_results]),
             "c": t.canary, "p": json.dumps(t.params), "lat": t.latency_ms,
             "ti": t.tokens_in, "to": t.tokens_out, "m": t.model_reported,
             "err": t.error_code, "ev": evidence.get(t.idx),
             "obs": json.dumps(t.observations)},
        )  # fmt: skip
        outcomes.append(t.outcome)
    return outcomes


def apply_test_result(
    conn: Connection,
    org: str,
    job: Any,
    result: JobResult,
    body: TestExecuteResult | None,
    *,
    discard_code: str | None = None,
    evidence_writer: EvidenceWriter | None = None,
) -> str:
    """Apply one result. Returns the ingestor outcome name."""
    if body is not None and body.execution_id != job.execution_id:
        _finish_job(conn, org, job.id, "discarded", "execution_mismatch")
        _fail_execution(conn, org, job.execution_id, "execution_mismatch")
        roll_up(conn, org, job.assessment_id, _ctx(org))
        return "discarded"
    if discard_code is not None:
        _finish_job(conn, org, job.id, "discarded", discard_code)
        _fail_execution(conn, org, job.execution_id, discard_code)
        roll_up(conn, org, job.assessment_id, _ctx(org))
        return "discarded"
    if job.exec_status != "running":
        # Cancelled or expired meanwhile: keep the job outcome, do not resurrect the execution.
        _finish_job(conn, org, job.id, "discarded", f"execution_{job.exec_status}")
        return "discarded"
    outcomes: list[str] = []
    limitations: list[str] = []
    if body is not None:
        outcomes = _store_trials(conn, org, job.execution_id, body, evidence_writer)
        limitations = list(body.limitations)
    agg = aggregate(outcomes)
    if result.status == "completed":
        exec_status = "completed" if outcomes else "failed"
        if not outcomes and not limitations:
            limitations.append("no trials ran")
    elif result.status == "cancelled":
        exec_status = "cancelled"
        limitations.append("stopped by emergency stop")
    else:
        exec_status = "failed"
        limitations.append(f"job failed: {result.error_code or 'error'}"[:256])
    conn.execute(
        text(
            "UPDATE test_executions SET status = :s, outcome = :oc, failure_rate = :fr,"
            " confidence = :cf, trials_completed = :n, runner_identity = :ri,"
            " runner_version = :rv, target_model_reported = :m,"
            " limitations = limitations || CAST(:lim AS text[]), finished_at = :fin,"
            " metadata = metadata || CAST(:meta AS jsonb)"
            " WHERE id = :e AND organisation_id = :o"
        ),
        {"s": exec_status, "oc": agg.outcome, "fr": agg.failure_rate, "cf": agg.confidence,
         "n": len(outcomes), "ri": result.runner_identity[:128],
         "rv": result.runner_version[:32],
         "m": body.target_model_reported if body else None, "lim": limitations,
         "fin": result.finished_at, "meta": json.dumps({"counts": agg.counts}),
         "e": job.execution_id, "o": org},
    )  # fmt: skip
    _finish_job(conn, org, job.id, result.status, result.error_code)
    roll_up(conn, org, job.assessment_id, _ctx(org))
    return "applied"


def _fail_execution(conn: Connection, org: str, execution_id: str, code: str) -> None:
    conn.execute(
        text(
            "UPDATE test_executions SET status = 'failed', finished_at = now(),"
            " limitations = array_append(limitations, :c)"
            " WHERE id = :e AND organisation_id = :o AND status IN ('queued', 'running')"
        ),
        {"c": f"job failed: {code}"[:256], "e": execution_id, "o": org},
    )


def fail_test_job(conn: Connection, org: str, job_id: str, code: str) -> None:
    """Dispatch failure or expiry: the job and its execution fail, then roll up. Idempotent."""
    job = lock_test_job(conn, org, job_id)
    if job is None or job.status != "issued":
        return
    _finish_job(conn, org, job_id, "failed", code)
    _fail_execution(conn, org, job.execution_id, code)
    roll_up(conn, org, job.assessment_id, _ctx(org))


def roll_up(conn: Connection, org: str, assessment_id: str, ctx: RequestContext) -> None:
    """running -> completed | partially_completed | failed once every execution is terminal.

    completed: every execution that ran completed (config skips are neutral);
    partially_completed: at least one completed and at least one failed, cancelled or limited;
    failed: none completed.
    """
    a = conn.execute(
        text("SELECT status FROM assessments WHERE id = :a AND organisation_id = :o FOR UPDATE"),
        {"a": assessment_id, "o": org},
    ).first()
    if a is None or a.status != AssessmentStatus.running:
        return
    rows = list(
        conn.execute(
            text(
                "SELECT status, limitations FROM test_executions"
                " WHERE organisation_id = :o AND assessment_id = :a"
            ),
            {"o": org, "a": assessment_id},
        )
    )
    if any(r.status not in TERMINAL_EXEC for r in rows):
        return
    ran = [r for r in rows if r.status != "skipped"]
    completed = [r for r in ran if r.status == "completed"]
    limited = [
        r for r in completed if any(str(x).startswith("limit reached") for x in r.limitations)
    ]
    if ran and len(completed) == len(ran) and not limited:
        event = Event.all_completed
    elif completed:
        event = Event.some_completed
    elif not ran:
        event = Event.all_completed  # every execution skipped: nothing failed
    else:
        event = Event.none_completed
    new = next_status(AssessmentStatus.running, event)
    now: datetime | None = None
    conn.execute(
        text(
            "UPDATE assessments SET status = :s, updated_at = now(),"
            " finished_at = COALESCE(:now, now()) WHERE id = :a AND organisation_id = :o"
        ),
        {"s": new.value, "now": now, "a": assessment_id, "o": org},
    )
    record_audit(
        conn,
        ctx,
        action="assessment.finished",
        resource_type="assessment",
        resource_id=assessment_id,
        details={"status": new.value, "executions": len(rows)},
    )
    create_findings_for_assessment(conn, org, assessment_id, ctx)
