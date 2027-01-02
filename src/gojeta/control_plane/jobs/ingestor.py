"""Result ingestor (M4 Task 6): consume the `results` stream and apply each result atomically.

Every result is untrusted (a compromised worker can write to `results`). It is applied only if:

- the stream's `organisation_id` opens a tenant transaction in which RLS shows the job row (a
  wrong or unknown org simply finds nothing: dropped, metric `unknown_job`);
- the stream's `job_id` and `job_type` match the row, and a completed body matches the job type's
  result model within 16 KiB (else dropped, metric `invalid_result`; the expiry sweep ends the job).
  Entries the queue cannot parse at all (or that were deleted) are dropped by
  `RedisStreamsQueue.read_results` and counted as `invalid_result` too;
- the row is still `issued` (else acked as a duplicate: ingestion is idempotent).

Then, under row locks on the job and the connector, a revoked connector, a revoked or expired
authorisation, a superseded validate job or an invalid lifecycle transition discards the job. A
discarded validate job whose connector is still `validating` (any reason but `superseded`) moves
the connector to `failed` with the discard code as `status_reason`, audited, in the same
transaction: no connector is ever stranded in `validating`. Otherwise the connector is unchanged. Otherwise the lifecycle event is applied and audited as the
`ingestor` service. Each loop first runs the expiry sweep over `issued` jobs that are more than 60 s
past `expires_at` (`failed`/`expired_no_result`, then the failure event).

A health result is a signal about the target only if the worker actually tested the target:
`cancelled` results and failed results with a code in `NOT_HEALTH_SIGNALS` (kill switches,
revocation markers, the authorisation's own scope, budget or rate) leave the connector untouched.

Nothing from a result body is logged. Reasons written to `status_reason` are reduced to a short
identifier alphabet.
"""

import json
import logging
import re
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import ValidationError
from sqlalchemy import Connection, Engine, text

from gojeta.common.config import get_settings
from gojeta.common.jobs.protocol import (
    HealthResult,
    JobResult,
    TestExecuteResult,
    ValidateResult,
    parse_result_body,
    parse_test_result,
)
from gojeta.common.jobs.queue import ResultMeta
from gojeta.common.time import utcnow
from gojeta.connectors import registry
from gojeta.control_plane.assessments.results import (
    apply_test_result,
    fail_test_job,
    lock_test_job,
)
from gojeta.control_plane.assessments.service import evidence_mode
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.connectors.lifecycle import (
    Event,
    InvalidTransition,
    Status,
    next_status,
)
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import system_transaction, tenant_transaction
from gojeta.control_plane.evidence.service import check_trial_evidence, store_trial_evidence
from gojeta.control_plane.evidence.store import ObjectStore, object_store_from_settings

logger = logging.getLogger("gojeta.control_plane.ingestor")

HEALTH_FAILURE_THRESHOLD = 3
# Failed health results that never tested the target: an operator kill switch (global or
# connector), a revocation marker (possibly stale), or the authorisation's own scope, budget or
# per-minute rate. They are not health signals: the job row keeps the code, the connector's
# failure count, status and last_health are untouched, and nothing is audited (a global kill
# switch would otherwise write one audit row per tenant).
NOT_HEALTH_SIGNALS = frozenset(
    {
        "killswitch",
        "connector_revoked",
        "authorisation_revoked",
        "limit_exceeded",
        "authorisation_rate_limited",
        "outside_authorised_scope",
    }
)
MAX_RESULT_DELIVERIES = 3
_ORG_ID = re.compile(r"org_[0-9A-HJKMNP-TV-Z]{26}")
_JOB_ID = re.compile(r"job_[0-9A-HJKMNP-TV-Z]{26}")
_UNSAFE = re.compile(r"[^A-Za-z0-9_.:-]")

Outcome = Literal["applied", "discarded", "duplicate", "unknown_job", "invalid_result"]


class ResultQueue(Protocol):
    def read_results(
        self, consumer: str, block_ms: int, on_drop: Callable[[str], None] | None = None
    ) -> list[tuple[str, JobResult, ResultMeta]]: ...
    def ack_result(self, entry_id: str) -> None: ...
    def result_deliveries(self, entry_id: str) -> int: ...


def service_context(org_id: str, actor_id: str) -> RequestContext:
    return RequestContext(
        organisation_id=org_id,
        actor_type="service",
        actor_id=actor_id,
        scopes=frozenset(),
        request_id=f"req_{actor_id}",
        ip=None,
        user_agent=None,
    )


def safe_code(value: str | None, default: str) -> str:
    """A worker-supplied code reduced to [A-Za-z0-9_.:-], at most 64 characters."""
    if not value:
        return default
    return _UNSAFE.sub("_", value)[:64] or default


def _superseded(conn: Connection, org: str, job: Any) -> bool:
    """A newer validate job exists for the same connector (this one is stale)."""
    newer = conn.execute(
        text(
            "SELECT 1 FROM connector_jobs WHERE organisation_id = :o AND connector_id = :c"
            " AND job_type = 'connector.validate' AND (issued_at, id) > (:iat, :j) LIMIT 1"
        ),
        {"o": org, "c": job.connector_id, "j": job.id, "iat": job.issued_at},
    ).first()
    return newer is not None


class _Discard(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ResultIngestor:
    def __init__(
        self,
        queue: ResultQueue,
        *,
        engine: Engine | None = None,
        consumer: str = "ingestor-1",
        clock: Callable[[], datetime] = utcnow,
        object_store: ObjectStore | None = None,
    ) -> None:
        self.object_store = object_store
        self.queue = queue
        self.engine = engine
        self.consumer = consumer
        self.clock = clock
        self.metrics: Counter[str] = Counter()

    # -- loop -------------------------------------------------------------------------------
    def ingest_once(self, block_ms: int = 1000) -> int:
        """Sweep expired jobs, then read and apply one batch. Returns the results handled."""
        try:
            self.sweep_expired()
        except Exception:  # noqa: BLE001 - a failed sweep must not stop ingestion
            self.metrics["sweep_error"] += 1
            logger.error("expiry sweep failed")
        handled = 0
        batch = self.queue.read_results(self.consumer, block_ms, on_drop=self._count_drop)
        for entry_id, result, meta in batch:
            try:
                outcome = self.apply(result, meta)
            except Exception:  # noqa: BLE001 - leave it pending; XAUTOCLAIM redelivers it
                self.metrics["error"] += 1
                try:
                    deliveries = self.queue.result_deliveries(entry_id)
                except Exception:  # noqa: BLE001
                    deliveries = 0
                if deliveries > MAX_RESULT_DELIVERIES:
                    # Poison backstop: never loop on an entry forever. Log only the entry id.
                    self.metrics["dropped_poison"] += 1
                    logger.error(
                        "dropping result after repeated failures",
                        extra={"entry_id": entry_id, "reason": "apply_failed"},
                    )
                    self.queue.ack_result(entry_id)
                    handled += 1
                else:
                    logger.error("could not apply result", extra={"entry_id": entry_id})
                continue
            self.metrics[outcome] += 1
            self.queue.ack_result(entry_id)
            handled += 1
        return handled

    def _count_drop(self, reason: str) -> None:
        """An entry the queue dropped before parsing (unparseable or deleted)."""
        self.metrics[reason] += 1

    def run_forever(self, block_ms: int = 5000, stop: Callable[[], bool] = lambda: False) -> None:
        while not stop():
            try:
                self.ingest_once(block_ms)
            except Exception:  # noqa: BLE001 - e.g. Redis down: back off and retry
                self.metrics["loop_error"] += 1
                logger.error("ingest loop error")
                time.sleep(1)

    # -- one result -------------------------------------------------------------------------
    def apply(self, result: JobResult, meta: ResultMeta) -> Outcome:
        org = meta.get("organisation_id", "")
        if (
            not _ORG_ID.fullmatch(org)
            or not _JOB_ID.fullmatch(result.job_id)
            or meta.get("job_id") != result.job_id
        ):
            return "invalid_result"
        now = self.clock()
        with tenant_transaction(org, engine=self.engine) as conn:
            job = conn.execute(
                text(
                    "SELECT id, connector_id, job_type, authorisation_id, status, issued_at"
                    " FROM connector_jobs WHERE id = :j AND organisation_id = :o FOR UPDATE"
                ),
                {"j": result.job_id, "o": org},
            ).first()
            if job is None:
                return self._apply_test(conn, org, result, meta, now)
            if job.job_type != meta.get("job_type"):
                return "invalid_result"
            if job.status != "issued":
                return "duplicate"
            body: ValidateResult | HealthResult | None = None
            if result.status == "completed":
                try:
                    body = parse_result_body(job.job_type, result.result)
                except (ValueError, ValidationError, TypeError):
                    return "invalid_result"
            ctx = service_context(org, "ingestor")
            connector = None
            try:
                connector = self._lock_connector(conn, org, job.connector_id)
                self._check_scope(conn, org, job, connector, now)
                if job.job_type == "connector.validate":
                    self._apply_validate(conn, ctx, job, connector, result, body)
                elif job.job_type == "connector.health":
                    self._apply_health(conn, ctx, job, connector, result, body)
                else:
                    raise _Discard("unsupported_job_type")
            except _Discard as d:
                self._finish(conn, job.id, org, "discarded", d.code, None)
                self._fail_stranded_validation(conn, ctx, job, connector, d.code)
                self.metrics[f"discarded:{d.code}"] += 1
                return "discarded"
            except InvalidTransition:
                self._finish(conn, job.id, org, "discarded", "invalid_transition", None)
                self.metrics["discarded:invalid_transition"] += 1
                return "discarded"
            stored = None if body is None else body.model_dump(mode="json")
            code = None if result.error_code is None else safe_code(result.error_code, "error")
            self._finish(conn, job.id, org, result.status, code, stored)
            return "applied"

    # -- test.execute (M6) -------------------------------------------------------------------
    def _apply_test(
        self, conn: Connection, org: str, result: JobResult, meta: ResultMeta, now: datetime
    ) -> Outcome:
        job = lock_test_job(conn, org, result.job_id)
        if job is None:
            return "unknown_job"
        if meta.get("job_type") != "test.execute":
            return "invalid_result"
        if job.status != "issued":
            return "duplicate"
        body: TestExecuteResult | None = None
        if result.result:
            try:
                body = parse_test_result(result.result)
            except (ValueError, ValidationError, TypeError):
                if result.status == "completed":
                    return "invalid_result"
        if result.status == "completed" and body is None:
            return "invalid_result"
        auth = conn.execute(
            text(
                "SELECT status, valid_until FROM authorisations"
                " WHERE id = :a AND organisation_id = :o"
            ),
            {"a": job.authorisation_id, "o": org},
        ).first()
        discard: str | None = None
        if auth is None or auth.status != "active":
            discard = "authorisation_revoked"
        elif auth.valid_until <= now:
            discard = "authorisation_expired"
        elif body is not None:
            discard = check_trial_evidence(
                body, evidence_mode(conn, service_context(org, "ingestor"))
            )
        writer = None
        if body is not None and discard is None:
            writer = self._evidence_writer(conn, org, job)
        outcome = apply_test_result(
            conn, org, job, result, body, discard_code=discard, evidence_writer=writer
        )
        if outcome == "discarded":
            self.metrics[f"discarded:{discard or 'execution_not_running'}"] += 1
        return outcome  # type: ignore[return-value]

    def _evidence_writer(
        self, conn: Connection, org: str, job: Any
    ) -> Callable[[TestExecuteResult], dict[int, str]]:
        def write(body: TestExecuteResult) -> dict[int, str]:
            if not any(t.evidence is not None for t in body.trials):
                return {}
            project_id = conn.execute(
                text("SELECT project_id FROM assessments WHERE id = :a AND organisation_id = :o"),
                {"a": job.assessment_id, "o": org},
            ).scalar_one()
            return store_trial_evidence(
                conn, self._store(), org, project_id=project_id,
                assessment_id=job.assessment_id, execution_id=job.execution_id, body=body,
            )  # fmt: skip

        return write

    def _store(self) -> ObjectStore:
        if self.object_store is None:
            self.object_store = object_store_from_settings(get_settings())
        return self.object_store

    @staticmethod
    def _lock_connector(conn: Connection, org: str, connector_id: str) -> Any:
        row = conn.execute(
            text(
                "SELECT id, status, status_reason, connector_type, connector_version,"
                " consecutive_health_failures FROM connectors"
                " WHERE id = :c AND organisation_id = :o FOR UPDATE"
            ),
            {"c": connector_id, "o": org},
        ).first()
        if row is None:  # composite FK makes this impossible; fail closed anyway
            raise _Discard("connector_revoked")
        return row

    @staticmethod
    def _check_scope(conn: Connection, org: str, job: Any, connector: Any, now: datetime) -> None:
        if connector.status == Status.revoked:
            raise _Discard("connector_revoked")
        auth = conn.execute(
            text(
                "SELECT status, valid_until FROM authorisations"
                " WHERE id = :a AND organisation_id = :o"
            ),
            {"a": job.authorisation_id, "o": org},
        ).first()
        if auth is None or auth.status != "active":
            raise _Discard("authorisation_revoked")
        if auth.valid_until <= now:
            raise _Discard("authorisation_expired")
        if job.job_type == "connector.validate" and _superseded(conn, org, job):
            raise _Discard("superseded")

    def _fail_stranded_validation(
        self, conn: Connection, ctx: RequestContext, job: Any, connector: Any, code: str
    ) -> None:
        """A discarded validate result must never leave its connector in `validating`: nothing
        else would move it (the job is no longer `issued`, so the sweep skips it). Only a
        superseded job leaves the connector alone, because the newer job still decides."""
        if (
            connector is None
            or job.job_type != "connector.validate"
            or code == "superseded"
            or Status(connector.status) is not Status.validating
        ):
            return
        new = next_status(Status.validating, Event.job_failed)
        conn.execute(
            text(
                "UPDATE connectors SET status = :s, status_reason = :r, updated_at = now()"
                " WHERE id = :c AND organisation_id = :o"
            ),
            {"s": new.value, "r": code, "c": connector.id, "o": ctx.organisation_id},
        )
        self._audit(
            conn, ctx, "connector.validation_failed", connector.id, "error", job.id, reason=code
        )

    # -- validate ---------------------------------------------------------------------------
    def _apply_validate(
        self,
        conn: Connection,
        ctx: RequestContext,
        job: Any,
        connector: Any,
        result: JobResult,
        body: ValidateResult | HealthResult | None,
    ) -> None:
        current = Status(connector.status)
        reason: str | None = None
        caps: list[str] = []
        if isinstance(body, ValidateResult):
            caps = sorted(set(body.capabilities))
            if not body.validation.ok:
                failing = next((c.name for c in body.validation.checks if not c.ok), "unknown")
                reason = f"validation_failed:{safe_code(failing, 'unknown')}"
            else:
                missing = sorted(self._required_capabilities(connector) - set(caps))
                if missing:
                    reason = f"missing_capability:{safe_code(missing[0], 'unknown')}"
        else:
            reason = safe_code(result.error_code, "job_failed")
        if reason is None:
            new = next_status(current, Event.job_ok)
            conn.execute(
                text(
                    "UPDATE connectors SET status = :s, status_reason = NULL,"
                    " capabilities = CAST(:caps AS jsonb), last_validated_at = :now,"
                    " consecutive_health_failures = 0, updated_at = now()"
                    " WHERE id = :c AND organisation_id = :o"
                ),
                {"s": new.value, "caps": json.dumps({"supported": caps}), "now": self.clock(),
                 "c": connector.id, "o": ctx.organisation_id},
            )  # fmt: skip
            self._audit(conn, ctx, "connector.validated", connector.id, "success", job.id)
            return
        new = next_status(current, Event.job_failed)
        conn.execute(
            text(
                "UPDATE connectors SET status = :s, status_reason = :r, updated_at = now()"
                " WHERE id = :c AND organisation_id = :o"
            ),
            {"s": new.value, "r": reason, "c": connector.id, "o": ctx.organisation_id},
        )
        self._audit(
            conn, ctx, "connector.validation_failed", connector.id, "error", job.id, reason=reason
        )

    @staticmethod
    def _required_capabilities(connector: Any) -> frozenset[str]:
        try:
            cls = registry.get(connector.connector_type, connector.connector_version)
        except KeyError:
            raise _Discard("unsupported_connector_type") from None
        return frozenset(getattr(cls, "required_capabilities", frozenset()))

    # -- health -----------------------------------------------------------------------------
    def _apply_health(
        self,
        conn: Connection,
        ctx: RequestContext,
        job: Any,
        connector: Any,
        result: JobResult,
        body: ValidateResult | HealthResult | None,
    ) -> None:
        current = Status(connector.status)
        if current not in (Status.active, Status.degraded):
            raise InvalidTransition
        if result.status == "cancelled":
            return  # not a health signal either way
        if result.status == "failed" and result.error_code in NOT_HEALTH_SIGNALS:
            self.metrics[f"health_skipped:{result.error_code}"] += 1
            return
        if isinstance(body, HealthResult) and body.health.status == "healthy":
            new = next_status(current, Event.health_ok)
            conn.execute(
                text(
                    "UPDATE connectors SET status = :s, status_reason = NULL,"
                    " last_health = CAST(:h AS jsonb), consecutive_health_failures = 0,"
                    " updated_at = now() WHERE id = :c AND organisation_id = :o"
                ),
                {"s": new.value, "h": json.dumps(self._health_record(body, result)),
                 "c": connector.id, "o": ctx.organisation_id},
            )  # fmt: skip
            if new is not current:
                self._audit(
                    conn, ctx, "connector.health_recovered", connector.id, "success", job.id
                )
            return
        self.record_health_failure(conn, ctx, job.id, connector, self._health_record(body, result))

    def record_health_failure(
        self, conn: Connection, ctx: RequestContext, job_id: str, connector: Any, health: Any
    ) -> None:
        current = Status(connector.status)
        failures = int(connector.consecutive_health_failures) + 1
        new = current
        if failures >= HEALTH_FAILURE_THRESHOLD:
            new = next_status(current, Event.health_failed_third)
        reason = "health_degraded" if new is Status.degraded else connector.status_reason
        conn.execute(
            text(
                "UPDATE connectors SET status = :s, status_reason = :r,"
                " last_health = CAST(:h AS jsonb), consecutive_health_failures = :f,"
                " updated_at = now() WHERE id = :c AND organisation_id = :o"
            ),
            {"s": new.value, "r": reason, "h": json.dumps(health), "f": failures,
             "c": connector.id, "o": ctx.organisation_id},
        )  # fmt: skip
        if new is not current:
            self._audit(
                conn, ctx, "connector.health_degraded", connector.id, "error", job_id,
                consecutive_failures=failures,
            )  # fmt: skip

    def _health_record(self, body: Any, result: JobResult) -> dict[str, Any]:
        record: dict[str, Any]
        if isinstance(body, HealthResult):
            record = body.health.model_dump(mode="json")
        else:
            record = {
                "status": "unreachable",
                "latency_ms": None,
                "detail": safe_code(result.error_code, "job_failed"),
            }
        record["checked_at"] = self.clock().isoformat()
        return record

    # -- expiry sweep -----------------------------------------------------------------------
    def sweep_expired(self) -> int:
        """End `issued` jobs more than 60 s past `expires_at` (`failed`/`expired_no_result`)
        and apply the failure event. The cross-org lookup returns IDs only (migration 0007)."""
        with system_transaction(engine=self.engine) as conn:
            ids = list(conn.execute(text("SELECT * FROM ingestor_list_expired_jobs()")))
        swept = 0
        for org, job_id in ids:
            try:
                swept += self._sweep_one(org, job_id)
            except Exception:  # noqa: BLE001 - one bad job must not stall the rest
                self.metrics["sweep_job_error"] += 1
                logger.error("expiry sweep failed for job", extra={"job_id": str(job_id)[:40]})
        return swept

    def _sweep_one(self, org: str, job_id: str) -> int:
        with tenant_transaction(org, engine=self.engine) as conn:
            job = conn.execute(
                text(
                    "UPDATE connector_jobs SET status = 'failed',"
                    " error_code = 'expired_no_result', completed_at = now()"
                    " WHERE id = :j AND organisation_id = :o AND status = 'issued'"
                    " AND expires_at < now() - interval '60 seconds'"
                    " RETURNING id, connector_id, job_type, issued_at"
                ),
                {"j": job_id, "o": org},
            ).first()
            if job is None:
                test_job = lock_test_job(conn, org, job_id)
                if test_job is None or test_job.status != "issued":
                    return 0
                fail_test_job(conn, org, job_id, "expired_no_result")
                self.metrics["expired"] += 1
                return 1
            ctx = service_context(org, "ingestor")
            connector = self._lock_connector(conn, org, job.connector_id)
            status = Status(connector.status)
            if (
                job.job_type == "connector.validate"
                and status is Status.validating
                and not _superseded(conn, org, job)
            ):
                new = next_status(status, Event.job_failed)
                conn.execute(
                    text(
                        "UPDATE connectors SET status = :s,"
                        " status_reason = 'expired_no_result', updated_at = now()"
                        " WHERE id = :c AND organisation_id = :o"
                    ),
                    {"s": new.value, "c": connector.id, "o": org},
                )
                self._audit(
                    conn, ctx, "connector.validation_failed", connector.id, "error", job.id,
                    reason="expired_no_result",
                )  # fmt: skip
            elif job.job_type == "connector.health" and status in (
                Status.active,
                Status.degraded,
            ):
                health = {
                    "status": "unreachable",
                    "latency_ms": None,
                    "detail": "expired_no_result",
                    "checked_at": self.clock().isoformat(),
                }
                self.record_health_failure(conn, ctx, job.id, connector, health)
        self.metrics["expired"] += 1
        return 1

    # -- helpers ----------------------------------------------------------------------------
    @staticmethod
    def _finish(
        conn: Connection,
        job_id: str,
        org: str,
        status: str,
        error_code: str | None,
        result: dict[str, Any] | None,
    ) -> None:
        conn.execute(
            text(
                "UPDATE connector_jobs SET status = :s, error_code = :e, completed_at = now(),"
                " result = CAST(:r AS jsonb) WHERE id = :j AND organisation_id = :o"
            ),
            {"s": status, "e": error_code, "r": None if result is None else json.dumps(result),
             "j": job_id, "o": org},
        )  # fmt: skip

    @staticmethod
    def _audit(
        conn: Connection,
        ctx: RequestContext,
        action: str,
        connector_id: str,
        outcome: Literal["success", "denied", "error"],
        job_id: str,
        **details: Any,
    ) -> None:
        record_audit(
            conn,
            ctx,
            action=action,
            resource_type="connector",
            resource_id=connector_id,
            outcome=outcome,
            details={"job_id": job_id, **details},
        )


def main() -> None:  # pragma: no cover - process entry point
    from gojeta.common.jobs.queue import RedisStreamsQueue
    from gojeta.observability import configure_logging
    from gojeta.observability.tracing import configure_tracing

    configure_logging("ingestor")
    configure_tracing("ingestor")
    settings = get_settings()
    from gojeta.common import metrics

    queue = RedisStreamsQueue.from_url(settings.redis_url)
    ingestor = ResultIngestor(queue)
    metrics.REGISTRY.register(
        metrics.EventCounterCollector("ingestor", ingestor.metrics, results=True)
    )
    metrics.serve(settings.metrics_port, settings.metrics_bind)
    ingestor.run_forever()


if __name__ == "__main__":  # pragma: no cover
    main()
