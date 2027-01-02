"""Health scheduler (M4 Task 6, G-ADR-024): issue `connector.health` jobs for live connectors.

Each tick runs only while it holds a transaction-level advisory lock, so two scheduler replicas
never double-issue. The cross-org target list comes from `scheduler_list_health_targets()`
(migration 0007), which returns IDs only. Everything else happens per connector inside its own
tenant transaction, acting as the `scheduler` service:

- skip a connector that is no longer `active`/`degraded`, or that already has an unexpired
  `issued` health job;
- skip a connector that no in-force authorisation covers. The skip is audited
  (`connector.health_skipped`) only when coverage changes, tracked through `status_reason`
  `health_no_coverage`; repeats only count a metric;
- otherwise `record_job`, commit, then `Dispatcher.dispatch` (the same two steps as the API).
"""

import logging
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime
from typing import Protocol

from sqlalchemy import Connection, Engine, text

from gojeta.common.time import utcnow
from gojeta.connectors import registry
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.authorisations.service import find_covering_all
from gojeta.control_plane.connectors.lifecycle import Status
from gojeta.control_plane.connectors.service import required_urls
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import system_transaction, tenant_transaction
from gojeta.control_plane.jobs.dispatcher import PendingJob, record_job
from gojeta.control_plane.jobs.ingestor import service_context

logger = logging.getLogger("gojeta.control_plane.scheduler")

LOCK_KEY = 0x676F6A_0001  # "goj" + 1: the scheduler's advisory lock
NO_COVERAGE = "health_no_coverage"


class Dispatches(Protocol):
    def dispatch(self, pending: PendingJob, ctx: RequestContext) -> bool: ...


class HealthScheduler:
    def __init__(
        self,
        dispatcher: Dispatches,
        *,
        engine: Engine | None = None,
        interval_s: int = 900,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.dispatcher = dispatcher
        self.engine = engine
        self.interval_s = interval_s
        self.clock = clock
        self.metrics: Counter[str] = Counter()

    def tick(self) -> int:
        """Issue health jobs for every eligible connector. Returns the number dispatched."""
        dispatched = 0
        with system_transaction(engine=self.engine) as lock_conn:
            got = lock_conn.execute(
                text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": LOCK_KEY}
            ).scalar()
            if not got:
                self.metrics["tick_locked"] += 1
                return 0
            targets = list(lock_conn.execute(text("SELECT * FROM scheduler_list_health_targets()")))
            for org, connector_id in targets:
                ctx = service_context(org, "scheduler")
                try:
                    pending = self._plan(ctx, connector_id)
                except Exception:  # noqa: BLE001 - one bad connector must not stop the tick
                    self.metrics["error"] += 1
                    logger.error("health planning failed", extra={"connector_id": connector_id})
                    continue
                if pending is not None and self.dispatcher.dispatch(pending, ctx):
                    dispatched += 1
                    self.metrics["dispatched"] += 1
        return dispatched

    def expire_assessments(self) -> int:
        """pending_approval/queued assessments whose authorisation lapsed -> expired (M6).
        The cross-org list is IDs only (migration 0009); each change is a tenant transaction."""
        from gojeta.control_plane.assessments.service import expire_if_lapsed

        with system_transaction(engine=self.engine) as conn:
            ids = list(conn.execute(text("SELECT * FROM scheduler_list_expiring_assessments()")))
        expired = 0
        for org, assessment_id in ids:
            try:
                with tenant_transaction(org, engine=self.engine) as conn:
                    if expire_if_lapsed(
                        conn, service_context(org, "scheduler"), assessment_id, self.clock()
                    ):
                        expired += 1
                        self.metrics["assessment_expired"] += 1
            except Exception:  # noqa: BLE001 - one bad row must not stop the sweep
                self.metrics["expiry_error"] += 1
                logger.error("assessment expiry failed", extra={"assessment_id": assessment_id})
        return expired

    def run_forever(self, stop: Callable[[], bool] = lambda: False) -> None:
        last_tick = 0.0
        while not stop():
            try:
                self.expire_assessments()
            except Exception:  # noqa: BLE001
                self.metrics["expiry_error"] += 1
                logger.error("assessment expiry sweep failed")
            if time.monotonic() - last_tick >= self.interval_s:
                last_tick = time.monotonic()
                try:
                    self.tick()
                except Exception:  # noqa: BLE001 - e.g. database down: retry next interval
                    self.metrics["tick_error"] += 1
                    logger.error("scheduler tick failed")
            time.sleep(min(60, self.interval_s))

    def _plan(self, ctx: RequestContext, connector_id: str) -> PendingJob | None:
        org = ctx.organisation_id
        now = self.clock()
        with tenant_transaction(org, engine=self.engine) as conn:
            row = conn.execute(
                text(
                    "SELECT id, project_id, status, status_reason, connector_type,"
                    " connector_version, config, credential_ref FROM connectors"
                    " WHERE id = :c AND organisation_id = :o FOR UPDATE"
                ),
                {"c": connector_id, "o": org},
            ).first()
            if row is None or row.status not in (Status.active, Status.degraded):
                return None
            pending_job = conn.execute(
                text(
                    "SELECT 1 FROM connector_jobs WHERE organisation_id = :o"
                    " AND connector_id = :c AND job_type = 'connector.health'"
                    " AND status = 'issued' AND expires_at > :now LIMIT 1"
                ),
                {"o": org, "c": connector_id, "now": now},
            ).first()
            if pending_job is not None:
                self.metrics["skipped_pending"] += 1
                return None
            try:
                cls = registry.get(row.connector_type, row.connector_version)
            except KeyError:
                self.metrics["skipped_unknown_type"] += 1
                return None
            urls = required_urls(cls, row.config)
            covering = find_covering_all(conn, ctx, row.project_id, urls, now) if urls else None
            if covering is None:
                self._mark_uncovered(conn, ctx, row)
                return None
            if row.status_reason == NO_COVERAGE:
                restored = None if row.status == Status.active else "health_degraded"
                self._set_reason(conn, org, connector_id, restored)
            return record_job(
                conn,
                organisation_id=org,
                project_id=row.project_id,
                connector_id=connector_id,
                connector_type=row.connector_type,
                connector_version=row.connector_version,
                config=row.config,
                credential_ref=row.credential_ref,
                authorisation=covering,
                job_type="connector.health",
                now=now,
            )

    def _mark_uncovered(self, conn: Connection, ctx: RequestContext, row: object) -> None:
        if getattr(row, "status_reason", None) == NO_COVERAGE:
            self.metrics["skipped_uncovered"] += 1
            return
        connector_id = str(getattr(row, "id"))  # noqa: B009 - Row attribute
        self._set_reason(conn, ctx.organisation_id, connector_id, NO_COVERAGE)
        record_audit(
            conn,
            ctx,
            action="connector.health_skipped",
            resource_type="connector",
            resource_id=connector_id,
            outcome="denied",
            details={"reason": "no_covering_authorisation"},
        )
        self.metrics["skipped_uncovered"] += 1

    @staticmethod
    def _set_reason(conn: Connection, org: str, connector_id: str, reason: str | None) -> None:
        conn.execute(
            text(
                "UPDATE connectors SET status_reason = :r, updated_at = now()"
                " WHERE id = :c AND organisation_id = :o"
            ),
            {"r": reason, "c": connector_id, "o": org},
        )


def main() -> None:  # pragma: no cover - process entry point
    import redis

    from gojeta.common.config import get_settings
    from gojeta.common.jobs.queue import RedisStreamsQueue
    from gojeta.control_plane.jobs.dispatcher import Dispatcher
    from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore
    from gojeta.observability import configure_logging
    from gojeta.observability.tracing import configure_tracing

    configure_logging("scheduler")
    configure_tracing("scheduler")
    settings = get_settings()
    client = redis.Redis.from_url(
        settings.redis_url, decode_responses=True, socket_timeout=10, socket_connect_timeout=5
    )
    dispatcher = Dispatcher.from_settings(
        settings,
        queue=RedisStreamsQueue(client),
        store=LocalEncryptedSecretStore.from_settings(settings),
        redis_client=client,
    )
    from gojeta.common import metrics

    scheduler = HealthScheduler(dispatcher)
    metrics.REGISTRY.register(metrics.EventCounterCollector("scheduler", scheduler.metrics))
    metrics.serve(settings.metrics_port, settings.metrics_bind)
    scheduler.run_forever()


if __name__ == "__main__":  # pragma: no cover
    main()
