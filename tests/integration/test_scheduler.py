"""Health scheduler (M4 Task 6): eligibility, coverage, single-flight, IDs-only lookups."""

import pytest
from lifecycle_factory import World, activate, setup_connector
from sqlalchemy import text
from worker_factory import run_once

from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import app_engine, system_transaction, tenant_transaction
from gojeta.control_plane.jobs.dispatcher import Dispatcher, PendingJob
from gojeta.control_plane.scheduler import LOCK_KEY, NO_COVERAGE, HealthScheduler


class Recording:
    """Wraps the real dispatcher; records what it was asked to dispatch."""

    def __init__(self, inner: Dispatcher) -> None:
        self.inner = inner
        self.sent: list[PendingJob] = []

    def dispatch(self, pending: PendingJob, ctx: RequestContext) -> bool:
        assert ctx.actor_type == "service" and ctx.actor_id == "scheduler"
        assert ctx.organisation_id == pending.organisation_id
        self.sent.append(pending)
        return self.inner.dispatch(pending, ctx)

    def for_org(self, org: str) -> list[str]:
        return [p.connector_id for p in self.sent if p.organisation_id == org]


def make_scheduler(w: World) -> tuple[HealthScheduler, Recording]:
    rec = Recording(w.dispatcher)
    return HealthScheduler(rec), rec


def test_scheduler_enqueues_only_covered_active_connectors(world: World) -> None:
    active, _ = setup_connector(world)
    activate(world, active)
    draft, _ = setup_connector(world)
    uncovered, aid = setup_connector(world)
    activate(world, uncovered)
    r = world.post(f"/v1/authorisations/{aid}/revoke", json={"reason": "ended"})
    assert r.status_code == 200, r.text
    sched, rec = make_scheduler(world)
    sched.tick()
    assert rec.for_org(world.org.org_id) == [active]
    jobs = world.jobs(active)
    assert [j.job_type for j in jobs] == ["connector.validate", "connector.health"]
    assert world.jobs(draft) == []
    assert world.get(uncovered)["status_reason"] == NO_COVERAGE
    # The issued health job runs through the worker and the ingestor. The shared test
    # database holds other tests' connectors too, so drain every job and result.
    while run_once(world.env) is not None:
        pass
    while world.ingestor.ingest_once(10):
        pass
    c = world.get(active)
    assert c["last_health"]["status"] == "healthy"
    assert world.jobs(active)[-1].status == "completed"


def test_uncovered_skip_is_audited_once(world: World) -> None:
    cid, aid = setup_connector(world)
    activate(world, cid)
    world.post(f"/v1/authorisations/{aid}/revoke", json={"reason": "ended"})
    sched, _ = make_scheduler(world)
    sched.tick()
    sched.tick()
    rows = world.sql(
        "SELECT actor_type, actor_id FROM audit_events"
        " WHERE resource_id = :c AND action = 'connector.health_skipped'",
        c=cid,
    )
    assert [tuple(r) for r in rows] == [("service", "scheduler")]
    assert sched.metrics["skipped_uncovered"] >= 2


def test_scheduler_skips_connector_with_pending_health_job(world: World) -> None:
    cid, _ = setup_connector(world)
    activate(world, cid)
    sched, rec = make_scheduler(world)
    sched.tick()
    sched.tick()
    assert rec.for_org(world.org.org_id) == [cid]
    health = [j for j in world.jobs(cid) if j.job_type == "connector.health"]
    assert len(health) == 1
    assert sched.metrics["skipped_pending"] >= 1


def test_tick_is_single_flight(world: World) -> None:
    cid, _ = setup_connector(world)
    activate(world, cid)
    sched, rec = make_scheduler(world)
    with app_engine().begin() as other:
        assert other.execute(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": LOCK_KEY}).scalar()
        assert sched.tick() == 0
    assert rec.sent == []
    assert sched.metrics["tick_locked"] == 1


def test_scheduler_lookup_function_exposes_only_ids(world: World) -> None:
    cid, _ = setup_connector(world)
    activate(world, cid)
    with system_transaction() as conn:
        res = conn.execute(text("SELECT * FROM scheduler_list_health_targets()"))
        assert list(res.keys()) == ["organisation_id", "connector_id"]
        assert (world.org.org_id, cid) in [tuple(r) for r in res]
        res = conn.execute(text("SELECT * FROM ingestor_list_expired_jobs()"))
        assert list(res.keys()) == ["organisation_id", "job_id"]
        # The app role still sees nothing directly without an org context.
        assert conn.execute(text("SELECT count(*) FROM connectors")).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM connector_jobs")).scalar() == 0
        rows = conn.execute(
            text(
                "SELECT p.proname, p.prosecdef, p.proconfig, r.rolname,"
                " has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec"
                " FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner"
                " WHERE p.proname IN ('scheduler_list_health_targets', 'ingestor_list_expired_jobs')"
            )
        ).all()
    assert len(rows) == 2
    for row in rows:
        assert row.prosecdef is True
        assert row.proconfig == ["search_path=public"]
        assert row.rolname == "gojeta_owner"
        assert row.public_exec is False


def test_scheduler_never_dispatches_for_other_status(world: World) -> None:
    cid, _ = setup_connector(world)
    activate(world, cid)
    world.post(f"/v1/connectors/{cid}/suspend")
    sched, rec = make_scheduler(world)
    sched.tick()
    assert rec.for_org(world.org.org_id) == []


@pytest.mark.parametrize("status", ["active", "degraded"])
def test_coverage_restored_clears_no_coverage_reason(world: World, status: str) -> None:
    cid, _ = setup_connector(world)
    activate(world, cid)
    with tenant_transaction(world.org.org_id) as conn:
        conn.execute(
            text("UPDATE connectors SET status = :s, status_reason = :r WHERE id = :c"),
            {"s": status, "r": NO_COVERAGE, "c": cid},
        )
    sched, rec = make_scheduler(world)
    sched.tick()
    assert rec.for_org(world.org.org_id) == [cid]
    expected = None if status == "active" else "health_degraded"
    assert world.get(cid)["status_reason"] == expected
