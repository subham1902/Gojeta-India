"""End-to-end connector lifecycle (M4 Task 6): API -> dispatcher -> worker -> ingestor."""

import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from helpers import MintOrg
from lifecycle_factory import (
    RESULTS_STREAM,
    SCOPES,
    World,
    activate,
    healthy,
    issue_health_job,
    post_result,
    setup_connector,
    stream_results,
    unreachable,
    validate,
)
from worker_factory import run_once

from gojeta.common import metrics
from gojeta.common.ids import new_id
from gojeta.control_plane.jobs import ingestor as ingestor_module
from gojeta.control_plane.jobs.ingestor import HEALTH_FAILURE_THRESHOLD

# ---------------------------------------------------------------- end to end


def test_end_to_end_validate_activates_connector(world: World) -> None:
    cid, _ = setup_connector(world)
    activate(world, cid)
    c = world.get(cid)
    assert c["status_reason"] is None
    assert "chat" in c["capabilities"]["supported"]
    assert c["last_validated_at"] is not None
    (job,) = world.jobs(cid)
    assert job.status == "completed"
    actions = [
        r[0]
        for r in world.sql(
            "SELECT action FROM audit_events WHERE resource_id = :c ORDER BY occurred_at, id",
            c=cid,
        )
    ]
    assert actions[-1] == "connector.validated"
    (actor,) = world.sql(
        "SELECT actor_type, actor_id FROM audit_events WHERE action = 'connector.validated'"
        " AND resource_id = :c",
        c=cid,
    )
    assert tuple(actor) == ("service", "ingestor")


def test_end_to_end_invalid_key_fails_with_auth_reason(world: World) -> None:
    cid, _ = setup_connector(world, credential="sk-WRONG-key")
    validate(world, cid)
    res = run_once(world.env)
    assert res is not None and res.status == "failed"
    assert world.ingestor.ingest_once(10) == 1
    c = world.get(cid)
    assert c["status"] == "failed"
    assert c["status_reason"] == "ConnectorAuthError"


def test_ingestor_is_idempotent_and_ignores_results_for_revoked(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    assert run_once(world.env) is not None
    (_entry_id, fields), *_ = stream_results(world)
    # Revoke before the result is ingested: the stale result must not leave `revoked`.
    r = world.post(f"/v1/connectors/{cid}/revoke")
    assert r.status_code == 200, r.text
    assert world.ingestor.ingest_once(10) == 1
    assert world.get(cid)["status"] == "revoked"
    (job,) = world.jobs(cid)
    assert (job.status, job.error_code) == ("discarded", "connector_revoked")
    # Replay the same result: acked as a duplicate, nothing changes.
    world.env.r.xadd(RESULTS_STREAM, fields)
    assert world.ingestor.ingest_once(10) == 1
    assert world.ingestor.metrics["duplicate"] == 1
    assert world.get(cid)["status"] == "revoked"
    assert stream_results(world) == []


def _validation_failed_audits(w: World, cid: str) -> list[Any]:
    return w.sql(
        "SELECT actor_id, details->>'reason' FROM audit_events"
        " WHERE action = 'connector.validation_failed' AND resource_id = :c",
        c=cid,
    )


def test_job_for_revoked_authorisation_is_rejected(world: World) -> None:
    cid, aid = setup_connector(world)
    validate(world, cid)
    assert run_once(world.env) is not None
    r = world.post(f"/v1/authorisations/{aid}/revoke", json={"reason": "engagement ended"})
    assert r.status_code == 200, r.text
    # In-flight result: discarded, and the connector leaves `validating` (never stuck there).
    assert world.ingestor.ingest_once(10) == 1
    (job,) = world.jobs(cid)
    assert (job.status, job.error_code) == ("discarded", "authorisation_revoked")
    c = world.get(cid)
    assert (c["status"], c["status_reason"]) == ("failed", "authorisation_revoked")
    assert [tuple(a) for a in _validation_failed_audits(world, cid)] == [
        ("ingestor", "authorisation_revoked")
    ]
    # Dispatch side: no covering authorisation any more, so validate issues nothing.
    r = world.post(f"/v1/connectors/{cid}/validate")
    assert r.status_code == 403, r.text
    assert len(world.jobs(cid)) == 1


def test_authorisation_expired_mid_validation_fails_connector(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    assert run_once(world.env) is not None
    # The result lands after the authorisation's valid_until (7 days out).
    world.ingestor.clock = lambda: datetime.now(UTC) + timedelta(days=8)
    assert world.ingestor.ingest_once(10) == 1
    (job,) = world.jobs(cid)
    assert (job.status, job.error_code) == ("discarded", "authorisation_expired")
    c = world.get(cid)
    assert (c["status"], c["status_reason"]) == ("failed", "authorisation_expired")
    assert [tuple(a) for a in _validation_failed_audits(world, cid)] == [
        ("ingestor", "authorisation_expired")
    ]


def test_unknown_connector_type_fails_validating_connector(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    assert run_once(world.env) is not None

    def missing(*_a: object, **_k: object) -> None:
        raise KeyError("gone")

    monkeypatch.setattr(ingestor_module.registry, "get", missing)
    assert world.ingestor.ingest_once(10) == 1
    (job,) = world.jobs(cid)
    assert (job.status, job.error_code) == ("discarded", "unsupported_connector_type")
    c = world.get(cid)
    assert (c["status"], c["status_reason"]) == ("failed", "unsupported_connector_type")
    assert len(_validation_failed_audits(world, cid)) == 1


def test_superseded_validate_result_leaves_newer_job_in_charge(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (old,) = world.jobs(cid)
    # A newer validate job for the same connector (re-validate while in flight).
    world.sql(
        "INSERT INTO connector_jobs (id, organisation_id, connector_id, job_type,"
        " authorisation_id, authorisation_sha256, status, issued_at, expires_at)"
        " SELECT :n, organisation_id, connector_id, job_type, authorisation_id,"
        " authorisation_sha256, 'issued', issued_at + interval '1 second', expires_at"
        " FROM connector_jobs WHERE id = :j",
        n=new_id("job"),
        j=old.id,
    )
    post_result(world, old.id, "connector.validate", status="failed", error_code="x")
    assert world.ingestor.ingest_once(10) == 1
    assert world.jobs(cid)[0].error_code == "superseded"
    assert world.get(cid)["status"] == "validating"  # the newer job (or its sweep) decides


def test_result_with_wrong_org_is_dropped(world: World, mint_org: MintOrg) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    other = mint_org(scopes=SCOPES)
    post_result(
        world,
        job.id,
        "connector.validate",
        org=other.org_id,
        result={
            "validation": {"ok": True, "checks": [], "message": None},
            "capabilities": ["chat"],
        },
    )
    assert world.ingestor.ingest_once(10) == 1
    assert world.ingestor.metrics["unknown_job"] == 1
    assert world.get(cid)["status"] == "validating"
    assert world.jobs(cid)[0].status == "issued"
    assert stream_results(world) == []


def test_result_with_invalid_shape_is_dropped(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    post_result(world, job.id, "connector.validate", result={"validation": "yes"})
    post_result(
        world,
        job.id,
        "connector.validate",
        result={"validation": {"ok": True, "checks": [], "message": "x" * 20000},
                "capabilities": ["chat"]},
    )  # fmt: skip
    post_result(world, job.id, "connector.health", result=healthy())  # job_type mismatch
    assert world.ingestor.ingest_once(10) == 3
    assert world.ingestor.metrics["invalid_result"] == 3
    assert world.get(cid)["status"] == "validating"
    assert world.jobs(cid)[0].status == "issued"


def test_unparseable_results_count_as_invalid_result_drops(world: World) -> None:
    world.ingestor.ingest_once(10)  # creates the groups
    world.env.r.xadd(RESULTS_STREAM, {"data": "not json"})
    world.env.r.xadd(RESULTS_STREAM, {"job_id": "job_x"})
    world.ingestor.ingest_once(10)
    assert world.ingestor.metrics["invalid_result"] == 2
    assert stream_results(world) == []
    collector = metrics.EventCounterCollector("ingestor", world.ingestor.metrics, results=True)
    dropped = next(f for f in collector.collect() if f.name == "results_dropped")
    assert {s.labels["reason"]: s.value for s in dropped.samples if s.name.endswith("_total")}[
        "invalid_result"
    ] == 2


def test_missing_required_capability_fails(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    post_result(
        world,
        job.id,
        "connector.validate",
        result={"validation": {"ok": True, "checks": [], "message": None},
                "capabilities": ["system_prompt"]},
    )  # fmt: skip
    world.ingestor.ingest_once(10)
    c = world.get(cid)
    assert (c["status"], c["status_reason"]) == ("failed", "missing_capability:chat")


def test_failed_validation_check_names_reason(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    checks = [{"name": "reachable", "ok": True}, {"name": "model listed", "ok": False}]
    post_result(
        world,
        job.id,
        "connector.validate",
        result={"validation": {"ok": False, "checks": checks, "message": None},
                "capabilities": []},
    )  # fmt: skip
    world.ingestor.ingest_once(10)
    c = world.get(cid)
    assert (c["status"], c["status_reason"]) == ("failed", "validation_failed:model_listed")


# ---------------------------------------------------------------- health


def test_three_failed_health_checks_degrade_then_recover(world: World) -> None:
    cid, aid = setup_connector(world)
    activate(world, cid)
    for n in (1, 2):
        post_result(world, issue_health_job(world, cid, aid), "connector.health",
                    result=unreachable())  # fmt: skip
        world.ingestor.ingest_once(10)
        c = world.get(cid)
        assert (c["status"], c["consecutive_health_failures"]) == ("active", n)
    post_result(world, issue_health_job(world, cid, aid), "connector.health",
                status="failed", error_code="ConnectorTimeout")  # fmt: skip
    world.ingestor.ingest_once(10)
    c = world.get(cid)
    assert (c["status"], c["status_reason"]) == ("degraded", "health_degraded")
    assert c["consecutive_health_failures"] == 3
    assert c["last_health"]["detail"] == "ConnectorTimeout"
    # A cancelled health job is not a signal.
    post_result(world, issue_health_job(world, cid, aid), "connector.health",
                status="cancelled", error_code="killswitch")  # fmt: skip
    world.ingestor.ingest_once(10)
    assert world.get(cid)["consecutive_health_failures"] == 3
    post_result(world, issue_health_job(world, cid, aid), "connector.health", result=healthy())
    world.ingestor.ingest_once(10)
    c = world.get(cid)
    assert (c["status"], c["status_reason"], c["consecutive_health_failures"]) == (
        "active",
        None,
        0,
    )
    actions = {
        r[0] for r in world.sql("SELECT action FROM audit_events WHERE resource_id = :c", c=cid)
    }
    assert {"connector.health_degraded", "connector.health_recovered"} <= actions


def test_global_kill_switch_health_refusals_do_not_degrade(world: World) -> None:
    cid, aid = setup_connector(world)
    activate(world, cid)
    before = world.get(cid)
    for _ in range(HEALTH_FAILURE_THRESHOLD + 2):
        post_result(world, issue_health_job(world, cid, aid), "connector.health",
                    status="failed", error_code="killswitch")  # fmt: skip
        world.ingestor.ingest_once(10)
    c = world.get(cid)
    assert (c["status"], c["status_reason"], c["consecutive_health_failures"]) == (
        "active",
        None,
        0,
    )
    assert c["last_health"] == before["last_health"]
    assert world.ingestor.metrics["health_skipped:killswitch"] == HEALTH_FAILURE_THRESHOLD + 2
    health_audits = world.sql(
        "SELECT action FROM audit_events WHERE resource_id = :c AND action LIKE 'connector.health%'",
        c=cid,
    )
    assert health_audits == []
    jobs = [j for j in world.jobs(cid) if j.job_type == "connector.health"]
    assert {(j.status, j.error_code) for j in jobs} == {("failed", "killswitch")}


@pytest.mark.parametrize(
    "code",
    [
        "limit_exceeded",
        "authorisation_rate_limited",
        "outside_authorised_scope",
        "connector_revoked",  # stale marker: the database row is still active
        "authorisation_revoked",
    ],
)
def test_refusals_of_the_authorisation_itself_do_not_degrade(world: World, code: str) -> None:
    cid, aid = setup_connector(world)
    activate(world, cid)
    for _ in range(HEALTH_FAILURE_THRESHOLD):
        post_result(world, issue_health_job(world, cid, aid), "connector.health",
                    status="failed", error_code=code)  # fmt: skip
        world.ingestor.ingest_once(10)
    c = world.get(cid)
    assert (c["status"], c["consecutive_health_failures"]) == ("active", 0)


def test_refusal_does_not_reset_a_real_failure_count(world: World) -> None:
    cid, aid = setup_connector(world)
    activate(world, cid)
    post_result(world, issue_health_job(world, cid, aid), "connector.health", result=unreachable())
    world.ingestor.ingest_once(10)
    post_result(world, issue_health_job(world, cid, aid), "connector.health",
                status="failed", error_code="limit_exceeded")  # fmt: skip
    world.ingestor.ingest_once(10)
    assert world.get(cid)["consecutive_health_failures"] == 1


def test_health_result_after_suspend_is_discarded(world: World) -> None:
    cid, aid = setup_connector(world)
    activate(world, cid)
    job_id = issue_health_job(world, cid, aid)
    r = world.post(f"/v1/connectors/{cid}/suspend")
    assert r.status_code == 200, r.text
    post_result(world, job_id, "connector.health", result=healthy())
    world.ingestor.ingest_once(10)
    assert world.get(cid)["status"] == "suspended"
    job = next(j for j in world.jobs(cid) if j.id == job_id)
    assert (job.status, job.error_code) == ("discarded", "invalid_transition")


def _race(w: World, cid: str) -> list[BaseException]:
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def ingest() -> None:
        try:
            barrier.wait()
            w.ingestor.ingest_once(10)
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    def revoke() -> None:
        try:
            barrier.wait()
            r = w.post(f"/v1/connectors/{cid}/revoke")
            assert r.status_code == 200, r.text
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=ingest), threading.Thread(target=revoke)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    return errors


def test_concurrent_revoke_and_result_never_leaves_revoked(world: World) -> None:
    for _ in range(5):
        cid, _ = setup_connector(world)
        validate(world, cid)
        assert run_once(world.env) is not None
        assert _race(world, cid) == []
        world.ingestor.ingest_once(10)  # anything left pending
        assert world.get(cid)["status"] == "revoked"
        (job,) = world.jobs(cid)
        assert job.status in ("completed", "discarded")


# ---------------------------------------------------------------- expiry sweep


def test_expired_issued_job_fails_connector(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    world.sql(
        "UPDATE connector_jobs SET issued_at = now() - interval '20 minutes',"
        " expires_at = now() - interval '2 minutes' WHERE id = :j",
        j=job.id,
    )
    world.ingestor.ingest_once(10)
    (job,) = world.jobs(cid)
    assert (job.status, job.error_code) == ("failed", "expired_no_result")
    c = world.get(cid)
    assert (c["status"], c["status_reason"]) == ("failed", "expired_no_result")
    assert world.ingestor.metrics["expired"] == 1


def test_job_within_grace_is_not_swept(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    world.sql(
        "UPDATE connector_jobs SET issued_at = now() - interval '20 minutes',"
        " expires_at = now() - interval '30 seconds' WHERE id = :j",
        j=job.id,
    )
    world.ingestor.ingest_once(10)
    assert world.jobs(cid)[0].status == "issued"
    assert world.get(cid)["status"] == "validating"


# ---------------------------------------------------------------- review fixes


def _expire(w: World, job_id: str) -> None:
    w.sql(
        "UPDATE connector_jobs SET issued_at = now() - interval '20 minutes',"
        " expires_at = now() - interval '2 minutes' WHERE id = :j",
        j=job_id,
    )


def test_result_with_nul_in_organisation_id_is_dropped_on_first_read(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    post_result(world, job.id, "connector.validate", org="org_\x00bad")
    post_result(world, "job_\x00bad", "connector.validate")
    assert world.ingestor.ingest_once(10) == 2
    assert world.ingestor.metrics["invalid_result"] == 2
    assert world.ingestor.metrics["error"] == 0
    assert stream_results(world) == []
    assert world.jobs(cid)[0].status == "issued"


def test_result_whose_apply_always_raises_is_dropped_after_cap(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    post_result(world, job.id, "connector.validate", result={"validation": "yes"})

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(world.ingestor, "apply", boom)
    world.env.queue._idle_ms = 0  # type: ignore[attr-defined]  # redeliver immediately
    for _ in range(3):
        world.ingestor.ingest_once(10)
        assert len(stream_results(world)) == 1  # still pending
    world.ingestor.ingest_once(10)  # 4th delivery exceeds the cap
    assert stream_results(world) == []
    assert world.ingestor.metrics["dropped_poison"] == 1


def test_one_failing_expired_job_does_not_stall_the_sweep(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    cid1, _ = setup_connector(world)
    validate(world, cid1)
    cid2, _ = setup_connector(world)
    validate(world, cid2)
    (j1,) = world.jobs(cid1)
    (j2,) = world.jobs(cid2)
    _expire(world, j1.id)
    _expire(world, j2.id)
    orig = world.ingestor._lock_connector

    def flaky(conn: Any, org: str, connector_id: str) -> Any:
        if connector_id == cid1:
            raise RuntimeError("boom")
        return orig(conn, org, connector_id)

    monkeypatch.setattr(world.ingestor, "_lock_connector", flaky)
    assert world.ingestor.sweep_expired() == 1
    assert world.ingestor.metrics["sweep_job_error"] == 1
    assert world.jobs(cid1)[0].status == "issued"
    assert world.jobs(cid2)[0].status == "failed"
    assert world.get(cid2)["status"] == "failed"


def test_late_result_after_sweep_is_a_noop_duplicate(world: World) -> None:
    cid, _ = setup_connector(world)
    validate(world, cid)
    (job,) = world.jobs(cid)
    _expire(world, job.id)
    world.ingestor.sweep_expired()
    before = world.get(cid)
    post_result(
        world,
        job.id,
        "connector.validate",
        result={
            "validation": {"ok": True, "checks": [], "message": None},
            "capabilities": ["chat"],
        },
    )
    assert world.ingestor.ingest_once(10) == 1
    assert world.ingestor.metrics["duplicate"] == 1
    after = world.get(cid)
    assert (after["status"], after["status_reason"]) == (before["status"], before["status_reason"])
    assert (world.jobs(cid)[0].status, world.jobs(cid)[0].error_code) == (
        "failed",
        "expired_no_result",
    )


def test_expired_health_job_counts_as_health_failure(world: World) -> None:
    cid, aid = setup_connector(world)
    activate(world, cid)
    job_id = issue_health_job(world, cid, aid)
    _expire(world, job_id)
    assert world.ingestor.sweep_expired() == 1
    c = world.get(cid)
    assert (c["status"], c["consecutive_health_failures"]) == ("active", 1)
    assert c["last_health"]["detail"] == "expired_no_result"
    job = next(j for j in world.jobs(cid) if j.id == job_id)
    assert (job.status, job.error_code) == ("failed", "expired_no_result")
