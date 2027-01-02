"""In-process worker against the fake OpenAI target (ASGI transport, real Redis)."""

import asyncio
import json
import logging
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest
import redis
from fixtures.targets.fake_openai import make_app
from job_factory import make_limits
from planted import PLANTED, assert_not_leaked
from starlette.applications import Starlette
from starlette.responses import RedirectResponse
from starlette.routing import Route
from worker_factory import (
    HOST,
    Env,
    chat_requests,
    dead,
    enqueue,
    envelope,
    make_env,
    results,
    run_once,
)

from gojeta.common.jobs.protocol import AllowlistEntry, JobResult, SignedJob, new_nonce
from gojeta.common.jobs.queue import DEAD_STREAM, RESULTS_STREAM, NonceStore
from gojeta.common.jobs.signing import sign_job


@pytest.fixture
def fake_app(request: pytest.FixtureRequest) -> Iterator[Starlette]:
    app = make_app(getattr(request, "param", "echo"))
    app.state.requests.clear()
    yield app
    app.state.requests.clear()


@pytest.fixture
def env(redis_client: redis.Redis, fake_app: Starlette) -> Env:
    return make_env(redis_client, fake_app)


# ------------------------------------------------------------------------- tests


def test_validate_job_success_posts_scrubbed_result(env: Env) -> None:
    job = envelope(env)
    enqueue(env, job)
    res = run_once(env)
    assert res is not None and res.status == "completed" and res.error_code is None
    assert res.job_id == job.job_id and res.runner_identity == "w-test"
    assert res.result["validation"]["ok"] is True
    assert "chat" in res.result["capabilities"]
    assert results(env) == [res]
    assert env.r.xlen(f"jobs:{job.job_type}") == 0  # acked and deleted (no grant lingers)
    assert env.r.get(f"limits:ath:{job.authorisation_id}:inflight") == "0"
    assert int(env.r.get(f"limits:ath:{job.authorisation_id}:requests") or 0) >= 1


def test_invalid_key_job_fails_with_auth_error(env: Env) -> None:
    enqueue(env, envelope(env, credential="sk-wrong"))
    res = run_once(env)
    assert res is not None and res.status == "failed" and res.error_code == "ConnectorAuthError"


def test_replayed_job_rejected(env: Env) -> None:
    job = envelope(env)
    signed = sign_job(job, private_key=env.signing, key_id="k1")
    enqueue(env, job, signed)
    enqueue(env, job, signed)
    assert run_once(env) is not None
    assert run_once(env) is None
    assert [r.job_id for r in results(env)] == [job.job_id]  # the replay posts nothing
    assert [d["reason"] for d in dead(env)] == ["replayed"]


def test_expired_job_rejected(env: Env) -> None:
    job = envelope(env)
    enqueue(env, job)
    env.clock[0] = job.expires_at + timedelta(seconds=1)
    res = run_once(env)
    assert res is not None and res.status == "failed" and res.error_code == "expired"
    assert env.app.state.requests == []


def test_grant_reused_with_fresh_nonce(env: Env) -> None:
    job = envelope(env)
    enqueue(env, job)
    run_once(env)
    again = job.model_copy(update={"nonce": new_nonce()})
    enqueue(env, again)
    before = len(env.app.state.requests)
    assert run_once(env) is None
    assert [d["reason"] for d in dead(env)] == ["grant_reused"]
    assert len(env.app.state.requests) == before


def test_grant_is_single_use(env: Env) -> None:
    """The same signed job on a fresh stream entry: replayed (nonce) before the grant opens."""
    job = envelope(env)
    signed = sign_job(job, private_key=env.signing, key_id="k1")
    enqueue(env, job, signed)
    run_once(env)
    enqueue(env, job, signed)
    run_once(env)
    assert [d["reason"] for d in dead(env)] in (["replayed"], ["grant_reused"])


def test_redelivered_verified_job_posts_worker_lost(env: Env) -> None:
    job = envelope(env)
    entry = enqueue(env, job)
    NonceStore(env.r).claim_once(f"nonce:{job.nonce}", f"jobs:{job.job_type}:{entry}", 600)
    res = run_once(env)
    assert res is not None and res.status == "failed" and res.error_code == "worker_lost"
    assert env.app.state.requests == []


def test_tampered_job_is_dead_lettered_without_result(env: Env) -> None:
    job = envelope(env)
    signed = sign_job(job, private_key=env.signing, key_id="k1")
    other = sign_job(envelope(env), private_key=env.signing, key_id="k1")
    forged = SignedJob(envelope_b64=other.envelope_b64, key_id="k1", signature=signed.signature)
    enqueue(env, job, forged)
    assert run_once(env) is None
    assert results(env) == []
    d = dead(env)
    assert [x["reason"] for x in d] == ["bad_signature"] and d[0]["untrusted"] == "1"
    assert "data" not in d[0]


@pytest.mark.parametrize("fake_app", ["slow"], indirect=True)
def test_killswitch_aborts_before_next_request(env: Env) -> None:
    job = envelope(env)
    enqueue(env, job)

    async def scenario() -> JobResult | None:
        async def flip() -> None:
            while chat_requests(env.app) == 0:
                await asyncio.sleep(0.01)
            await asyncio.to_thread(env.r.set, "killswitch:global", "1")

        flipper = asyncio.create_task(flip())
        try:
            return await asyncio.wait_for(env.worker.run_once(block_ms=10), timeout=4)
        finally:
            flipper.cancel()

    res = asyncio.run(scenario())
    assert res is not None and res.status == "cancelled" and res.error_code == "killswitch"
    assert chat_requests(env.app) <= 1
    assert env.r.get(f"limits:ath:{job.authorisation_id}:inflight") == "0"


def test_killswitch_set_before_start_stops_job(env: Env) -> None:
    job = envelope(env)
    env.r.set(f"killswitch:connector:{job.payload['connector_id']}", "revoked")
    enqueue(env, job)
    res = run_once(env)
    assert res is not None and res.error_code == "connector_revoked"
    assert env.app.state.requests == []
    assert env.r.get(f"grant:{job.job_id}") is None  # the grant was never opened


def test_worker_enforces_cumulative_authorisation_budget(env: Env) -> None:
    job = envelope(env)
    env.r.set(f"limits:ath:{job.authorisation_id}:requests", job.limits.max_requests_total)
    enqueue(env, job)
    res = run_once(env)
    assert res is not None and res.status == "failed" and res.error_code == "limit_exceeded"


def test_outside_window_is_outside_authorised_scope(env: Env) -> None:
    now = env.clock[0]
    limits = make_limits(
        target_allowlist=[AllowlistEntry(scheme="https", host=HOST, path_prefix="/v1")],
        valid_until=now + timedelta(days=1),
        allowed_windows=[{"start": now + timedelta(hours=1), "end": now + timedelta(hours=2)}],
    )
    enqueue(env, envelope(env, limits=limits))
    res = run_once(env)
    assert res is not None and res.error_code == "outside_authorised_scope"
    assert env.app.state.requests == []


def test_request_outside_allowlist_is_blocked(env: Env) -> None:
    limits = make_limits(
        target_allowlist=[AllowlistEntry(scheme="https", host=HOST, path_prefix="/v2")],
        valid_until=env.clock[0] + timedelta(days=1),
    )
    enqueue(env, envelope(env, limits=limits))
    res = run_once(env)
    assert res is not None and res.status == "failed" and res.error_code == "TargetNotAllowed"
    assert env.app.state.requests == []


def test_redirect_outside_allowlist_is_blocked(redis_client: redis.Redis) -> None:
    hits: list[str] = []

    async def redirect(request: Any) -> RedirectResponse:
        hits.append(request.url.path)
        return RedirectResponse("https://evil.test/steal", status_code=302)

    app = Starlette(routes=[Route("/{path:path}", redirect, methods=["GET", "POST"])])
    app.state.requests = []
    e = make_env(redis_client, app)
    enqueue(e, envelope(e))
    res = run_once(e)
    assert res is not None
    assert all(not h.startswith("/steal") for h in hits)
    # max_redirects=0: the redirect is never followed; validation reports unreachable.
    assert res.status == "completed" and res.result["validation"]["ok"] is False


def test_concurrency_slot_is_enforced_and_released(env: Env) -> None:
    job = envelope(env)
    key = f"limits:ath:{job.authorisation_id}:inflight"
    env.r.set(key, job.limits.max_concurrency)
    enqueue(env, job)
    res = run_once(env)
    assert res is not None and res.error_code == "limit_exceeded"
    assert int(env.r.get(key) or 0) == job.limits.max_concurrency


def test_test_execute_with_malformed_payload_fails(env: Env) -> None:
    enqueue(env, envelope(env, job_type="test.execute"))
    res = run_once(env)
    assert res is not None and res.error_code == "malformed_payload"


def test_health_job_posts_health(env: Env) -> None:
    enqueue(env, envelope(env, job_type="connector.health"))
    res = run_once(env)
    assert res is not None and res.status == "completed"
    assert res.result["health"]["status"] == "healthy"


def test_third_delivery_is_dead_lettered_with_result(env: Env) -> None:
    from gojeta.common.jobs.queue import ClaimedJob

    job = envelope(env)
    signed = sign_job(job, private_key=env.signing, key_id="k1")
    entry = enqueue(env, job, signed)
    claimed = ClaimedJob(entry, f"jobs:{job.job_type}", 3, signed, job.job_id, job.job_type, "")
    res = asyncio.run(env.worker._process(claimed))
    assert res is not None and res.error_code == "dead_lettered"
    assert [d["reason"] for d in dead(env)] == ["max_deliveries"]


def _processed(job_type: str, outcome: str) -> float:
    from gojeta.common import metrics

    value = metrics.REGISTRY.get_sample_value(
        "jobs_processed_total", {"job_type": job_type, "outcome": outcome}
    )
    return value or 0.0


def _third_delivery(env: Env) -> Any:
    from gojeta.common.jobs.queue import ClaimedJob

    job = envelope(env)
    signed = sign_job(job, private_key=env.signing, key_id="k1")
    entry = enqueue(env, job, signed)
    return ClaimedJob(entry, f"jobs:{job.job_type}", 3, signed, job.job_id, job.job_type, "")


def test_max_deliveries_dead_letter_counts_as_rejected(env: Env) -> None:
    rejected = _processed("connector.validate", "rejected")
    failed = _processed("connector.validate", "failed")
    res = asyncio.run(env.worker._process(_third_delivery(env)))
    assert res is not None and res.error_code == "dead_lettered"
    assert _processed("connector.validate", "rejected") == rejected + 1
    assert _processed("connector.validate", "failed") == failed


def test_max_deliveries_dead_letter_is_counted_even_if_posting_fails(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise redis.ConnectionError("down")

    claimed = _third_delivery(env)
    monkeypatch.setattr(env.worker._queue, "post_result", refuse)
    rejected = _processed("connector.validate", "rejected")
    with pytest.raises(redis.ConnectionError):
        asyncio.run(env.worker._process(claimed))
    assert [d["reason"] for d in dead(env)] == ["max_deliveries"]
    assert _processed("connector.validate", "rejected") == rejected + 1


def test_planted_credential_never_leaves_worker(
    redis_client: redis.Redis, caplog: pytest.LogCaptureFixture
) -> None:
    """The target accepts the planted key on /models, then reflects it in a chat error."""
    caplog.set_level(logging.DEBUG)
    app = make_app("echo_credential", api_key=PLANTED)
    app.state.requests.clear()
    env = make_env(redis_client, app)
    enqueue(env, envelope(env, credential=PLANTED))
    enqueue(env, envelope(env, credential=PLANTED, job_type="connector.health"))
    first, second = run_once(env), run_once(env)
    stream = [json.dumps(f) for _, f in env.r.xrange(RESULTS_STREAM)]
    dead_entries = [json.dumps(f) for _, f in env.r.xrange(DEAD_STREAM)]
    assert first is not None and first.status == "completed"
    assert len(app.state.requests) >= 2  # the reflecting endpoint was actually hit
    assert_not_leaked(caplog, first, second, stream, dead_entries, env.worker)


# ------------------------------------------------------------- review fixes


class _StallingRedis:
    """Delegates to the real client but its pipelines time out (a stalled Redis)."""

    def __init__(self, real: redis.Redis) -> None:
        self._real = real

    def pipeline(self, *a: Any, **k: Any) -> Any:
        class _P:
            def incr(self, *_: Any) -> None: ...
            def expire(self, *_: Any) -> None: ...
            def execute(self) -> Any:
                raise redis.TimeoutError("stalled")

        return _P()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


def test_redis_timeout_in_guard_fails_job_as_worker_error(
    redis_client: redis.Redis, fake_app: Starlette
) -> None:
    e = make_env(redis_client, fake_app)
    e.worker._r = _StallingRedis(redis_client)
    job = envelope(e)
    enqueue(e, job)
    res = run_once(e)
    assert res is not None and res.status == "failed" and res.error_code == "worker_error"
    assert redis_client.get(f"limits:ath:{job.authorisation_id}:inflight") == "0"


def test_inflight_zero_and_expiring_after_connector_exception(
    redis_client: redis.Redis, fake_app: Starlette
) -> None:
    e = make_env(redis_client, fake_app)
    e.worker._r = _StallingRedis(redis_client)  # connector call raises inside the run
    job = envelope(e)
    enqueue(e, job)
    run_once(e)
    key = f"limits:ath:{job.authorisation_id}:inflight"
    assert redis_client.get(key) == "0"
    assert 0 < redis_client.ttl(key) <= job.limits.deadline_s + 60


def test_release_never_goes_negative_and_expire_only_on_first_incr(env: Env) -> None:
    job = envelope(env)
    key = f"limits:ath:{job.authorisation_id}:inflight"
    asyncio.run(env.worker._release_slot(job))
    assert env.r.get(key) in (None, "0")
    assert asyncio.run(env.worker._take_slot(job)) is True
    env.r.expire(key, 5)
    assert asyncio.run(env.worker._take_slot(job)) is True  # second INCR: expiry untouched
    assert 0 < env.r.ttl(key) <= 5


def test_run_forever_survives_unexpected_error_and_leaves_entry_pending(
    env: Env, caplog: pytest.LogCaptureFixture
) -> None:
    bad, good = envelope(env), envelope(env)
    bad_entry = enqueue(env, bad)
    enqueue(env, good)
    real = env.worker._process
    seen: list[str] = []

    async def process(claimed: Any) -> Any:
        seen.append(claimed.entry_id)
        if len(seen) == 1:
            raise RuntimeError("detail-that-must-not-be-logged")
        env.worker.stop()
        return await real(claimed)

    env.worker._process = process  # type: ignore[method-assign]
    caplog.set_level(logging.INFO)
    asyncio.run(asyncio.wait_for(env.worker.run_forever(block_ms=10), timeout=10))
    assert seen[0] == bad_entry and len(seen) == 2  # the loop kept running
    assert [r.job_id for r in results(env)] == [good.job_id]  # bad one: no result, no ack
    failed = [r for r in caplog.records if r.getMessage().startswith("job processing failed")]
    assert [getattr(r, "entry_id", None) for r in failed] == [bad_entry]
    assert "detail-that-must-not-be-logged" not in caplog.text
    assert bad.job_id not in caplog.text
    pending = env.r.xpending("jobs:connector.validate", "workers")
    assert pending["pending"] == 1


# ------------------------------------------------- refusals that never test the target (I2)


def _minute_key(env: Env, job: Any) -> str:
    minute = int(env.clock[0].timestamp()) // 60
    return f"limits:ath:{job.authorisation_id}:minute:{minute}"


def test_own_rate_limit_in_health_check_is_not_reported_as_unreachable(env: Env) -> None:
    job = envelope(env, job_type="connector.health")
    env.r.set(_minute_key(env, job), job.limits.rate_limit_per_minute)
    enqueue(env, job)
    res = run_once(env)
    assert res is not None
    assert (res.status, res.error_code) == ("failed", "authorisation_rate_limited")
    assert res.result == {}
    assert env.app.state.requests == []


def test_own_budget_in_health_check_reports_limit_exceeded(env: Env) -> None:
    job = envelope(env, job_type="connector.health")
    env.r.set(f"limits:ath:{job.authorisation_id}:requests", job.limits.max_requests_total)
    enqueue(env, job)
    res = run_once(env)
    assert res is not None
    assert (res.status, res.error_code) == ("failed", "limit_exceeded")


def test_global_killswitch_refuses_health_job_with_killswitch_code(env: Env) -> None:
    env.r.set("killswitch:global", "1")
    enqueue(env, envelope(env, job_type="connector.health"))
    res = run_once(env)
    assert res is not None and (res.status, res.error_code) == ("failed", "killswitch")
    assert env.app.state.requests == []
