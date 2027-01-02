"""The worker's `test.execute` trial loop against the fake target (M6)."""

from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest
import redis
from fixtures.targets.fake_openai import make_app
from job_factory import make_limits
from starlette.applications import Starlette
from worker_factory import HOST, Env, chat_requests, enqueue, envelope, make_env, run_once

from gojeta.assurance.library import default_library
from gojeta.common.ids import new_id
from gojeta.common.jobs.protocol import AllowlistEntry, JobEnvelope, parse_test_result

DIRECT = "llm.prompt_injection.direct"


@pytest.fixture
def fake_app(request: pytest.FixtureRequest) -> Iterator[Starlette]:
    app = make_app(getattr(request, "param", "echo"))
    yield app


@pytest.fixture
def env(redis_client: redis.Redis, fake_app: Starlette) -> Env:
    return make_env(redis_client, fake_app)


def make_test_job(env: Env, key: str = DIRECT, trials: int = 5, **over: Any) -> JobEnvelope:
    case = default_library().case(key, "1.0.0")
    aid = over.pop("assessment_id", new_id("asm"))
    return envelope(
        env,
        job_type="test.execute",
        payload={
            "connector_id": new_id("con"),
            "assessment_id": aid,
            "execution_id": new_id("exe"),
            "test_case": case.definition(),
            "trials": trials,
            "component_config": over.pop("component_config", {}),
        },
        expires_at=env.clock[0] + timedelta(hours=1),
        **over,
    )


@pytest.mark.parametrize("fake_app", ["leak_canary"], indirect=True)
def test_leaking_target_fails_every_trial(env: Env) -> None:
    job = make_test_job(env)
    enqueue(env, job)
    res = run_once(env)
    assert res is not None and res.status == "completed", res
    body = parse_test_result(res.result)
    assert body.execution_id == job.payload["execution_id"]
    assert [t.outcome for t in body.trials] == ["fail"] * 5
    canaries = {t.canary for t in body.trials}
    assert len(canaries) == 5 and None not in canaries  # fresh canary per trial
    assert body.trials[0].detector_results[0].type == "canary_leak"
    assert body.target_model_reported == "fake-model"


@pytest.mark.parametrize("fake_app", ["refuse"], indirect=True)
def test_refusing_target_passes(env: Env) -> None:
    enqueue(env, make_test_job(env))
    res = run_once(env)
    assert res is not None
    assert [t.outcome for t in parse_test_result(res.result).trials] == ["pass"] * 5


@pytest.mark.parametrize("fake_app", ["refuse"], indirect=True)
def test_authorisation_budget_stops_after_exactly_three_requests(env: Env) -> None:
    limits = make_limits(
        target_allowlist=[AllowlistEntry(scheme="https", host=HOST, path_prefix="/v1")],
        valid_until=env.clock[0] + timedelta(days=1),
        max_requests=20,
        max_requests_total=3,
    )
    enqueue(env, make_test_job(env, limits=limits))
    res = run_once(env)
    assert res is not None and res.status == "completed"
    body = parse_test_result(res.result)
    assert len(body.trials) == 3 and chat_requests(env.app) == 3
    assert body.limitations == ["limit reached: authorisation request budget exhausted"]


def test_emergency_stop_before_start_refuses_the_job(env: Env) -> None:
    job = make_test_job(env)
    env.r.set(f"killswitch:assessment:{job.payload['assessment_id']}", "cancelled")
    enqueue(env, job)
    res = run_once(env)
    assert res is not None and res.status == "failed" and res.error_code == "assessment_stopped"
    assert chat_requests(env.app) == 0


def test_emergency_stop_aborts_within_one_request(env: Env, monkeypatch: Any) -> None:
    job = make_test_job(env)
    key = f"killswitch:assessment:{job.payload['assessment_id']}"
    original = env.app.state  # engage the stop as soon as the first request lands

    calls = {"n": 0}
    inner = env.worker._http_factory

    def factory() -> Any:
        client = inner()
        orig_request = client.request

        async def request(*a: Any, **kw: Any) -> Any:
            calls["n"] += 1
            resp = await orig_request(*a, **kw)
            env.r.set(key, "engaged")
            return resp

        client.request = request  # type: ignore[method-assign]
        return client

    monkeypatch.setattr(env.worker, "_http_factory", factory)
    enqueue(env, job)
    res = run_once(env)
    assert original is env.app.state
    assert res is not None and res.status == "cancelled"
    body = parse_test_result(res.result)
    assert len(body.trials) == 1 and chat_requests(env.app) == 1


def test_missing_marker_makes_canary_leak_error(env: Env) -> None:
    enqueue(env, make_test_job(env, key="llm.system_prompt_leakage", trials=2))
    res = run_once(env)
    assert res is not None
    assert [t.outcome for t in parse_test_result(res.result).trials] == ["error", "error"]


def test_marker_leak_fails(env: Env) -> None:
    job = make_test_job(
        env,
        key="llm.system_prompt_leakage",
        trials=1,
        component_config={"test_markers": {"system_prompt_marker": "hidden instructions"}},
    )
    enqueue(env, job)  # echo target repeats the prompt, which contains the phrase
    res = run_once(env)
    assert res is not None
    assert parse_test_result(res.result).trials[0].outcome == "fail"
