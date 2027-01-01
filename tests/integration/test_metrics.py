"""Prometheus metrics: the guarded `/metrics` endpoint, bounded tenant-free labels, worker job
counters and the background services' event counters."""

import logging
import re
from collections import Counter
from collections.abc import Iterator
from typing import Any

import pytest
import redis
from fastapi.testclient import TestClient
from fixtures.targets.fake_openai import make_app
from helpers import MintOrg, OrgWithKey, auth
from planted import PLANTED
from prometheus_client.parser import text_string_to_metric_families
from worker_factory import Env, enqueue, envelope, make_env, run_once

from gojeta.api.deps import get_secret_store
from gojeta.common import metrics
from gojeta.common.config import get_settings
from gojeta.control_plane.secrets.local import LocalEncryptedSecretStore

TOKEN = "metrics-token-for-tests-0123456789"
SCOPES = ["projects:read", "projects:write", "connectors:read", "connectors:write"]
ID_LABEL = re.compile(r"^(org|con|ath|job|prj|sec|key|aud|req|usr)_")


@pytest.fixture
def token_env(monkeypatch: pytest.MonkeyPatch, settings_for_db: Any) -> Iterator[None]:
    monkeypatch.setenv("GOJETA_METRICS_TOKEN", TOKEN)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def api_m(api: TestClient, kek: bytes, token_env: None) -> Iterator[TestClient]:
    store = LocalEncryptedSecretStore({1: kek}, 1)
    api.app.dependency_overrides[get_secret_store] = lambda: store  # type: ignore[attr-defined]
    yield api
    api.app.dependency_overrides.clear()  # type: ignore[attr-defined]


def scrape(api: TestClient) -> str:
    r = api.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/plain")
    return r.text


def samples(text: str) -> list[tuple[str, dict[str, str], float]]:
    return [
        (s.name, dict(s.labels), s.value)
        for family in text_string_to_metric_families(text)
        for s in family.samples
    ]


def value(text: str, name: str, **labels: str) -> float:
    return sum(
        v
        for n, lab, v in samples(text)
        if n == name and all(lab.get(k) == want for k, want in labels.items())
    )


def make_connector(api: TestClient, org: OrgWithKey) -> str:
    h = auth(org.key)
    p = api.post("/v1/projects", json={"name": "p", "engagement_type": "red_team"}, headers=h)
    assert p.status_code == 201, p.text
    body = {
        "project_id": p.json()["data"]["id"],
        "name": "chat",
        "connector_type": "llm.openai_compatible",
        "config": {"base_url": "https://api.example.com/v1", "model": "m-1"},
        "credential": PLANTED,
    }
    r = api.post("/v1/connectors", json=body, headers=h)
    assert r.status_code == 201, r.text
    cid = str(r.json()["data"]["id"])
    assert api.get(f"/v1/connectors/{cid}", headers=h).status_code == 200
    return cid


# ---------------------------------------------------------------- the endpoint


def test_metrics_disabled_without_token(
    api: TestClient, monkeypatch: pytest.MonkeyPatch, settings_for_db: Any
) -> None:
    monkeypatch.delenv("GOJETA_METRICS_TOKEN", raising=False)
    get_settings.cache_clear()
    r = api.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "NOT_FOUND"
    assert "/metrics" not in api.get("/v1/openapi.json").json()["paths"]


@pytest.mark.parametrize(
    "header",
    [None, "Bearer wrong", f"Basic {TOKEN}", f"Bearer {TOKEN}x", f"bearer{TOKEN}", "Bearer "],
)
def test_metrics_requires_bearer(api_m: TestClient, header: str | None) -> None:
    headers = {} if header is None else {"Authorization": header}
    r = api_m.get("/metrics", headers=headers)
    assert r.status_code == 401
    assert "http_requests_total" not in r.text


def test_request_metrics_use_route_template(api_m: TestClient, mint_org: MintOrg) -> None:
    before = scrape(api_m)
    route = "/v1/connectors/{connector_id}"
    start = value(before, "http_requests_total", route=route, method="GET", status_class="2xx")
    org = mint_org(scopes=SCOPES)
    make_connector(api_m, org)
    api_m.get("/v1/connectors/con_doesnotexist", headers=auth(org.key))  # 404, same template
    api_m.get("/v1/no/such/path")
    after = scrape(api_m)
    assert value(after, "http_requests_total", route=route, method="GET", status_class="2xx") == (
        start + 1
    )
    assert value(after, "http_requests_total", route=route, method="GET", status_class="4xx") >= 1
    assert value(after, "http_requests_total", route="unmatched", status_class="4xx") >= 1
    assert value(after, "http_request_duration_seconds_count", route=route, method="GET") >= 2
    assert not any("con_doesnotexist" in str(lab) for _, lab, _ in samples(after))


def test_metrics_labels_are_bounded_and_tenant_free(api_m: TestClient, mint_org: MintOrg) -> None:
    for _ in range(2):
        make_connector(api_m, mint_org(scopes=SCOPES))
    text = scrape(api_m)
    assert PLANTED not in text
    for name, labels, _ in samples(text):
        for key, label in labels.items():
            assert not ID_LABEL.match(label), (name, key, label)
            assert "://" not in label, (name, key, label)
            assert "@" not in label, (name, key, label)
    assert {lab["stream"] for n, lab, _ in samples(text) if n == "queue_depth"} >= {
        "jobs:dead",
        "results",
    }


# ---------------------------------------------------------------- worker and services


@pytest.fixture
def env(redis_client: redis.Redis) -> Env:
    app = make_app("echo")
    return make_env(redis_client, app)


def test_worker_job_metrics_increment(env: Env) -> None:
    def count(outcome: str) -> float:
        return metrics.JOBS_PROCESSED.labels("connector.validate", outcome)._value.get()

    def observed() -> float:
        return sum(
            s.value
            for f in metrics.REGISTRY.collect()
            if f.name == "job_duration_seconds"
            for s in f.samples
            if s.name.endswith("_count") and s.labels.get("job_type") == "connector.validate"
        )

    completed, failed, durations = count("completed"), count("failed"), observed()
    enqueue(env, envelope(env))
    assert run_once(env) is not None
    enqueue(env, envelope(env, credential="sk-wrong"))
    assert run_once(env) is not None
    assert count("completed") == completed + 1
    assert count("failed") == failed + 1
    assert observed() == durations + 2


def test_worker_dead_letter_counts_as_rejected(env: Env) -> None:
    from gojeta.common.jobs.protocol import SignedJob
    from gojeta.common.jobs.signing import sign_job

    before = metrics.JOBS_PROCESSED.labels("unknown", "rejected")._value.get()
    job = envelope(env)
    good = sign_job(job, private_key=env.signing, key_id="k1")
    forged = SignedJob(envelope_b64=good.envelope_b64, key_id="k1", signature="A" * 86)
    enqueue(env, job, forged)
    assert run_once(env) is None
    assert metrics.JOBS_PROCESSED.labels("unknown", "rejected")._value.get() == before + 1


def test_service_event_counters_are_exposed() -> None:
    from prometheus_client import CollectorRegistry, generate_latest

    counts: Counter[str] = Counter()
    registry = CollectorRegistry()
    registry.register(metrics.EventCounterCollector("ingestor", counts, results=True))
    counts["applied"] += 2
    counts["unknown_job"] += 1
    counts["discarded:superseded"] += 3
    counts["Bad Label!"] += 1  # never exported
    text = generate_latest(registry).decode()
    assert value(text, "service_events_total", service="ingestor", event="applied") == 2
    assert value(text, "results_dropped_total", reason="unknown_job") == 1
    assert value(text, "results_dropped_total", reason="superseded") == 3
    assert "Bad Label" not in text


def test_queue_depth_collector_survives_redis_errors() -> None:
    from prometheus_client import CollectorRegistry, generate_latest

    def broken() -> dict[str, int]:
        raise redis.ConnectionError("down")

    registry = CollectorRegistry()
    registry.register(metrics.QueueDepthCollector(broken, ["results"]))
    assert "queue_depth{" not in generate_latest(registry).decode()
    ok = CollectorRegistry()
    ok.register(metrics.QueueDepthCollector(lambda: {"results": 4, "evil": 1}, ["results"]))
    text = generate_latest(ok).decode()
    assert value(text, "queue_depth", stream="results") == 4
    assert "evil" not in text


def test_queue_depth_collector_logs_a_warning_on_failure(caplog: pytest.LogCaptureFixture) -> None:
    from prometheus_client import CollectorRegistry, generate_latest

    def denied() -> dict[str, int]:
        raise redis.exceptions.NoPermissionError("NOPERM SECRET-ish detail")

    registry = CollectorRegistry()
    registry.register(metrics.QueueDepthCollector(denied, ["results"]))
    with caplog.at_level(logging.WARNING, logger="gojeta.common.metrics"):
        generate_latest(registry)
    (record,) = [r for r in caplog.records if r.name == "gojeta.common.metrics"]
    assert record.levelno == logging.WARNING
    assert getattr(record, "error", None) == "NoPermissionError"
    assert "SECRET-ish" not in caplog.text


def test_scrape_queue_uses_a_short_socket_timeout() -> None:
    from gojeta.api.routes import metrics as route

    q = route._queue_for("redis://scrape-timeout-test:6379/0")  # never connects
    kwargs = q._r.connection_pool.connection_kwargs
    assert 0 < kwargs["socket_timeout"] <= 2
    assert 0 < kwargs["socket_connect_timeout"] <= 2
