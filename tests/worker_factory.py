"""Builders for worker tests: an in-process Worker wired to an ASGI fake target."""

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import redis
from fixtures.targets.fake_openai import DEFAULT_KEY
from job_factory import make_limits
from starlette.applications import Starlette

from gojeta.common.ids import new_id
from gojeta.common.jobs.grants import (
    generate_x25519_keypair,
    load_x25519_private_key,
    load_x25519_public_key,
    seal_credential,
)
from gojeta.common.jobs.protocol import (
    AllowlistEntry,
    ConnectorRef,
    JobEnvelope,
    JobResult,
    SignedJob,
    new_nonce,
)
from gojeta.common.jobs.queue import DEAD_STREAM, RESULTS_STREAM, NonceStore, RedisStreamsQueue
from gojeta.common.jobs.signing import generate_keypair, load_private_key, sign_job
from gojeta.common.net import HttpPolicy, SafeHttpClient
from gojeta.execution.worker import Worker

HOST = "fake-openai.test"
BASE = f"https://{HOST}/v1"
FAKE_IP = "203.0.113.10"


@dataclass
class Env:
    r: redis.Redis
    queue: RedisStreamsQueue
    worker: Worker
    signing: Any
    worker_public: Any
    app: Starlette
    clock: list[datetime]


async def _no_sleep(_: float) -> None:
    return None


def _http_for(app: Starlette) -> SafeHttpClient:
    async def resolver(host: str, port: int) -> list[str]:
        if host == HOST:
            return [FAKE_IP]
        raise AssertionError("unexpected host")

    return SafeHttpClient.for_cloud(
        HttpPolicy(max_redirects=0), resolver=resolver, transport=httpx.ASGITransport(app=app)
    )


def make_env(r: redis.Redis, app: Starlette, **worker_kw: Any) -> Env:
    sk, _ = generate_keypair()
    wsk, wpk = generate_x25519_keypair()
    signing = load_private_key(sk)
    queue = RedisStreamsQueue(r)
    clock = [datetime.now(UTC)]
    worker = Worker(
        queue,
        NonceStore(r),
        r,
        verify_keys={"k1": signing.public_key()},
        worker_private_key=load_x25519_private_key(wsk),
        consumer="w-test",
        http_factory=lambda: _http_for(app),
        clock=lambda: clock[0],
        sleep=_no_sleep,
        watch_interval_s=0.05,
        **worker_kw,
    )
    return Env(r, queue, worker, signing, load_x25519_public_key(wpk), app, clock)


def envelope(e: Env, **over: Any) -> JobEnvelope:
    now = e.clock[0]
    job_id = over.pop("job_id", new_id("job"))
    credential = over.pop("credential", DEFAULT_KEY)
    limits = over.pop(
        "limits",
        make_limits(
            target_allowlist=[AllowlistEntry(scheme="https", host=HOST, path_prefix="/v1")],
            valid_until=now + timedelta(days=1),
            max_requests=10,
        ),
    )
    data: dict[str, Any] = {
        "job_id": job_id,
        "job_type": "connector.validate",
        "organisation_id": "org_01J0000000000000000000000A",
        "project_id": "prj_01J0000000000000000000000A",
        "authorisation_id": new_id("ath"),
        "authorisation_sha256": "a" * 64,
        "connector": ConnectorRef(
            connector_type="llm.openai_compatible",
            connector_version="1.0.0",
            config={"base_url": BASE, "model": "fake-model"},
        ),
        "credential_grant": None
        if credential is None
        else seal_credential(credential.encode(), worker_public_key=e.worker_public, job_id=job_id),
        "payload": {"connector_id": new_id("con")},
        "limits": limits,
        "evidence_uploads": [],
        "issued_at": now,
        "expires_at": now + timedelta(minutes=10),
        "nonce": new_nonce(),
    }
    data.update(over)
    return JobEnvelope(**data)


def enqueue(e: Env, env_: JobEnvelope, signed: SignedJob | None = None) -> str:
    signed = signed or sign_job(env_, private_key=e.signing, key_id="k1")
    return e.queue.enqueue(
        signed, job_id=env_.job_id, job_type=env_.job_type, organisation_id=env_.organisation_id
    )


def run_once(e: Env) -> JobResult | None:
    return asyncio.run(e.worker.run_once(block_ms=10))


def results(e: Env) -> list[JobResult]:
    return [JobResult.model_validate_json(f["data"]) for _, f in e.r.xrange(RESULTS_STREAM)]


def dead(e: Env) -> list[dict[str, str]]:
    return [f for _, f in e.r.xrange(DEAD_STREAM)]


def chat_requests(app: Starlette) -> int:
    return sum(1 for m, p, *_ in app.state.requests if p.endswith("/chat/completions"))
