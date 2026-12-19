"""The worker as a real OS process: production entry point and the test launcher."""

import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import redis
from job_factory import make_limits
from worker_factory import Env, enqueue, envelope, make_env

from gojeta.common.jobs.grants import generate_x25519_keypair, load_x25519_public_key
from gojeta.common.jobs.protocol import (
    AllowlistEntry,
    ConnectorRef,
    JobResult,
    SignedJob,
    b64url_encode,
)
from gojeta.common.jobs.queue import DEAD_STREAM, RESULTS_STREAM
from gojeta.common.jobs.signing import generate_keypair, load_private_key, sign_job

ROOT = Path(__file__).resolve().parents[2]
TIMEOUT_S = 20


def _redis_url(r: redis.Redis) -> str:
    kw = r.connection_pool.connection_kwargs
    auth = ""
    if kw.get("password"):
        auth = f"{kw.get('username') or ''}:{kw['password']}@"
    return f"redis://{auth}{kw.get('host', 'localhost')}:{kw.get('port', 6379)}/{kw.get('db', 0)}"


class Proc:
    def __init__(self, e: Env, args: list[str], env: dict[str, str], cwd: Path) -> None:
        self.e = e
        self.p = subprocess.Popen(
            [sys.executable, *args],
            env=env,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def stop(self) -> tuple[int, str]:
        if self.p.poll() is None:
            self.p.terminate()
        try:
            _, err = self.p.communicate(timeout=TIMEOUT_S)
        except subprocess.TimeoutExpired:
            self.p.kill()
            _, err = self.p.communicate()
        return self.p.returncode, err


@pytest.fixture
def keyed(redis_client: redis.Redis, tmp_path: Path) -> Iterator[tuple[Env, dict[str, str]]]:
    sk, pk = generate_keypair()
    wsk, wpk = generate_x25519_keypair()
    from fixtures.targets.fake_openai import make_app

    e = make_env(redis_client, make_app("echo"))
    e.signing = load_private_key(sk)
    e.worker_public = load_x25519_public_key(wpk)
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'tests'}",
        "REDIS_URL": _redis_url(redis_client),
        "GOJETA_JOB_VERIFY_KEYS": f"k1={pk}",
        "GOJETA_WORKER_JOB_PRIVATE_KEY": wsk,
    }
    yield e, env


def _wait(r: redis.Redis, stream: str) -> list[dict[str, Any]]:
    end = time.monotonic() + TIMEOUT_S
    while time.monotonic() < end:
        entries = [f for _, f in r.xrange(stream)]
        if entries:
            return entries
        time.sleep(0.1)
    raise AssertionError(f"nothing on {stream} within {TIMEOUT_S}s")


def test_launcher_process_validates_against_fake_target(
    keyed: tuple[Env, dict[str, str]], tmp_path: Path
) -> None:
    e, env = keyed
    proc = Proc(e, [str(ROOT / "tests" / "worker_proc.py")], env, tmp_path)
    try:
        enqueue(e, envelope(e))
        res = JobResult.model_validate_json(_wait(e.r, RESULTS_STREAM)[0]["data"])
    finally:
        code, err = proc.stop()
    assert res.status == "completed", err
    assert res.result["validation"]["ok"] is True and "chat" in res.result["capabilities"]
    assert code == 0, err  # SIGTERM stops it cleanly


def test_production_entry_point_dead_letters_tampered_and_blocks_loopback(
    keyed: tuple[Env, dict[str, str]], tmp_path: Path
) -> None:
    e, env = keyed
    proc = Proc(e, ["-m", "gojeta.execution.worker"], env, tmp_path)
    try:
        good = envelope(e)
        signed = sign_job(good, private_key=e.signing, key_id="k1")
        tampered = SignedJob(
            envelope_b64=b64url_encode(b'{"job_id":"job_x"}'),
            key_id="k1",
            signature=signed.signature,
        )
        enqueue(e, good, tampered)
        dead = _wait(e.r, DEAD_STREAM)
        assert [d["reason"] for d in dead] == ["bad_signature"]
        loopback = envelope(
            e,
            connector=ConnectorRef(
                connector_type="llm.openai_compatible",
                connector_version="1.0.0",
                config={"base_url": "https://127.0.0.1/v1", "model": "m"},
            ),
            limits=make_limits(
                target_allowlist=[
                    AllowlistEntry(scheme="https", host="127.0.0.1", path_prefix="/v1")
                ],
                valid_until=e.clock[0] + timedelta(days=1),
            ),
        )
        enqueue(e, loopback)
        res = JobResult.model_validate_json(_wait(e.r, RESULTS_STREAM)[0]["data"])
    finally:
        code, err = proc.stop()
    assert res.job_id == loopback.job_id
    assert res.status == "failed" and res.error_code == "TargetNotAllowed", err
    assert all(f.get("job_id") != good.job_id for _, f in e.r.xrange(RESULTS_STREAM))
    assert code == 0, err


@pytest.mark.parametrize("value", ["postgresql://u:p@db/x", ""])
@pytest.mark.parametrize("var", ["DATABASE_URL", "DATABASE_ADMIN_URL", "MIGRATION_DATABASE_URL"])
def test_worker_refuses_database_env(
    keyed: tuple[Env, dict[str, str]], tmp_path: Path, var: str, value: str
) -> None:
    _, env = keyed
    p = subprocess.run(
        [sys.executable, "-m", "gojeta.execution.worker"],
        check=False,
        env=env | {var: value},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_S,
    )
    assert p.returncode != 0
    assert "worker must not have database access" in p.stderr
    assert "u:p@db" not in p.stderr + p.stdout
