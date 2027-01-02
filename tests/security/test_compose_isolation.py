"""Worker container isolation (M4 Task 7). Runs against a live Compose stack.

Skipped unless GOJETA_COMPOSE_TEST=1. Start the stack first:

    docker compose build worker && docker compose up -d --wait postgres redis
    python -m gojeta.cli db-bootstrap && alembic upgrade head
    docker compose up -d --wait worker api scheduler ingestor
    GOJETA_COMPOSE_TEST=1 pytest -m compose tests/security/test_compose_isolation.py

Every probe runs *inside* a service container (`docker compose exec`, or a one-off
`docker compose run` for the ingestor), as that service's user and Redis ACL user. A service
that is not running skips its tests locally and fails them in CI (GITHUB_ACTIONS).

Artefacts: each run leaves one `jobs:dead` entry (reason `compose_probe`, probe IDs), the
`jobs:compose-probe` stream, a `compose-probe` group on `results` and TTL'd `limits:ath:probe*`
counters. No service user can delete them (by design); CI tears the stack down with `down -v`.
In a long-lived local stack they show in `queue_depth{stream="jobs:dead"}`; clear them with the
admin user if needed.
Raw-socket reachability of the metadata IP is a deployment control (a DOCKER-USER firewall rule,
docs/operations/worker-isolation.md), so it is checked here only at the SafeHttpClient layer.
"""

import json
import os
import subprocess
import textwrap
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from functools import cache
from typing import Any

import pytest

pytestmark = [
    pytest.mark.compose,
    pytest.mark.skipif(
        os.environ.get("GOJETA_COMPOSE_TEST") != "1", reason="needs GOJETA_COMPOSE_TEST=1"
    ),
]

_PROBE = textwrap.dedent(
    r"""
    import asyncio, json, os, socket, struct

    out = {}
    out["uid"] = os.getuid()
    try:
        open("/x", "w").close()
        out["rootfs_writable"] = True
    except OSError:
        out["rootfs_writable"] = False
    try:
        with open("/tmp/probe", "w") as f:
            f.write("ok")
        out["tmp_writable"] = True
    except OSError:
        out["tmp_writable"] = False
    out["db_env"] = sorted(
        k for k in os.environ if k in ("DATABASE_URL", "DATABASE_ADMIN_URL",
                                       "MIGRATION_DATABASE_URL", "GOJETA_APP_DB_PASSWORD",
                                       "GOJETA_OWNER_DB_PASSWORD", "POSTGRES_PASSWORD")
    )
    with open("/proc/self/status") as f:
        caps = [l.split()[1] for l in f if l.startswith(("CapEff", "CapBnd"))]
    out["caps"] = caps
    with open("/proc/self/status") as f:
        out["no_new_privs"] = any(l.split() == ["NoNewPrivs:", "1"] for l in f)

    def gateway():
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if parts[1] == "00000000":
                    return socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
        return None

    gw = gateway()
    out["gateway"] = gw

    def connects(host, port):
        try:
            with socket.create_connection((host, port), timeout=3):
                return True
        except OSError:
            return False

    targets = [("postgres", 5432), ("host.docker.internal", 5432)]
    if gw:
        targets += [(gw, 5432), (gw, 6379)]
    out["connects"] = {f"{h}:{p}": connects(h, p) for h, p in targets}
    out["redis_reachable"] = connects("redis", 6379)

    import redis
    r = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True,
                             socket_timeout=3, socket_connect_timeout=3)
    def attempt(fn):
        try:
            fn()
            return "ok"
        except redis.exceptions.NoPermissionError:
            return "noperm"
        except redis.RedisError as e:
            return type(e).__name__
    out["redis"] = {
        "xlen_jobs": attempt(lambda: r.xlen("jobs:connector.validate")),
        "get_killswitch": attempt(lambda: r.get("killswitch:global")),
        "del_killswitch": attempt(lambda: r.delete("killswitch:global")),
        "set_killswitch": attempt(lambda: r.set("killswitch:global", "0")),
        "set_revoked": attempt(lambda: r.set("revoked:ath:x", "0")),
        "config_get": attempt(lambda: r.config_get("maxmemory")),
        "keys": attempt(lambda: r.keys("*")),
        "flushdb": attempt(lambda: r.flushdb()),
        "eval_del": attempt(lambda: r.eval("return redis.call('DEL', KEYS[1])", 1,
                                           "killswitch:global")),
    }

    from gojeta.common.net import SafeHttpClient
    from gojeta.common.net.errors import TargetNotAllowedError

    async def metadata():
        client = SafeHttpClient.for_cloud()
        try:
            await client.request("GET", "http://169.254.169.254/")
            return "reached"
        except TargetNotAllowedError:
            return "TargetNotAllowedError"
        except Exception as e:
            return type(e).__name__
    out["metadata_safe_http"] = asyncio.run(metadata())

    # The metrics server listens only on the worker's internal `queue` address.
    queue_ip = socket.gethostbyname("worker-queue")
    other_ips = set()
    with open("/proc/net/fib_trie") as f:
        lines = f.read().splitlines()
    for i, line in enumerate(lines):
        if "/32 host LOCAL" in line and i > 0:
            other_ips.add(lines[i - 1].split()[-1])
    other_ips.discard(queue_ip)
    out["metrics_on_queue"] = connects(queue_ip, 9100)
    out["metrics_elsewhere"] = {ip: connects(ip, 9100) for ip in sorted(other_ips)}
    print(json.dumps(out))
    """
)


@cache
def probe() -> dict[str, Any]:
    proc = subprocess.run(
        ["docker", "compose", "exec", "-T", "worker", "python", "-I", "-c", _PROBE],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])  # type: ignore[no-any-return]


def test_worker_runs_as_unprivileged_user() -> None:
    p = probe()
    assert p["uid"] == 10001
    assert p["no_new_privs"] is True
    assert all(int(c, 16) == 0 for c in p["caps"]), p["caps"]


def test_worker_root_filesystem_is_read_only() -> None:
    p = probe()
    assert p["rootfs_writable"] is False
    assert p["tmp_writable"] is True


def test_worker_has_no_database_credentials() -> None:
    assert probe()["db_env"] == []


def test_worker_cannot_reach_postgres() -> None:
    p = probe()
    assert p["gateway"], "worker should have a default route (egress network)"
    assert p["connects"] == dict.fromkeys(p["connects"], False), p["connects"]


def test_worker_reaches_redis_only_with_its_own_grants() -> None:
    p = probe()
    assert p["redis_reachable"] is True
    r = p["redis"]
    assert r["xlen_jobs"] == "ok"
    assert r["get_killswitch"] == "ok"
    for denied in (
        "del_killswitch",
        "set_killswitch",
        "set_revoked",
        "config_get",
        "keys",
        "flushdb",
        "eval_del",
    ):
        assert r[denied] == "noperm", (denied, r[denied])


def test_safe_http_refuses_metadata_ip() -> None:
    assert probe()["metadata_safe_http"] == "TargetNotAllowedError"


def test_worker_metrics_listen_only_on_the_queue_network() -> None:
    p = probe()
    assert p["metrics_on_queue"] is True
    assert p["metrics_elsewhere"], "expected loopback and the egress address to be probed"
    assert not any(p["metrics_elsewhere"].values()), p["metrics_elsewhere"]


# Real code paths under each service's ACL user (review finding T7-C1): every redis-py
# pipeline() sends MULTI/EXEC, so single-command probes are not enough. The probe patches the
# queue onto a job stream (`jobs:compose-probe`) and a results consumer group (`compose-probe`)
# that the running worker and ingestor never read, so they cannot steal the probe's entries.
_PATHS_PROBE = textwrap.dedent(
    r"""
    import json, os, sys
    from datetime import UTC, datetime, timedelta

    import redis

    from gojeta.common.jobs import queue as q
    from gojeta.common.jobs.protocol import JobLimits, JobResult, SignedJob

    role, run = sys.argv[1], sys.argv[2]
    PROBE = "compose-probe"
    q.JOB_TYPES = (PROBE,)
    q.INGESTOR_GROUP = PROBE
    r = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True, socket_timeout=5)
    queue = q.RedisStreamsQueue(r)
    now = datetime.now(UTC)
    out = {}

    def attempt(fn):
        try:
            fn()
            return "ok"
        except redis.exceptions.NoPermissionError:
            return "noperm"
        except redis.exceptions.ResponseError as e:
            if "ACL failure" in str(e):  # a command refused inside a Lua script
                return "noperm"
            return f"{type(e).__name__}: {e}"[:300]
        except Exception as e:  # report, do not hide, any other failure
            return f"{type(e).__name__}: {e}"[:300]

    def denials(keys):
        return {name: attempt(fn) for name, fn in keys.items()}

    common_denials = {
        "set_results": lambda: r.set("results", "x"),
        "del_results": lambda: r.delete("results"),
        "expire_jobs": lambda: r.expire("jobs:connector.validate", 0),
        "set_jobs": lambda: r.set("jobs:connector.validate", "x"),
        "del_jobs": lambda: r.delete("jobs:connector.validate"),
        "xtrim_results": lambda: r.xtrim("results", 0),
        "eval_set_results": lambda: r.eval("return redis.call('SET', 'results', 'x')", 0),
        "set_limits": lambda: r.set(f"limits:ath:probe{run}:requests", "0"),
        "del_limits": lambda: r.delete(f"limits:ath:probe{run}:requests"),
        "del_nonce": lambda: r.delete(f"nonce:probe{run}"),
        "del_revoked": lambda: r.delete("revoked:ath:probe"),
        "del_killswitch_global": lambda: r.delete("killswitch:global"),
        "config_get": lambda: r.config_get("maxmemory"),
        "flushdb": lambda: r.flushdb(),
        "keys": lambda: r.keys("*"),
    }

    if role == "enqueue":
        signed = SignedJob(envelope_b64="e30", key_id="probe", signature="AA")
        for suffix in sys.argv[3].split(","):
            out[suffix] = attempt(lambda: queue.enqueue(
                signed, job_id=f"job_{run}_{suffix}", job_type=PROBE, organisation_id="org_probe"
            ))
        out["queue_depths"] = attempt(queue.queue_depths)
    elif role == "control":
        from gojeta.control_plane.jobs.dispatcher import _CLEAR_SUSPEND, killswitch_key
        key = killswitch_key(f"probe{run}")
        out["set_killswitch"] = attempt(lambda: r.set(key, "suspended", nx=True))
        out["clear_suspend"] = attempt(lambda: r.eval(_CLEAR_SUSPEND, 1, key))
        out["set_revoked"] = attempt(lambda: r.set(f"revoked:ath:probe{run}", "1", ex=5))
        out["set_nonce"] = attempt(lambda: r.set(f"nonce:probe{run}", "1", ex=5))
        # XADD with MAXLEN/MINID empties a stream: only the job streams a user writes may be
        # XADDed to, never results or jobs:dead.
        trims = {
            "xadd_trim_results": lambda: r.xadd("results", {"x": "1"}, maxlen=0),
            "xadd_trim_dead": lambda: r.xadd("jobs:dead", {"x": "1"}, maxlen=0),
            "xadd_minid_results": lambda: r.xadd("results", {"x": "1"}, minid="9999999999999"),
        }
        if sys.argv[3:] == ["scheduler"]:  # the scheduler writes only connector.health jobs
            trims["xadd_trim_validate"] = lambda: r.xadd(
                "jobs:connector.validate", {"x": "1"}, maxlen=0
            )
            trims["xadd_trim_test_execute"] = lambda: r.xadd(
                "jobs:test.execute", {"x": "1"}, maxlen=0
            )
        else:  # the api writes connector.validate and (M6) test.execute jobs
            trims["xadd_trim_health"] = lambda: r.xadd(
                "jobs:connector.health", {"x": "1"}, maxlen=0
            )
        out["denied"] = denials({**common_denials, **trims})
    elif role == "worker":
        wanted = set(sys.argv[3].split(","))
        jobs = {}
        for _ in range(50):
            if not wanted - jobs.keys():
                break
            try:
                c = queue.claim(f"probe-{run}", 500)
            except Exception as e:
                jobs["claim"] = f"{type(e).__name__}: {e}"[:300]
                break
            if c is None:
                break
            suffix = c.job_id.removeprefix(f"job_{run}_")
            if suffix.startswith("dead"):
                status = attempt(lambda: queue.dead_letter(c, "compose_probe"))
            else:
                status = attempt(lambda: queue.ack(c))  # also clears leftovers of older runs
            if suffix in wanted:
                jobs[suffix] = status
        out["jobs"] = jobs
        # claim() hands back extra entries of a multi-stream read with XCLAIM (JUSTID).
        out["release"] = attempt(lambda: r.xclaim(
            q._job_stream(PROBE), q.WORKER_GROUP, f"probe-{run}", 0, ["0-1"],
            idle=1, retrycount=0, justid=True,
        ))
        res = JobResult(
            job_id=f"job_{run}_result", status="failed", error_code="compose_probe", result={},
            runner_identity="compose-probe", runner_version="0", started_at=now, finished_at=now,
        )
        out["post_result"] = attempt(lambda: queue.post_result(
            res, organisation_id="org_probe", job_type="connector.validate"
        ))
        nonces = q.NonceStore(r)
        out["nonce"] = attempt(lambda: (
            nonces.claim_once(f"nonce:probe{run}", "m", 60), nonces.get(f"nonce:probe{run}")
        ))
        from gojeta.execution import worker as w
        limits = JobLimits(
            max_requests=5, max_tokens=100, rate_limit_per_minute=100, max_concurrency=1,
            deadline_s=10, target_allowlist=[], valid_until=now + timedelta(hours=1),
            max_requests_total=100, max_tokens_total=1000,
        )
        guard = w.AuthorisedLimitGuard(limits, authorisation_id=f"probe{run}", redis_client=r)
        out["charge_request"] = attempt(guard.charge_request)
        out["charge_tokens"] = attempt(lambda: guard.charge_tokens(10))
        slot = f"limits:ath:probe{run}:inflight"
        out["take_slot"] = attempt(lambda: r.eval(w._TAKE_SLOT_LUA, 1, slot, 60))
        out["release_slot"] = attempt(lambda: r.eval(w._RELEASE_SLOT_LUA, 1, slot))
        out["switches"] = attempt(lambda: r.mget(
            ["killswitch:global", "killswitch:connector:probe", "revoked:ath:probe"]
        ))
        out["denied"] = denials({
            **common_denials,
            "set_killswitch": lambda: r.set("killswitch:global", "0"),
            "set_revoked": lambda: r.set("revoked:ath:probe", "0"),
            "expire_results": lambda: r.expire("results", 0),
            "incr_results": lambda: r.incr("results"),
            "set_dead_stream": lambda: r.set("jobs:dead", "x"),
            # The worker XADDs only to results and jobs:dead.
            "xadd_trim_validate": lambda: r.xadd("jobs:connector.validate", {"x": "1"}, maxlen=0),
            "xadd_trim_health": lambda: r.xadd("jobs:connector.health", {"x": "1"}, maxlen=0),
            "xadd_minid_test_execute": lambda: r.xadd(
                "jobs:test.execute", {"x": "1"}, minid="9999999999999"
            ),
            # XCLAIM only on job streams: never take over the ingestors' results entries.
            "xclaim_results": lambda: r.xclaim(
                "results", "ingestors", "probe", 0, ["0-1"], justid=True
            ),
        })
        out["denied"].pop("del_nonce")  # checked below with a key the worker set
        out["denied"]["del_nonce"] = attempt(lambda: r.delete(f"nonce:probe{run}"))
    elif role == "ingestor":
        target, found = f"job_{run}_result", "missing"
        try:
            for _ in range(50):
                batch = queue.read_results(f"probe-{run}", 500)
                if not batch:
                    break
                for entry_id, result, _meta in batch:
                    if result.job_id == target:
                        queue.result_deliveries(entry_id)
                        queue.ack_result(entry_id)
                        found = "ok"
                    else:  # not ours: leave the entry for the real ingestor
                        r.xack(q.RESULTS_STREAM, q.INGESTOR_GROUP, entry_id)
                if found == "ok":
                    break
        except redis.exceptions.NoPermissionError:
            found = "noperm"
        except Exception as e:
            found = f"{type(e).__name__}: {e}"[:300]
        out["read_ack_result"] = found
        out["denied"] = denials({
            **common_denials,
            "xadd_results": lambda: r.xadd("results", {"x": "1"}),
            "set_killswitch": lambda: r.set("killswitch:global", "0"),
            # On job streams the ingestor may only create its groups (_ensure_groups).
            "xadd_jobs": lambda: r.xadd("jobs:connector.validate", {"x": "1"}, maxlen=0),
            "xdel_jobs": lambda: r.xdel("jobs:connector.validate", "0-1"),
            "xack_jobs": lambda: r.xack("jobs:connector.validate", "workers", "0-1"),
            "xpending_jobs": lambda: r.xpending("jobs:connector.validate", "workers"),
            "xautoclaim_jobs": lambda: r.xautoclaim(
                "jobs:connector.validate", "workers", "probe", 0, "0-0", count=1
            ),
            "xreadgroup_jobs": lambda: r.xreadgroup(
                "workers", "probe", {"jobs:connector.validate": ">"}, count=1
            ),
            "xlen_jobs": lambda: r.xlen("jobs:connector.validate"),
            "xclaim_jobs": lambda: r.xclaim(
                "jobs:connector.validate", "workers", "probe", 0, ["0-1"], justid=True
            ),
        })
    print(json.dumps(out))
    """
)


def _in_ci() -> bool:
    return bool(os.environ.get("GITHUB_ACTIONS"))


def _running(service: str) -> bool:
    proc = subprocess.run(
        ["docker", "compose", "ps", "--status", "running", "--services"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return service in proc.stdout.split()


def _require(service: str) -> None:
    """Skip locally when a service is down; in CI a missing service is a failure."""
    if not _running(service):
        if _in_ci():
            pytest.fail(f"{service} is not running")
        pytest.skip(f"{service} is not running")


def _python(cmd: list[str], code: str, *args: str) -> dict[str, Any]:
    proc = subprocess.run(
        [*cmd, "python", "-I", "-c", code, *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])  # type: ignore[no-any-return]


def _exec(service: str, *args: str) -> dict[str, Any]:
    _require(service)
    return _python(["docker", "compose", "exec", "-T", service], _PATHS_PROBE, *args)


@contextmanager
def _ingestor_paused() -> Iterator[None]:
    """Pause the running ingestor: otherwise it would apply and delete the probe result before
    the probe's consumer group reads it."""
    paused = _running("ingestor")
    if paused:
        subprocess.run(["docker", "compose", "pause", "ingestor"], check=True, timeout=60)
    try:
        yield
    finally:
        if paused:
            subprocess.run(["docker", "compose", "unpause", "ingestor"], check=True, timeout=60)


@cache
def job_cycle() -> dict[str, dict[str, Any]]:
    run = uuid.uuid4().hex[:12]
    one_off_ingestor = ["docker", "compose", "run", "--rm", "--no-deps", "-T", "ingestor"]
    with _ingestor_paused():
        return {
            "api": _exec("api", "enqueue", run, "ack1,dead1"),
            "scheduler": _exec("scheduler", "enqueue", run, "ack2"),
            "worker": _exec("worker", "worker", run, "ack1,dead1,ack2"),
            "ingestor": _python(one_off_ingestor, _PATHS_PROBE, "ingestor", run),
        }


def test_job_cycle_runs_under_each_service_acl() -> None:
    c = job_cycle()
    assert c["api"] == {"ack1": "ok", "dead1": "ok", "queue_depths": "ok"}
    assert c["scheduler"] == {"ack2": "ok", "queue_depths": "ok"}
    w = c["worker"]
    assert w["jobs"] == {"ack1": "ok", "dead1": "ok", "ack2": "ok"}
    for path in (
        "release",
        "post_result",
        "nonce",
        "charge_request",
        "charge_tokens",
        "take_slot",
        "release_slot",
        "switches",
    ):
        assert w[path] == "ok", (path, w[path])
    assert c["ingestor"]["read_ack_result"] == "ok"


def test_worker_cannot_replace_or_delete_streams_or_markers() -> None:
    denied = job_cycle()["worker"]["denied"]
    assert denied == dict.fromkeys(denied, "noperm"), denied


def test_ingestor_redis_user_cannot_write_or_delete_keys() -> None:
    denied = job_cycle()["ingestor"]["denied"]
    assert denied == dict.fromkeys(denied, "noperm"), denied


def test_api_redis_user_has_only_control_plane_grants() -> None:
    r = _exec("api", "control", uuid.uuid4().hex[:12])
    assert {k: r[k] for k in ("set_killswitch", "clear_suspend", "set_revoked")} == dict.fromkeys(
        ("set_killswitch", "clear_suspend", "set_revoked"), "ok"
    )
    assert r["set_nonce"] == "noperm"
    assert r["denied"] == dict.fromkeys(r["denied"], "noperm"), r["denied"]


def test_scheduler_redis_user_cannot_touch_switches_or_revocation_markers() -> None:
    r = _exec("scheduler", "control", uuid.uuid4().hex[:12], "scheduler")
    assert (r["set_killswitch"], r["clear_suspend"], r["set_revoked"], r["set_nonce"]) == (
        "noperm",
        "noperm",
        "noperm",
        "noperm",
    )
    assert r["denied"] == dict.fromkeys(r["denied"], "noperm"), r["denied"]


# Redis holds safety state the worker enforces (kill switches, revocation markers, cumulative
# budgets, the nonce and grant stores), so it must survive a restart (review finding I4).
def _redis_admin(*args: str) -> str:
    _require("redis")
    proc = subprocess.run(
        [
            "docker", "compose", "exec", "-T", "redis", "sh", "-c",
            'REDISCLI_AUTH="$REDIS_ADMIN_PASSWORD" exec redis-cli --user admin "$@"', "sh", *args,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr[-2000:]
    return proc.stdout


def test_redis_persists_safety_state_with_aof() -> None:
    def config(name: str) -> str:
        return _redis_admin("CONFIG", "GET", name).split()[1]

    assert config("appendonly") == "yes"
    assert config("appendfsync") == "everysec"
    assert config("dir") == "/data"
    cid = subprocess.run(
        ["docker", "compose", "ps", "-q", "redis"],
        capture_output=True, text=True, timeout=60, check=True,
    ).stdout.strip()  # fmt: skip
    mounts = json.loads(
        subprocess.run(
            ["docker", "inspect", "-f", "{{json .Mounts}}", cid],
            capture_output=True, text=True, timeout=60, check=True,
        ).stdout
    )  # fmt: skip
    data = [m for m in mounts if m["Destination"] == "/data"]
    assert data and data[0]["Type"] == "volume", mounts
    assert data[0]["Name"].endswith("redisdata"), data
