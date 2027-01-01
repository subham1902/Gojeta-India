"""Worker container isolation (M4 Task 7). Runs against a live Compose stack.

Skipped unless GOJETA_COMPOSE_TEST=1. Start the stack first:

    docker compose build worker && docker compose up -d postgres redis worker
    GOJETA_COMPOSE_TEST=1 pytest -m compose tests/security/test_compose_isolation.py

Every probe runs *inside* the worker container (`docker compose exec`), as the worker user.
Raw-socket reachability of the metadata IP is a deployment control (a DOCKER-USER firewall rule,
docs/operations/worker-isolation.md), so it is checked here only at the SafeHttpClient layer.
"""

import json
import os
import subprocess
import textwrap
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


_CONTROL_PROBE = textwrap.dedent(
    r"""
    import json, os, redis
    r = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True, socket_timeout=3)
    def attempt(fn):
        try:
            fn()
            return "ok"
        except redis.exceptions.NoPermissionError:
            return "noperm"
    clear = "if redis.call('get', KEYS[1]) == 'suspended' then return redis.call('del', KEYS[1]) end return 0"
    print(json.dumps({
        "set_killswitch": attempt(lambda: r.set("killswitch:connector:probe", "suspended")),
        "clear_suspend": attempt(lambda: r.eval(clear, 1, "killswitch:connector:probe")),
        "set_revoked": attempt(lambda: r.set("revoked:ath:probe", "1", ex=5)),
        "xadd_jobs": attempt(lambda: r.xadd("jobs:probe", {"x": "1"}, maxlen=1)),
        "config_get": attempt(lambda: r.config_get("maxmemory")),
        "flushdb": attempt(lambda: r.flushdb()),
        "nonce": attempt(lambda: r.set("nonce:probe", "1", ex=5)),
    }))
    """
)


def _control(service: str) -> dict[str, str]:
    proc = subprocess.run(
        ["docker", "compose", "exec", "-T", service, "python", "-I", "-c", _CONTROL_PROBE],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0 and "is not running" in proc.stderr:
        pytest.skip(f"{service} is not running")
    assert proc.returncode == 0, proc.stderr[-2000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])  # type: ignore[no-any-return]


def test_api_redis_user_has_only_control_plane_grants() -> None:
    r = _control("api")
    assert {k: r[k] for k in ("set_killswitch", "clear_suspend", "set_revoked", "xadd_jobs")} == (
        dict.fromkeys(("set_killswitch", "clear_suspend", "set_revoked", "xadd_jobs"), "ok")
    )
    assert (r["config_get"], r["flushdb"], r["nonce"]) == ("noperm", "noperm", "noperm")


def test_scheduler_redis_user_cannot_write_revocation_markers() -> None:
    r = _control("scheduler")
    assert (r["xadd_jobs"], r["clear_suspend"]) == ("ok", "ok")
    assert (r["set_revoked"], r["config_get"], r["flushdb"]) == ("noperm", "noperm", "noperm")
