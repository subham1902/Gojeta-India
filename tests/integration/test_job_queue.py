import logging
import time
from typing import Any

import pytest
import redis

from gojeta.common.jobs.protocol import JobResult, SignedJob
from gojeta.common.jobs.queue import NonceStore, RedisStreamsQueue


def _signed(tag: str = "a") -> SignedJob:
    return SignedJob(envelope_b64="ZW52ZWxvcGU" + tag, key_id="k1", signature="c2ln")


def _enqueue(
    q: RedisStreamsQueue, job_id: str = "job_1", job_type: Any = "connector.validate"
) -> str:
    return q.enqueue(_signed(), job_id=job_id, job_type=job_type, organisation_id="org_1")


def _result(job_id: str = "job_1") -> JobResult:
    now = "2026-12-19T10:00:00Z"
    return JobResult.model_validate(
        {
            "job_id": job_id,
            "status": "completed",
            "error_code": None,
            "result": {"ok": True},
            "runner_identity": "w1",
            "runner_version": "0",
            "started_at": now,
            "finished_at": now,
        }
    )


def test_enqueue_claim_ack_roundtrip(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    entry_id = _enqueue(q)
    claimed = q.claim("w1", block_ms=100)
    assert claimed is not None
    assert claimed.entry_id == entry_id
    assert claimed.stream == "jobs:connector.validate"
    assert claimed.delivery_count == 1
    assert claimed.signed == _signed()
    assert (claimed.job_id, claimed.job_type, claimed.organisation_id) == (
        "job_1",
        "connector.validate",
        "org_1",
    )
    q.ack(claimed)
    assert q.claim("w1", block_ms=50) is None
    assert redis_client.xpending("jobs:connector.validate", "workers")["pending"] == 0


def test_claim_blocks_then_returns_none(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    t0 = time.monotonic()
    assert q.claim("w1", block_ms=200) is None
    assert time.monotonic() - t0 >= 0.15


def test_unacked_job_is_reclaimed_then_dead_lettered(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client, idle_ms=50, max_deliveries=3)
    _enqueue(q)
    for expected in (1, 2, 3):
        claimed = q.claim("w1", block_ms=50)
        assert claimed is not None
        assert claimed.delivery_count == expected
        time.sleep(0.08)
    assert q.claim("w2", block_ms=50) is None
    dead = redis_client.xrange("jobs:dead")
    assert len(dead) == 1
    fields = dead[0][1]
    assert fields["job_id"] == "job_1"
    assert fields["job_type"] == "connector.validate"
    assert fields["organisation_id"] == "org_1"
    assert fields["reason"] == "max_deliveries"
    assert fields["delivery_count"] == "4"
    assert fields["untrusted"] == "1"
    assert not {"data", "envelope", "envelope_b64", "credential_grant", "ciphertext"} & set(fields)
    assert redis_client.xpending("jobs:connector.validate", "workers")["pending"] == 0
    assert q.queue_depths()["jobs:dead"] == 1


def test_redelivery_reports_delivery_count(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client, idle_ms=50, max_deliveries=3)
    entry_id = _enqueue(q)
    first = q.claim("w1", block_ms=50)
    assert first is not None and first.delivery_count == 1
    assert q.claim("w2", block_ms=10) is None  # not idle long enough yet
    time.sleep(0.08)
    again = q.claim("w2", block_ms=50)
    assert again is not None
    assert again.entry_id == entry_id
    assert again.delivery_count == 2


def test_explicit_dead_letter(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    _enqueue(q)
    claimed = q.claim("w1", block_ms=50)
    assert claimed is not None
    q.dead_letter(claimed, "bad_signature", untrusted=False)
    fields = redis_client.xrange("jobs:dead")[0][1]
    assert fields["reason"] == "bad_signature"
    assert "untrusted" not in fields
    assert redis_client.xpending("jobs:connector.validate", "workers")["pending"] == 0


def test_results_roundtrip_and_ack(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    assert q.read_results("i1", block_ms=50) == []
    q.post_result(_result(), organisation_id="org_1", job_type="connector.validate")
    got = q.read_results("i1", block_ms=100)
    assert len(got) == 1
    entry_id, result, meta = got[0]
    assert result == _result()
    assert meta == {
        "job_id": "job_1",
        "job_type": "connector.validate",
        "organisation_id": "org_1",
    }
    assert q.read_results("i1", block_ms=50) == []
    q.ack_result(entry_id)
    assert redis_client.xpending("results", "ingestors")["pending"] == 0


def test_unacked_result_is_reclaimed(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client, idle_ms=50)
    q.post_result(_result(), organisation_id="org_1", job_type="connector.validate")
    assert len(q.read_results("i1", block_ms=50)) == 1
    time.sleep(0.08)
    again = q.read_results("i2", block_ms=50)
    assert [e[1].job_id for e in again] == ["job_1"]


def test_nonce_claim_once(redis_client: redis.Redis) -> None:
    ns = NonceStore(redis_client)
    assert ns.claim_once("nonce:abc", "jobs:x:1-0", 60) is True
    assert ns.claim_once("nonce:abc", "jobs:x:2-0", 60) is False
    assert ns.get("nonce:abc") == "jobs:x:1-0"
    assert ns.get("nonce:missing") is None
    assert redis_client.ttl("nonce:abc") > 0
    assert ns.claim_once("nonce:short", "v", 0) is True  # ttl floored to 1 s
    assert redis_client.ttl("nonce:short") >= 0


def test_queue_depths(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    assert q.queue_depths() == {
        "jobs:connector.validate": 0,
        "jobs:connector.health": 0,
        "jobs:test.execute": 0,
        "jobs:dead": 0,
        "results": 0,
    }
    _enqueue(q)
    _enqueue(q, "job_2", "test.execute")
    q.post_result(_result(), organisation_id="org_1", job_type="connector.validate")
    depths = q.queue_depths()
    assert depths["jobs:connector.validate"] == 1
    assert depths["jobs:test.execute"] == 1
    assert depths["results"] == 1


def test_groups_are_created_idempotently(redis_client: redis.Redis) -> None:
    RedisStreamsQueue(redis_client).read_results("i1", block_ms=1)
    RedisStreamsQueue(redis_client).read_results("i1", block_ms=1)
    groups = {g["name"] for g in redis_client.xinfo_groups("results")}
    assert groups == {"ingestors"}


def test_queue_depths_creates_nothing(redis_client: redis.Redis) -> None:
    """A metrics scrape reads lengths only: no XGROUP CREATE, no MKSTREAM."""
    q = RedisStreamsQueue(redis_client)
    assert set(q.queue_depths().values()) == {0}
    assert redis_client.keys("*") == []


def test_redis_url_credentials_accepted() -> None:
    q = RedisStreamsQueue.from_url("redis://worker:pw@localhost:6379/15")  # lazy: no connection
    kwargs = q._r.connection_pool.connection_kwargs
    assert (kwargs["username"], kwargs["password"], kwargs["db"]) == ("worker", "pw", 15)


def test_reclaim_hands_out_one_entry_and_does_not_burn_the_others(
    redis_client: redis.Redis,
) -> None:
    q = RedisStreamsQueue(redis_client, idle_ms=50, max_deliveries=3)
    for i in range(3):
        _enqueue(q, f"job_{i}")
    for _ in range(3):
        assert q.claim("w1", block_ms=50) is not None  # all three pending, count 1
    time.sleep(0.08)
    again = q.claim("w2", block_ms=50)
    assert again is not None and again.delivery_count == 2
    rows = redis_client.xpending_range("jobs:connector.validate", "workers", "-", "+", 10)
    counts = sorted(r["times_delivered"] for r in rows)
    assert counts == [1, 1, 2]


def test_malformed_entry_is_dead_lettered(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    q.queue_depths()
    redis_client.xadd(
        "jobs:connector.validate",
        {"data": "not json", "job_id": "job_x", "job_type": "connector.validate"},
    )
    assert q.claim("w1", block_ms=50) is None
    fields = redis_client.xrange("jobs:dead")[0][1]
    assert fields["reason"] == "malformed_entry"
    assert fields["job_id"] == "job_x"
    assert fields["untrusted"] == "1"
    assert redis_client.xlen("jobs:connector.validate") == 0


def test_acked_job_entry_is_deleted(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    _enqueue(q)
    claimed = q.claim("w1", block_ms=50)
    assert claimed is not None
    q.ack(claimed)
    assert redis_client.xlen("jobs:connector.validate") == 0
    assert redis_client.xrange("jobs:connector.validate") == []


def test_unparseable_results_are_reported_and_dropped(
    redis_client: redis.Redis, caplog: pytest.LogCaptureFixture
) -> None:
    q = RedisStreamsQueue(redis_client)
    q.read_results("i1", block_ms=10)  # creates the group
    garbage = [
        {"job_id": "job_1"},  # no data field
        {"data": "SECRET-PAYLOAD not json"},
        {"data": '{"job_id": "SECRET-PAYLOAD"}'},  # JSON, not a JobResult
    ]
    ids = [redis_client.xadd("results", fields) for fields in garbage]  # type: ignore[arg-type]
    drops: list[str] = []
    with caplog.at_level(logging.WARNING, logger="gojeta.common.jobs.queue"):
        assert q.read_results("i1", block_ms=50, on_drop=drops.append) == []
    assert drops == ["invalid_result"] * 3
    assert redis_client.xlen("results") == 0
    assert redis_client.xpending("results", "ingestors")["pending"] == 0
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert [getattr(r, "entry_id", None) for r in warnings] == ids
    assert all(getattr(r, "reason", None) == "unparseable" for r in warnings)
    assert "SECRET-PAYLOAD" not in caplog.text
    assert all("SECRET-PAYLOAD" not in str(r.__dict__) for r in caplog.records)


def test_deleted_reclaimed_result_is_reported(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client, idle_ms=20)
    q.post_result(_result(), organisation_id="org_1", job_type="connector.validate")
    ((entry_id, _r, _m),) = q.read_results("i1", block_ms=50)
    redis_client.xdel("results", entry_id)
    time.sleep(0.05)
    drops: list[str] = []
    assert q.read_results("i2", block_ms=10, on_drop=drops.append) == []
    assert drops == ["invalid_result"]
    assert redis_client.xpending("results", "ingestors")["pending"] == 0


def test_dropped_results_are_not_reported_without_a_callback(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    q.read_results("i1", block_ms=10)
    redis_client.xadd("results", {"data": "x"})
    assert q.read_results("i1", block_ms=50) == []  # still dropped, never loops
    assert redis_client.xlen("results") == 0


# ---------------------------------------------------------------- multi-stream claims (I1)


def test_claim_returns_entries_from_two_streams_in_consecutive_claims(
    redis_client: redis.Redis,
) -> None:
    q = RedisStreamsQueue(redis_client)
    _enqueue(q, "job_a", "connector.validate")
    _enqueue(q, "job_b", "connector.health")
    first = q.claim("w1", block_ms=50)
    second = q.claim("w1", block_ms=50)
    assert first is not None and second is not None
    assert {first.job_id, second.job_id} == {"job_a", "job_b"}
    assert (first.delivery_count, second.delivery_count) == (1, 1)
    q.ack(first)
    q.ack(second)
    for stream in ("jobs:connector.validate", "jobs:connector.health"):
        assert redis_client.xpending(stream, "workers")["pending"] == 0
    assert q.claim("w1", block_ms=50) is None


def test_claim_never_holds_an_entry_it_does_not_return(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    _enqueue(q, "job_a", "connector.validate")
    _enqueue(q, "job_b", "connector.health")
    claimed = q.claim("w1", block_ms=50)
    assert claimed is not None
    pending = sum(
        redis_client.xpending(s, "workers")["pending"]
        for s in ("jobs:connector.validate", "jobs:connector.health")
    )
    assert pending == 1  # only the entry handed out is in w1's PEL
    # A different worker gets the other entry at once, as a first delivery.
    other = q.claim("w2", block_ms=50)
    assert other is not None and other.job_id != claimed.job_id
    assert other.delivery_count == 1


def test_claim_is_fair_across_streams_with_backlogs(redis_client: redis.Redis) -> None:
    q = RedisStreamsQueue(redis_client)
    for n in range(3):
        _enqueue(q, f"job_v{n}", "connector.validate")
        _enqueue(q, f"job_h{n}", "connector.health")
    types = []
    for _ in range(4):
        c = q.claim("w1", block_ms=50)
        assert c is not None
        types.append(c.job_type)
        q.ack(c)
    assert types.count("connector.validate") == 2
    assert types.count("connector.health") == 2


def test_entries_arriving_together_while_blocked_are_all_delivered(
    redis_client: redis.Redis,
) -> None:
    import threading

    q = RedisStreamsQueue(redis_client)
    q.claim("w0", block_ms=1)  # create the groups

    def add_both() -> None:
        time.sleep(0.2)
        pipe = redis_client.pipeline(transaction=True)
        for job_id, stream in (("job_a", "jobs:connector.validate"),
                               ("job_b", "jobs:connector.health")):  # fmt: skip
            pipe.xadd(stream, {"data": _signed().model_dump_json(), "job_id": job_id,
                               "job_type": stream[5:], "organisation_id": "org_1"})  # fmt: skip
        pipe.execute()

    t = threading.Thread(target=add_both)
    t.start()
    first = q.claim("w1", block_ms=3000)
    t.join()
    assert first is not None and first.delivery_count == 1
    second = q.claim("w2", block_ms=50)
    assert second is not None and second.job_id != first.job_id
    assert second.delivery_count == 1
