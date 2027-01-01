"""Redis Streams job queue and nonce store (G-ADR-024).

Layout: one stream ``jobs:{job_type}`` per job type (consumer group ``workers``), ``jobs:dead`` for
dead letters, and ``results`` (consumer group ``ingestors``). This module is synchronous; the
worker wraps calls in ``asyncio.to_thread``.

Security notes:
- The signed envelope is opaque here, so ``job_id``, ``job_type`` and ``organisation_id`` are passed
  to ``enqueue`` and stored as plain routing fields. They are UNTRUSTED until the worker verifies
  the envelope signature; ``ClaimedJob`` exposes them as such.
- Dead-letter entries never copy the envelope, payload or credential grant, and the original stream
  entry is deleted once acknowledged or dead-lettered so a grant does not linger in Redis.
- Redelivery is terminal for verified jobs (see ``NonceStore``): the queue only counts deliveries.
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, cast, get_args

import redis
from pydantic import ValidationError

from gojeta.common.jobs.protocol import JobResult, JobType, SignedJob

__all__ = ["ClaimedJob", "JobQueue", "NonceStore", "RedisStreamsQueue", "ResultMeta"]

WORKER_GROUP = "workers"
INGESTOR_GROUP = "ingestors"
DEAD_STREAM = "jobs:dead"
RESULTS_STREAM = "results"
JOB_TYPES: tuple[str, ...] = get_args(JobType)  # fixed list: never a stream pattern
_CLAIM_BATCH = 10
# redis-py 8 applies a ~5 s read timeout when none is set, which breaks longer blocking reads.
# Blocking reads are capped below the socket timeout.
SOCKET_TIMEOUT_S = 30
MAX_BLOCK_MS = 20_000

ResultMeta = dict[str, str]  # job_id, job_type, organisation_id (untrusted routing fields)
DROP_INVALID_RESULT = "invalid_result"  # the reason passed to read_results' on_drop

logger = logging.getLogger("gojeta.common.jobs.queue")


@dataclass(frozen=True)
class ClaimedJob:
    """A job claimed from a stream. ``job_id``/``job_type``/``organisation_id`` are untrusted
    routing fields until the worker has verified ``signed``."""

    entry_id: str
    stream: str
    delivery_count: int
    signed: SignedJob
    job_id: str
    job_type: str
    organisation_id: str


class JobQueue(Protocol):
    def enqueue(
        self, signed: SignedJob, *, job_id: str, job_type: JobType, organisation_id: str
    ) -> str: ...
    def claim(self, consumer: str, block_ms: int) -> ClaimedJob | None: ...
    def ack(self, claimed: ClaimedJob) -> None: ...
    def dead_letter(self, claimed: ClaimedJob, reason: str, *, untrusted: bool = True) -> None: ...
    def post_result(
        self, result: JobResult, *, organisation_id: str, job_type: JobType
    ) -> None: ...
    def read_results(
        self, consumer: str, block_ms: int, on_drop: Callable[[str], None] | None = None
    ) -> list[tuple[str, JobResult, ResultMeta]]: ...
    def ack_result(self, entry_id: str) -> None: ...
    def queue_depths(self) -> dict[str, int]: ...


def _job_stream(job_type: str) -> str:
    return f"jobs:{job_type}"


class RedisStreamsQueue:
    """``JobQueue`` on Redis Streams. Accepts credentials via ``from_url`` (redis://user:pw@host)."""

    def __init__(
        self,
        client: redis.Redis,
        *,
        idle_ms: int = 300_000,
        max_deliveries: int = 3,
    ) -> None:
        self._r: Any = client
        self._idle_ms = idle_ms
        self._max_deliveries = max_deliveries
        self._ready = False
        self._rotate = 0  # where the new-entry pass starts (ordering only, holds no job)

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        idle_ms: int = 300_000,
        max_deliveries: int = 3,
        socket_timeout_s: float = SOCKET_TIMEOUT_S,
        connect_timeout_s: float = 5,
    ) -> "RedisStreamsQueue":
        client: redis.Redis = redis.Redis.from_url(
            url,
            decode_responses=True,
            socket_timeout=socket_timeout_s,
            socket_connect_timeout=connect_timeout_s,
        )
        return cls(client, idle_ms=idle_ms, max_deliveries=max_deliveries)

    # -- setup ------------------------------------------------------------------------------
    def _ensure_groups(self) -> None:
        """Create the consumer groups (MKSTREAM), idempotently. Done lazily on first use so
        constructing a queue never touches the network."""
        if self._ready:
            return
        pairs = [(_job_stream(t), WORKER_GROUP) for t in JOB_TYPES]
        pairs.append((RESULTS_STREAM, INGESTOR_GROUP))
        for stream, group in pairs:
            try:
                self._r.xgroup_create(stream, group, id="0", mkstream=True)
            except redis.ResponseError as e:
                if "BUSYGROUP" not in str(e):
                    raise
        self._ready = True

    # -- jobs -------------------------------------------------------------------------------
    def enqueue(
        self, signed: SignedJob, *, job_id: str, job_type: JobType, organisation_id: str
    ) -> str:
        self._ensure_groups()
        entry_id = self._r.xadd(
            _job_stream(job_type),
            {
                "data": signed.model_dump_json(),
                "job_id": job_id,
                "job_type": job_type,
                "organisation_id": organisation_id,
            },
        )
        return cast(str, entry_id)

    def claim(self, consumer: str, block_ms: int) -> ClaimedJob | None:
        self._ensure_groups()
        # 1. Reclaim entries idle for too long (crashed workers), oldest streams first.
        for job_type in JOB_TYPES:
            stream = _job_stream(job_type)
            while True:
                # One entry at a time: every claimed entry has its delivery count incremented, so
                # claiming more than we hand out would burn deliveries. Loop only to skip entries
                # we remove (deleted, concurrently acked, over the cap, malformed).
                _next, messages, _deleted = self._r.xautoclaim(
                    stream, WORKER_GROUP, consumer, self._idle_ms, "0-0", count=1
                )
                if not messages:
                    break
                entry_id, fields = messages[0]
                if not fields:  # entry was deleted but is still pending
                    self._r.xack(stream, WORKER_GROUP, entry_id)
                    continue
                count = self._delivery_count(stream, entry_id)
                if count is None:  # acked concurrently: nothing to deliver
                    continue
                if count > self._max_deliveries:
                    self._dead_letter_fields(stream, entry_id, fields, "max_deliveries", count)
                    continue
                claimed = self._build(stream, entry_id, count, fields)
                if claimed is not None:
                    return claimed
        # 2. New entries, one stream at a time from a rotating start (fair across job types).
        # XREADGROUP's COUNT applies per stream, so a read over several streams can deliver one
        # entry from each while claim() hands out only one.
        order = self._rotation()
        for stream in order:
            resp = self._r.xreadgroup(WORKER_GROUP, consumer, {stream: ">"}, count=1)
            for _stream, messages in resp or []:
                for entry_id, fields in messages:
                    claimed = self._build(stream, entry_id, 1, fields)
                    if claimed is not None:
                        self._served(stream)
                        return claimed
        # 3. Every stream was empty: block on all of them. A wake-up can still deliver entries
        # from several streams at once; every entry after the one handed out is released at
        # once (see _release), so nothing sits undelivered in this consumer's PEL.
        resp = self._r.xreadgroup(
            WORKER_GROUP,
            consumer,
            {s: ">" for s in order},
            count=1,
            block=min(max(block_ms, 1), MAX_BLOCK_MS),
        )
        out: ClaimedJob | None = None
        for stream, messages in resp or []:
            for entry_id, fields in messages:
                if out is None:
                    out = self._build(stream, entry_id, 1, fields)
                    if out is not None:
                        self._served(stream)
                else:
                    self._release(stream, consumer, entry_id)
        return out

    def _rotation(self) -> list[str]:
        """Job streams starting just after the one served last (round robin)."""
        streams = [_job_stream(t) for t in JOB_TYPES]
        start = self._rotate % len(streams)
        return streams[start:] + streams[:start]

    def _served(self, stream: str) -> None:
        self._rotate = [_job_stream(t) for t in JOB_TYPES].index(stream) + 1

    def _release(self, stream: str, consumer: str, entry_id: str) -> None:
        """Hand back an entry this consumer read but will not process: mark it idle for
        ``idle_ms`` with a delivery count of 0 (JUSTID does not increment it), so the next
        ``claim()`` by any worker reclaims it at once (step 1) as a first delivery. No job is
        kept in process memory, so a shutdown loses nothing."""
        self._r.xclaim(
            stream,
            WORKER_GROUP,
            consumer,
            0,
            [entry_id],
            idle=self._idle_ms,
            retrycount=0,
            justid=True,
        )

    def _build(
        self, stream: str, entry_id: str, count: int, fields: dict[str, str]
    ) -> ClaimedJob | None:
        try:
            signed = SignedJob.model_validate_json(fields["data"])
        except (KeyError, ValidationError):
            self._dead_letter_fields(stream, entry_id, fields, "malformed_entry", count)
            return None
        return ClaimedJob(
            entry_id=entry_id,
            stream=stream,
            delivery_count=count,
            signed=signed,
            job_id=fields.get("job_id", ""),
            job_type=fields.get("job_type", ""),
            organisation_id=fields.get("organisation_id", ""),
        )

    def _delivery_count(self, stream: str, entry_id: str) -> int | None:
        """Times delivered per XPENDING, or None if the entry is no longer pending."""
        rows = self._r.xpending_range(stream, WORKER_GROUP, min=entry_id, max=entry_id, count=1)
        return int(rows[0]["times_delivered"]) if rows else None

    def ack(self, claimed: ClaimedJob) -> None:
        pipe = self._r.pipeline()
        pipe.xack(claimed.stream, WORKER_GROUP, claimed.entry_id)
        pipe.xdel(claimed.stream, claimed.entry_id)
        pipe.execute()

    def dead_letter(self, claimed: ClaimedJob, reason: str, *, untrusted: bool = True) -> None:
        """Move a claimed job to ``jobs:dead`` (no envelope, payload or grant is copied).

        Contract: ``untrusted=False`` may only be passed when the routing values on ``claimed``
        were taken from the verified envelope (the worker does this); otherwise leave the default.
        """
        self._write_dead(
            claimed.stream,
            claimed.entry_id,
            {
                "job_id": claimed.job_id,
                "job_type": claimed.job_type,
                "organisation_id": claimed.organisation_id,
            },
            reason,
            claimed.delivery_count,
            untrusted,
        )

    def _dead_letter_fields(
        self, stream: str, entry_id: str, fields: dict[str, str], reason: str, count: int
    ) -> None:
        routing = {k: fields.get(k, "") for k in ("job_id", "job_type", "organisation_id")}
        # Nobody has verified the envelope of an automatic dead letter.
        self._write_dead(stream, entry_id, routing, reason, count, True)

    def _write_dead(
        self,
        stream: str,
        entry_id: str,
        routing: dict[str, str],
        reason: str,
        count: int,
        untrusted: bool,
    ) -> None:
        entry: dict[str, str] = {
            **routing,
            "reason": reason,
            "delivery_count": str(count),
        }
        if untrusted:
            entry["untrusted"] = "1"
        pipe = self._r.pipeline()
        pipe.xadd(DEAD_STREAM, entry)
        pipe.xack(stream, WORKER_GROUP, entry_id)
        pipe.xdel(stream, entry_id)  # drop the envelope (and any grant) from Redis
        pipe.execute()

    # -- results ----------------------------------------------------------------------------
    def post_result(self, result: JobResult, *, organisation_id: str, job_type: JobType) -> None:
        self._ensure_groups()
        self._r.xadd(
            RESULTS_STREAM,
            {
                "data": result.model_dump_json(),
                "job_id": result.job_id,
                "job_type": job_type,
                "organisation_id": organisation_id,
            },
        )

    def read_results(
        self, consumer: str, block_ms: int, on_drop: Callable[[str], None] | None = None
    ) -> list[tuple[str, JobResult, ResultMeta]]:
        """Read a batch of results. Entries that cannot be returned (a deleted reclaimed entry,
        an unparseable one) are acked and deleted so they never loop; each is logged at warning
        (entry id and reason only, never the payload) and reported to ``on_drop`` with
        ``DROP_INVALID_RESULT`` so the caller can count it."""
        self._ensure_groups()
        raw: list[tuple[str, dict[str, str]]] = []
        _next, claimed, deleted = self._r.xautoclaim(
            RESULTS_STREAM, INGESTOR_GROUP, consumer, self._idle_ms, "0-0", count=_CLAIM_BATCH
        )
        # Redis 7 removes pending entries whose stream entry was deleted and lists their ids.
        for entry_id in deleted or []:
            self._report_drop(entry_id, "deleted", on_drop)
        raw.extend(claimed)
        if not raw:
            resp = self._r.xreadgroup(
                INGESTOR_GROUP,
                consumer,
                {RESULTS_STREAM: ">"},
                count=_CLAIM_BATCH,
                block=min(max(block_ms, 1), MAX_BLOCK_MS),
            )
            for _stream, messages in resp or []:
                raw.extend(messages)
        out: list[tuple[str, JobResult, ResultMeta]] = []
        for entry_id, fields in raw:
            if not fields:  # reclaimed entry that was deleted (Redis 6.2 reports it like this)
                self._drop_result(entry_id, "deleted", on_drop)
                continue
            try:
                result = JobResult.model_validate_json(fields["data"])
            except (KeyError, ValidationError):
                # Unparseable: drop it rather than loop forever. Never log the error: a
                # ValidationError carries the input.
                self._drop_result(entry_id, "unparseable", on_drop)
                continue
            meta = {k: fields.get(k, "") for k in ("job_id", "job_type", "organisation_id")}
            out.append((entry_id, result, meta))
        return out

    def _drop_result(self, entry_id: str, why: str, on_drop: Callable[[str], None] | None) -> None:
        self.ack_result(entry_id)
        self._report_drop(entry_id, why, on_drop)

    @staticmethod
    def _report_drop(entry_id: str, why: str, on_drop: Callable[[str], None] | None) -> None:
        logger.warning("result dropped", extra={"entry_id": entry_id, "reason": why})
        if on_drop is not None:
            on_drop(DROP_INVALID_RESULT)

    def result_deliveries(self, entry_id: str) -> int:
        """Times this results entry was delivered to a consumer (XPENDING); 0 if unknown."""
        rows = self._r.xpending_range(RESULTS_STREAM, INGESTOR_GROUP, entry_id, entry_id, 1)
        return int(rows[0]["times_delivered"]) if rows else 0

    def ack_result(self, entry_id: str) -> None:
        pipe = self._r.pipeline()
        pipe.xack(RESULTS_STREAM, INGESTOR_GROUP, entry_id)
        pipe.xdel(RESULTS_STREAM, entry_id)
        pipe.execute()

    # -- metrics ----------------------------------------------------------------------------
    def queue_depths(self) -> dict[str, int]:
        """XLEN only (a missing stream is 0): a metrics scrape creates no groups or streams."""
        names = [_job_stream(t) for t in JOB_TYPES] + [DEAD_STREAM, RESULTS_STREAM]
        return {n: int(self._r.xlen(n)) for n in names}


class NonceStore:
    """Single-use markers (``nonce:{nonce}``, ``grant:{job_id}``) via ``SET NX EX``.

    The stored value for a nonce is ``"{stream}:{entry_id}"`` so the worker can tell a redelivery
    of the same entry (terminal ``worker_lost``) from a different entry reusing the nonce
    (``replayed``).
    """

    def __init__(self, client: redis.Redis) -> None:
        self._r: Any = client

    def claim_once(self, key: str, value: str, ttl_s: int) -> bool:
        return bool(self._r.set(key, value, nx=True, ex=max(int(ttl_s), 1)))

    def get(self, key: str) -> str | None:
        v = self._r.get(key)
        return None if v is None else str(v)
