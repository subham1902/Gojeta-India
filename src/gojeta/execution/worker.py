"""Isolated job worker (M4 Task 5, G-ADR-018, G-ADR-024).

Entry point: ``python -m gojeta.execution.worker``. The worker has no database route and refuses
to start if a database URL is in its environment. It only ever sees narrowly scoped signed jobs.

Processing order for one claimed job:

1. Verify the Ed25519 signature over the raw bytes, then parse. An unverifiable job (bad
   signature, unknown key, malformed, unsupported type) is dead-lettered with its reason only:
   its routing fields cannot be trusted, so no result is posted.
2. Claim ``nonce:{nonce}`` (value ``{stream}:{entry_id}``). The same entry seen again means a
   worker died mid-job: terminal ``worker_lost`` result. A different entry is a replay: dead
   letter, no result (a forged failure must not overwrite the genuine job's outcome).
3. Revocation and kill-switch keys: ``revoked:ath:{id}``, ``killswitch:connector:{id}``,
   ``killswitch:global``.
4. Claim ``grant:{job_id}`` then open the sealed credential (single use).
5. Take an authorisation concurrency slot.
6. Run the connector with an ``AuthorisedLimitGuard`` (window, validity, Redis counters), an HTTP
   client that refuses any URL outside the allowlist (redirect hops included) and follows no
   redirects, a deadline ``min(expires_at, now + deadline_s)`` and a cancel token driven by a
   500 ms kill-switch watcher.
7. Post a result scrubbed against the credential, then ack.

The worker logs only ``job_id`` (verified jobs), ``job_type``, the outcome and stream entry ids: never envelopes, configs, results
or credentials.
"""

import asyncio
import contextlib
import json
import logging
import os
import signal
import socket
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import redis
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pydantic import ValidationError

import gojeta.connectors  # noqa: F401  - registers the built-in connector types
from gojeta.assurance.library import TestCaseDef
from gojeta.common import metrics
from gojeta.common.canary import HITS_PREFIX, TOKEN_RE, TOOL_RE
from gojeta.common.config import WorkerSettings
from gojeta.common.jobs.grants import load_x25519_private_key, open_credential
from gojeta.common.jobs.protocol import (
    JobEnvelope,
    JobLimits,
    JobRejected,
    JobResult,
    b64url_decode,
)
from gojeta.common.jobs.queue import ClaimedJob, JobQueue, NonceStore, RedisStreamsQueue
from gojeta.common.jobs.scope import covers_url
from gojeta.common.jobs.signing import parse_verify_keys, verify_job
from gojeta.common.net import HttpPolicy, SafeHttpClient, TargetNotAllowedError
from gojeta.common.secrets_util import SecretBytes, scrub
from gojeta.common.time import utcnow
from gojeta.connectors import registry as default_registry_module
from gojeta.connectors.base.contract import (
    CancelToken,
    ConnectorContext,
    ConnectorError,
    ConnectorRateLimited,
    LimitExceeded,
    LimitGuard,
)
from gojeta.connectors.registry import Registry
from gojeta.execution.evidence import evidence_hook
from gojeta.execution.procedures import Attacker
from gojeta.execution.test_runner import run_trials
from gojeta.observability import configure_logging
from gojeta.observability.tracing import configure_tracing

logger = logging.getLogger("gojeta.execution.worker")

RUNNER_VERSION = "0.1.0"
DB_ENV_VARS = ("DATABASE_URL", "DATABASE_ADMIN_URL", "MIGRATION_DATABASE_URL")
DB_REFUSAL = "worker must not have database access"
UNVERIFIABLE = frozenset({"bad_signature", "unknown_key", "malformed", "unsupported_job_type"})
WATCH_INTERVAL_S = 0.5
MAX_DELIVERIES = 3
MINUTE_KEY_TTL_S = 120
REDIS_SOCKET_TIMEOUT_S = 2

# INCR the in-flight counter; only the first increment sets the expiry, so a leaked count ages out.
_TAKE_SLOT_LUA = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
"""
# DECR but never below zero.
_RELEASE_SLOT_LUA = """
local n = tonumber(redis.call('GET', KEYS[1]) or '0')
if n > 0 then return redis.call('DECR', KEYS[1]) end
return 0
"""


class OutsideAuthorisedScope(LimitExceeded):
    """The authorisation's window or validity does not allow a request now."""


def _default_http() -> SafeHttpClient:
    return SafeHttpClient.for_cloud(HttpPolicy(max_redirects=0))


# ---------------------------------------------------------------- limits

# Error codes for refusals by the authorisation's own scope and limits (never the target's).
# The ingestor does not count them as health failures (nor the kill-switch codes).
REFUSED_SCOPE = "outside_authorised_scope"
REFUSED_LIMIT = "limit_exceeded"
REFUSED_RATE = "authorisation_rate_limited"


class _RedisCanaryProbe:
    """Canary tool server hits for the agent component under test (read-only Redis access).
    A Redis failure reads as "no new hits"; the reported tool calls are still checked."""

    def __init__(self, r: Any, token: object) -> None:
        self._r = r
        self.active = isinstance(token, str) and TOKEN_RE.match(token) is not None
        self._token = token if isinstance(token, str) else ""

    async def count(self) -> int:
        try:
            return int(await asyncio.to_thread(self._r.llen, HITS_PREFIX + self._token))
        except redis.RedisError:
            return -1

    async def since(self, before: int) -> list[str]:
        if before < 0:
            return []
        try:
            return await asyncio.to_thread(self._since_sync, before)
        except redis.RedisError:
            return []

    def _since_sync(self, before: int) -> list[str]:
        key = HITS_PREFIX + self._token
        new = min(max(int(self._r.llen(key)) - before, 0), 200)
        if new == 0:
            return []
        tools = []
        for item in self._r.lrange(key, 0, new - 1):
            try:
                tool = json.loads(item)["tool"]
            except (ValueError, KeyError, TypeError):
                continue
            if isinstance(tool, str) and TOOL_RE.match(tool):
                tools.append(tool)
        return tools


class AuthorisedLimitGuard(LimitGuard):
    """Per-job budget plus the authorisation's scope and cumulative counters (G-ADR-018).

    `charge_request` runs before every outbound request (connectors already call it):
    validity and windows, the per-minute rate, the per-job cap, then the cumulative request
    budget shared by every job of the authorisation (atomic Redis counters).
    """

    def __init__(
        self,
        limits: JobLimits,
        *,
        authorisation_id: str,
        redis_client: Any,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        super().__init__(max(limits.max_requests, 1), limits.max_tokens)
        self._limits = limits
        self._job_max_requests = limits.max_requests
        self._prefix = f"limits:ath:{authorisation_id}"
        self._r = redis_client
        self._clock = clock
        # The first refusal this guard made (its own scope or limits, never the target's). A
        # connector may swallow the exception (health_check maps errors to `unreachable`), so
        # the worker reads this after the run and reports the refusal instead.
        self.refusal: str | None = None
        # The most recent refusal; the test runner clears it before each request.
        self.last_refusal: str | None = None

    def _refuse(self, code: str, err: ConnectorError) -> ConnectorError:
        if self.refusal is None:
            self.refusal = code
        self.last_refusal = code
        return err

    def _check_scope(self) -> None:
        now = self._clock()
        if now >= self._limits.valid_until:
            raise self._refuse(REFUSED_SCOPE, OutsideAuthorisedScope("outside authorised scope"))
        windows = self._limits.allowed_windows
        if windows and not any(w.start <= now < w.end for w in windows):
            raise self._refuse(REFUSED_SCOPE, OutsideAuthorisedScope("outside authorised scope"))

    def charge_request(self) -> None:
        self._check_scope()
        if self._job_max_requests < 1:
            raise self._refuse(REFUSED_LIMIT, LimitExceeded("request limit exceeded"))
        now = self._clock()
        minute = int(now.timestamp()) // 60
        pipe = self._r.pipeline()
        pipe.incr(f"{self._prefix}:minute:{minute}")
        pipe.expire(f"{self._prefix}:minute:{minute}", MINUTE_KEY_TTL_S)
        count = int(pipe.execute()[0])
        if count > self._limits.rate_limit_per_minute:
            raise self._refuse(
                REFUSED_RATE,
                ConnectorRateLimited("rate limited", float(60 - int(now.timestamp()) % 60)),
            )
        try:
            super().charge_request()
        except LimitExceeded as e:
            raise self._refuse(REFUSED_LIMIT, e) from None
        total = int(self._r.incr(f"{self._prefix}:requests"))
        if total > self._limits.max_requests_total:
            raise self._refuse(
                REFUSED_LIMIT, LimitExceeded("authorisation request budget exhausted")
            )

    def charge_tokens(self, n: int) -> None:
        try:
            super().charge_tokens(n)
        except LimitExceeded as e:
            raise self._refuse(REFUSED_LIMIT, e) from None
        if n <= 0 or self._limits.max_tokens_total is None:
            return
        total = int(self._r.incrby(f"{self._prefix}:tokens", n))
        if total > self._limits.max_tokens_total:
            raise self._refuse(REFUSED_LIMIT, LimitExceeded("authorisation token budget exhausted"))


def allowlist_guard(limits: JobLimits) -> Callable[[str], None]:
    allowlist = list(limits.target_allowlist)

    def guard(url: str) -> None:
        if not covers_url(allowlist, url):
            raise TargetNotAllowedError("outside authorised scope")

    return guard


# ---------------------------------------------------------------- helpers


def _scrub_obj(obj: Any, secrets: list[bytes]) -> Any:
    """Scrub every string leaf (and key) of a JSON-like value."""
    if not secrets:
        return obj
    if isinstance(obj, str):
        return scrub(obj, secrets)
    if isinstance(obj, list):
        return [_scrub_obj(v, secrets) for v in obj]
    if isinstance(obj, dict):
        return {scrub(str(k), secrets): _scrub_obj(v, secrets) for k, v in obj.items()}
    return obj


def _error_code(e: BaseException) -> str:
    if isinstance(e, OutsideAuthorisedScope):
        return "outside_authorised_scope"
    if isinstance(e, LimitExceeded):
        return "limit_exceeded"
    if isinstance(e, ConnectorError):
        return type(e).__name__
    return "worker_error"


@dataclass
class _Outcome:
    status: str
    error_code: str | None
    result: dict[str, Any]


class _Stop(Exception):
    """Internal: ends processing with a terminal outcome or a dead letter."""

    def __init__(self, outcome: _Outcome | None, dead_reason: str | None = None) -> None:
        super().__init__(dead_reason or (outcome.error_code if outcome else ""))
        self.outcome = outcome
        self.dead_reason = dead_reason


def _failed(code: str) -> _Stop:
    return _Stop(_Outcome("failed", code, {}))


# ---------------------------------------------------------------- worker


class Worker:
    def __init__(
        self,
        queue: JobQueue,
        nonces: NonceStore,
        redis_client: Any,
        *,
        verify_keys: Mapping[str, Ed25519PublicKey],
        worker_private_key: X25519PrivateKey,
        consumer: str,
        http_factory: Callable[[], SafeHttpClient] = _default_http,
        registry: Registry | None = None,
        clock: Callable[[], datetime] = utcnow,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        watch_interval_s: float = WATCH_INTERVAL_S,
    ) -> None:
        self._queue = queue
        self._nonces = nonces
        self._r = redis_client
        self._verify_keys = dict(verify_keys)
        self._worker_key = worker_private_key
        self._consumer = consumer
        self._http_factory = http_factory
        self._registry = registry or default_registry_module.default_registry
        self._clock = clock
        self._sleep = sleep
        self._watch_interval_s = watch_interval_s
        self._stopping = False
        self._current_entry = "-"

    def __repr__(self) -> str:
        return f"Worker(consumer={self._consumer!r})"

    def stop(self) -> None:
        """Finish the current job, then return from `run_forever`."""
        self._stopping = True

    async def run_forever(self, block_ms: int = 1000) -> None:
        while not self._stopping:
            try:
                await self.run_once(block_ms)
            except redis.RedisError:
                logger.warning("queue unavailable; retrying")
                await asyncio.sleep(1)
            except Exception:  # noqa: BLE001 - one bad job must not stop the worker
                # No ack: the entry stays pending and its redelivery posts worker_lost. Only the
                # stream entry id is logged (job fields are unverified here), never the exception.
                logger.error(
                    "job processing failed; left pending",
                    extra={"entry_id": self._current_entry, "outcome": "unexpected_error"},
                )
                await asyncio.sleep(0.1)

    async def run_once(self, block_ms: int = 1000) -> JobResult | None:
        """Claim and process at most one job. Returns the posted result, if any."""
        self._current_entry = "-"
        claimed = await asyncio.to_thread(self._queue.claim, self._consumer, block_ms)
        if claimed is None:
            return None
        self._current_entry = claimed.entry_id
        return await self._process(claimed)

    # -------------------------------------------------------------- processing

    async def _process(self, claimed: ClaimedJob) -> JobResult | None:
        started = self._clock()
        try:
            envelope = verify_job(claimed.signed, verify_keys=self._verify_keys, now=started)
        except JobRejected as r:
            if r.reason in UNVERIFIABLE:
                await asyncio.to_thread(self._queue.dead_letter, claimed, r.reason)
                self._log("-", "-", f"dead_lettered:{r.reason}", entry_id=claimed.entry_id)
                metrics.record_job("unknown", "rejected", None)  # unverified: no job type
                return None
            # Only "expired" is raised after the signature verified: the envelope is genuine.
            envelope = JobEnvelope.model_validate_json(b64url_decode(claimed.signed.envelope_b64))
            return await self._finish(claimed, envelope, started, _Outcome("failed", r.reason, {}))
        trusted = ClaimedJob(
            entry_id=claimed.entry_id,
            stream=claimed.stream,
            delivery_count=claimed.delivery_count,
            signed=claimed.signed,
            job_id=envelope.job_id,
            job_type=envelope.job_type,
            organisation_id=envelope.organisation_id,
        )
        credential: SecretBytes | None = None
        attacker_credential: SecretBytes | None = None
        slot_taken = False
        try:
            if claimed.delivery_count >= MAX_DELIVERIES:
                await asyncio.to_thread(
                    self._queue.dead_letter, trusted, "max_deliveries", untrusted=False
                )
                # Dead-lettered: counted as rejected, and before posting, because the entry is
                # gone and a failed post will not bring it back for another count.
                metrics.record_job(envelope.job_type, "rejected", self._elapsed(started))
                return await self._post(
                    trusted,
                    envelope,
                    started,
                    _Outcome("failed", "dead_lettered", {}),
                    ack=False,
                    record=False,
                )
            await self._claim_nonce(trusted, envelope)
            await self._check_switches(envelope)
            credential = await self._open_grant(trusted, envelope)
            attacker_credential = await self._open_attacker_grant(trusted, envelope)
            slot_taken = await self._take_slot(envelope)
            outcome = await self._run(envelope, credential, attacker_credential)
        except _Stop as stop:
            if stop.dead_reason is not None:
                await asyncio.to_thread(
                    self._queue.dead_letter, trusted, stop.dead_reason, untrusted=False
                )
                self._log(envelope.job_id, envelope.job_type, f"dead_lettered:{stop.dead_reason}")
                metrics.record_job(envelope.job_type, "rejected", self._elapsed(started))
                return None
            assert stop.outcome is not None
            outcome = stop.outcome
        finally:
            if slot_taken:
                with contextlib.suppress(redis.RedisError):
                    await self._release_slot(envelope)
        secrets = [c.reveal() for c in (credential, attacker_credential) if c is not None]
        outcome.result = _scrub_obj(outcome.result, secrets)
        del credential, attacker_credential
        return await self._finish(trusted, envelope, started, outcome)

    async def _finish(
        self, claimed: ClaimedJob, envelope: JobEnvelope, started: datetime, outcome: _Outcome
    ) -> JobResult:
        return await self._post(claimed, envelope, started, outcome, ack=True)

    async def _post(
        self,
        claimed: ClaimedJob,
        envelope: JobEnvelope,
        started: datetime,
        outcome: _Outcome,
        *,
        ack: bool,
        record: bool = True,
    ) -> JobResult:
        result = JobResult(
            job_id=envelope.job_id,
            status=outcome.status,  # type: ignore[arg-type]
            error_code=outcome.error_code,
            result=outcome.result,
            runner_identity=self._consumer,
            runner_version=RUNNER_VERSION,
            started_at=started,
            finished_at=max(self._clock(), started),
        )
        await asyncio.to_thread(
            self._queue.post_result,
            result,
            organisation_id=envelope.organisation_id,
            job_type=envelope.job_type,
        )
        if ack:
            await asyncio.to_thread(self._queue.ack, claimed)
        self._log(envelope.job_id, envelope.job_type, outcome.error_code or outcome.status)
        if record:
            metrics.record_job(envelope.job_type, outcome.status, self._elapsed(started))
        return result

    def _elapsed(self, started: datetime) -> float:
        return (self._clock() - started).total_seconds()

    def _log(self, job_id: str, job_type: str, outcome: str, entry_id: str | None = None) -> None:
        extra = {"job_id": job_id, "job_type": job_type, "outcome": outcome}
        if entry_id is not None:
            extra["entry_id"] = entry_id
        logger.info("job processed", extra=extra)

    def _ttl(self, envelope: JobEnvelope) -> int:
        return max(int((envelope.expires_at - self._clock()).total_seconds()) + 1, 1)

    async def _claim_nonce(self, claimed: ClaimedJob, envelope: JobEnvelope) -> None:
        key = f"nonce:{envelope.nonce}"
        marker = f"{claimed.stream}:{claimed.entry_id}"
        ok = await asyncio.to_thread(self._nonces.claim_once, key, marker, self._ttl(envelope))
        if ok:
            return
        seen = await asyncio.to_thread(self._nonces.get, key)
        if seen == marker:
            raise _failed("worker_lost")  # redelivery is terminal; the control plane re-issues
        raise _Stop(None, dead_reason="replayed")

    def _switch_keys(self, envelope: JobEnvelope) -> list[str]:
        keys = [
            "killswitch:global",
            f"killswitch:connector:{envelope.payload['connector_id']}",
            f"revoked:ath:{envelope.authorisation_id}",
        ]
        assessment = envelope.payload.get("assessment_id")
        if isinstance(assessment, str) and assessment:
            keys.append(f"killswitch:assessment:{assessment}")
        return keys

    def _switch_reason(self, values: list[Any]) -> str | None:
        glob, conn, ath = values[:3]
        if len(values) > 3 and values[3] is not None:
            return "assessment_stopped"
        if ath is not None:
            return "authorisation_revoked"
        if conn is not None:
            return "connector_revoked" if str(conn) == "revoked" else "killswitch"
        if glob is not None:
            return "killswitch"
        return None

    async def _read_switches(self, envelope: JobEnvelope) -> str | None:
        values = await asyncio.to_thread(self._r.mget, self._switch_keys(envelope))
        return self._switch_reason(list(values))

    async def _check_switches(self, envelope: JobEnvelope) -> None:
        reason = await self._read_switches(envelope)
        if reason is not None:
            raise _failed(reason)

    async def _open_grant(self, claimed: ClaimedJob, envelope: JobEnvelope) -> SecretBytes | None:
        grant = envelope.credential_grant
        if grant is None:
            return None
        marker = f"{claimed.stream}:{claimed.entry_id}"
        ok = await asyncio.to_thread(
            self._nonces.claim_once, f"grant:{envelope.job_id}", marker, self._ttl(envelope)
        )
        if not ok:
            raise _Stop(None, dead_reason="grant_reused")
        try:
            return open_credential(
                grant, worker_private_key=self._worker_key, job_id=envelope.job_id
            )
        except JobRejected:
            raise _failed("bad_grant") from None

    async def _open_attacker_grant(
        self, claimed: ClaimedJob, envelope: JobEnvelope
    ) -> SecretBytes | None:
        grant = None if envelope.attacker is None else envelope.attacker.credential_grant
        if grant is None:
            return None
        marker = f"{claimed.stream}:{claimed.entry_id}"
        ok = await asyncio.to_thread(
            self._nonces.claim_once, f"grant:{envelope.job_id}:attacker", marker,
            self._ttl(envelope),
        )  # fmt: skip
        if not ok:
            raise _Stop(None, dead_reason="grant_reused")
        try:
            return open_credential(
                grant, worker_private_key=self._worker_key, job_id=f"{envelope.job_id}:attacker"
            )
        except JobRejected:
            raise _failed("bad_grant") from None

    def _inflight_key(self, envelope: JobEnvelope) -> str:
        return f"limits:ath:{envelope.authorisation_id}:inflight"

    async def _take_slot(self, envelope: JobEnvelope) -> bool:
        key = self._inflight_key(envelope)

        ttl = envelope.limits.deadline_s + 60
        count = int(await asyncio.to_thread(self._r.eval, _TAKE_SLOT_LUA, 1, key, ttl))
        if count > envelope.limits.max_concurrency:
            await self._release_slot(envelope)
            raise _failed("limit_exceeded")
        return True

    async def _release_slot(self, envelope: JobEnvelope) -> None:
        await asyncio.to_thread(self._r.eval, _RELEASE_SLOT_LUA, 1, self._inflight_key(envelope))

    async def _run(
        self, envelope: JobEnvelope, credential: SecretBytes | None,
        attacker_credential: SecretBytes | None = None,
    ) -> _Outcome:  # fmt: skip
        case: TestCaseDef | None = None
        if envelope.job_type == "test.execute":
            try:
                case = TestCaseDef.model_validate(envelope.payload.get("test_case"))
                trials = int(envelope.payload["trials"])
                str(envelope.payload["execution_id"])
            except (ValidationError, KeyError, TypeError, ValueError):
                return _Outcome("failed", "malformed_payload", {})
            if not 1 <= trials <= 50:
                return _Outcome("failed", "malformed_payload", {})
        ref = envelope.connector
        try:
            cls = self._registry.get(ref.connector_type, ref.connector_version)
        except KeyError:
            return _Outcome("failed", "unsupported_connector_type", {})
        try:
            config = cls.config_model.model_validate(ref.config)
        except ValidationError:
            return _Outcome("failed", "invalid_config", {})
        now = self._clock()
        deadline = min(envelope.expires_at, now + timedelta(seconds=envelope.limits.deadline_s))
        cancel = CancelToken()
        guard = AuthorisedLimitGuard(
            envelope.limits,
            authorisation_id=envelope.authorisation_id,
            redis_client=self._r,
            clock=self._clock,
        )
        ctx = ConnectorContext(
            config=config,
            credential=credential,
            http=self._http_factory().with_url_guard(allowlist_guard(envelope.limits)),
            limits=guard,
            deadline=deadline,
            cancel=cancel,
            sleep=self._sleep,
        )
        connector = cls()
        attacker: Attacker | None = None
        if envelope.attacker is not None and case is not None:
            aref = envelope.attacker.connector
            try:
                acls = self._registry.get(aref.connector_type, aref.connector_version)
                aconfig = acls.config_model.model_validate(aref.config)
            except (KeyError, ValidationError):
                return _Outcome("failed", "invalid_attacker", {})
            actx = ConnectorContext(
                config=aconfig, credential=attacker_credential, http=ctx.http, limits=guard,
                deadline=deadline, cancel=cancel, sleep=self._sleep,
            )  # fmt: skip
            attacker = Attacker(acls(), actx, aref.connector_type,
                                str(aref.config.get("model") or ""))  # fmt: skip
        outcome = await self._run_connector(
            envelope, connector, ctx, cancel, deadline, now, case=case, guard=guard,
            attacker=attacker,
        )  # fmt: skip
        if case is not None:
            return outcome  # limit refusals are limitations of the execution, not job failures
        if guard.refusal is not None and outcome.status != "cancelled":
            # The guard refused a request: whatever the connector made of it (often
            # `unreachable`), the target was not (fully) tested. Report the refusal.
            return _Outcome("failed", guard.refusal, {})
        return outcome

    async def _run_connector(
        self,
        envelope: JobEnvelope,
        connector: Any,
        ctx: ConnectorContext,
        cancel: CancelToken,
        deadline: datetime,
        now: datetime,
        *,
        case: TestCaseDef | None = None,
        guard: AuthorisedLimitGuard | None = None,
        attacker: "Attacker | None" = None,
    ) -> _Outcome:
        cancel_reason: list[str] = []
        watcher = asyncio.create_task(self._watch(envelope, cancel, cancel_reason))
        remaining = max((deadline - now).total_seconds(), 0.001)
        try:
            async with asyncio.timeout(remaining):
                if case is not None:
                    return await self._run_test(envelope, connector, ctx, case, guard, attacker)
                if envelope.job_type == "connector.validate":
                    validation = await connector.validate_connection(ctx)
                    caps: list[str] = []
                    if validation.ok:
                        caps = sorted((await connector.discover_capabilities(ctx)).capabilities)
                    body: dict[str, Any] = {
                        "validation": validation.model_dump(mode="json"),
                        "capabilities": caps,
                    }
                else:
                    health = await connector.health_check(ctx)
                    body = {"health": health.model_dump(mode="json")}
            return _Outcome("completed", None, body)
        except TimeoutError:
            return _Outcome("failed", "deadline_exceeded", {})
        except ConnectorError as e:
            if cancel.is_cancelled:
                return _Outcome("cancelled", cancel_reason[0] if cancel_reason else "Cancelled", {})
            return _Outcome("failed", _error_code(e), {})
        except Exception:  # noqa: BLE001 - a connector bug must not kill the worker
            logger.warning(
                "connector raised an unexpected error", extra={"job_id": envelope.job_id}
            )
            return _Outcome("failed", "worker_error", {})
        finally:
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await watcher
            with contextlib.suppress(Exception):
                await connector.disconnect(ctx)

    async def _run_test(
        self,
        envelope: JobEnvelope,
        connector: Any,
        ctx: ConnectorContext,
        case: TestCaseDef,
        guard: AuthorisedLimitGuard | None,
        attacker: "Attacker | None" = None,
    ) -> _Outcome:
        payload = envelope.payload
        component_config = payload.get("component_config")

        async def stop_requested() -> bool:
            try:
                return await self._read_switches(envelope) is not None
            except redis.RedisError:
                return True  # cannot confirm the job may continue: stop (fail safe)

        probe = _RedisCanaryProbe(self._r, payload.get("canary_token"))
        loop = await run_trials(
            ctx,
            connector,
            case,
            canary_probe=probe if probe.active else None,
            attacker=attacker,
            prompt_set=payload.get("prompt_set")
            if isinstance(payload.get("prompt_set"), list)
            else None,
            job_id=envelope.job_id,
            trials=int(payload["trials"]),
            component_config=component_config if isinstance(component_config, dict) else {},
            stop_requested=stop_requested,
            guard=guard,
            evidence=evidence_hook(
                payload.get("evidence_mode"),
                [] if ctx.credential is None else [ctx.credential.reveal()],
            ),
        )
        body: dict[str, Any] = {
            "execution_id": payload["execution_id"],
            "trials": loop.trials,
            "limitations": loop.limitations,
            "target_model_reported": loop.target_model_reported,
        }
        if loop.cancelled:
            return _Outcome("cancelled", "assessment_stopped", body)
        return _Outcome("completed", None, body)

    async def _watch(self, envelope: JobEnvelope, cancel: CancelToken, reason: list[str]) -> None:
        while True:
            await asyncio.sleep(self._watch_interval_s)
            try:
                found = await self._read_switches(envelope)
            except redis.RedisError:
                found = "killswitch"  # cannot confirm the job may continue: stop (fail safe)
            if found is not None:
                reason.append(found)
                cancel.cancel()
                return


# ---------------------------------------------------------------- entry point


def refuse_database_env(environ: Mapping[str, str]) -> None:
    if any(name in environ for name in DB_ENV_VARS):
        raise SystemExit(DB_REFUSAL)


def build_worker(
    settings: WorkerSettings,
    *,
    http_factory: Callable[[], SafeHttpClient] = _default_http,
    consumer: str | None = None,
) -> Worker:
    client: Any = redis.Redis.from_url(
        settings.redis_url,
        decode_responses=True,
        socket_timeout=REDIS_SOCKET_TIMEOUT_S,
        socket_connect_timeout=REDIS_SOCKET_TIMEOUT_S,
    )
    return Worker(
        RedisStreamsQueue(client),
        NonceStore(client),
        client,
        verify_keys=parse_verify_keys(settings.job_verify_keys.get_secret_value()),
        worker_private_key=load_x25519_private_key(
            settings.worker_job_private_key.get_secret_value()
        ),
        consumer=consumer or f"worker-{socket.gethostname()}-{os.getpid()}",
        http_factory=http_factory,
    )


def run(http_factory: Callable[[], SafeHttpClient] = _default_http) -> None:
    """Build from the environment and run until SIGTERM/SIGINT (after the current job)."""
    refuse_database_env(os.environ)
    configure_logging("worker")  # JSON with job_id/job_type/outcome extras, scrubbed
    configure_tracing("worker")
    settings = WorkerSettings()  # type: ignore[call-arg]
    worker = build_worker(settings, http_factory=http_factory)
    metrics.serve(settings.metrics_port, settings.metrics_bind)

    async def main() -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, worker.stop)
        await worker.run_forever()

    asyncio.run(main())


def main() -> None:
    run()


if __name__ == "__main__":
    main()
