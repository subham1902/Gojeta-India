"""Build, sign and enqueue connector jobs (M4 Task 4).

Two steps, so plaintext never sits inside a transaction that can roll back:

1. `record_job` runs inside the caller's transaction and inserts the `connector_jobs` row
   (status `issued`). The caller commits.
2. `Dispatcher.dispatch` runs after that commit (FastAPI `BackgroundTasks` for the API, directly
   for the scheduler). It resolves the credential through `resolve_credential` (its own committed
   transaction), seals it to the worker key, signs the envelope and enqueues it. Any failure marks
   the job `failed` with a snake_case `error_code` and applies `job_failed` to a validating
   connector, in a fresh transaction. Nothing secret is logged: only the job ID and the code.
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from sqlalchemy import Connection, text

from gojeta.common.config import Settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.jobs.grants import load_x25519_public_key, seal_credential
from gojeta.common.jobs.protocol import (
    AttackerRef,
    ConnectorRef,
    JobEnvelope,
    JobLimits,
    JobType,
    SignedJob,
    new_nonce,
)
from gojeta.common.jobs.signing import load_private_key, sign_job
from gojeta.common.secrets_util import SecretBytes
from gojeta.common.time import utcnow
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.authorisations.service import AuthorisationOut
from gojeta.control_plane.connectors.lifecycle import Event, Status, next_status
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction
from gojeta.control_plane.secrets.resolve import resolve_credential
from gojeta.control_plane.secrets.store import SecretDecryptError, SecretNotFound, SecretStore

logger = logging.getLogger("gojeta.control_plane.jobs")

JOB_TTL = timedelta(minutes=15)  # protocol ceiling is 30 min for connector jobs
DEADLINE_S = 120
MAX_REQUESTS = {"connector.validate": 10, "connector.health": 3}
MAX_TOKENS_PER_JOB = 1000

# Compare-and-delete: only a suspend marker is cleared; a revoke marker is permanent.
_CLEAR_SUSPEND = (
    "if redis.call('get', KEYS[1]) == 'suspended' then return redis.call('del', KEYS[1]) end"
    " return 0"
)


def killswitch_key(connector_id: str) -> str:
    return f"killswitch:connector:{connector_id}"


class EnqueueQueue(Protocol):
    def enqueue(
        self, signed: SignedJob, *, job_id: str, job_type: JobType, organisation_id: str
    ) -> str: ...


class JobKeysNotConfigured(Exception):
    def __init__(self) -> None:
        super().__init__("job signing keys are not configured")


@dataclass(frozen=True)
class PendingJob:
    """A recorded, not yet dispatched job. Holds only non-secret data (a secret *reference*)."""

    job_id: str
    job_type: JobType
    organisation_id: str
    project_id: str
    connector_id: str
    connector_type: str
    connector_version: str
    config: dict[str, Any] = field(repr=False)
    credential_ref: str | None = field(repr=False)
    authorisation: AuthorisationOut = field(repr=False)
    issued_at: datetime
    expires_at: datetime
    nonce: str = field(repr=False)
    clear_suspend_killswitch: bool = False
    # test.execute (M6): extra payload fields and the per-job request cap.
    payload_extra: dict[str, Any] = field(default_factory=dict, repr=False)
    max_requests: int | None = None
    table: str = "connector_jobs"
    # Adaptive cases (G-ADR-029): the attacker model connector, resolved like the target's.
    attacker_connector_id: str | None = None
    attacker_connector_type: str | None = None
    attacker_connector_version: str | None = None
    attacker_config: dict[str, Any] | None = field(default=None, repr=False)
    attacker_credential_ref: str | None = field(default=None, repr=False)


TEST_DEADLINE_S = 30 * 60


def limits_for(
    job_type: JobType, a: AuthorisationOut, max_requests: int | None = None
) -> JobLimits:
    """Per-job limits derived from the authorisation (G-ADR-018): small caps for connector
    jobs, plus the authorisation's scope and totals for the worker to enforce. Test jobs get
    a request cap sized to their trials; their token use is bounded only by the
    authorisation's cumulative token budget."""
    cap = max_requests if max_requests is not None else MAX_REQUESTS.get(job_type, 1)
    tokens: int | None = MAX_TOKENS_PER_JOB
    if job_type == "test.execute":
        tokens = a.max_tokens_total
    elif a.max_tokens_total is not None:
        tokens = min(MAX_TOKENS_PER_JOB, a.max_tokens_total)
    return JobLimits(
        max_requests=min(cap, a.max_requests_total),
        max_tokens=tokens,
        rate_limit_per_minute=a.rate_limit_per_minute,
        max_concurrency=a.max_concurrency,
        deadline_s=TEST_DEADLINE_S if job_type == "test.execute" else DEADLINE_S,
        target_allowlist=list(a.target_allowlist),
        valid_until=a.valid_until,
        allowed_windows=list(a.allowed_windows),
        max_requests_total=a.max_requests_total,
        max_tokens_total=a.max_tokens_total,
        max_cost_minor_units=a.max_cost_minor_units,
        cost_currency=a.cost_currency,
    )


def record_job(
    conn: Connection,
    *,
    organisation_id: str,
    project_id: str,
    connector_id: str,
    connector_type: str,
    connector_version: str,
    config: dict[str, Any],
    credential_ref: str | None,
    authorisation: AuthorisationOut,
    job_type: JobType,
    now: datetime,
    clear_suspend_killswitch: bool = False,
) -> PendingJob:
    """Insert the `connector_jobs` row (status `issued`) in the caller's transaction."""
    expires = min(now + JOB_TTL, authorisation.valid_until)
    if expires <= now:
        raise ApiError(
            ErrorCode.AUTHORISATION_REQUIRED, "The authorisation expires before the job could run."
        )
    job_id = new_id("job")
    conn.execute(
        text(
            "INSERT INTO connector_jobs (id, organisation_id, connector_id, job_type,"
            " authorisation_id, authorisation_sha256, status, issued_at, expires_at)"
            " VALUES (:id, :org, :c, :t, :a, :sha, 'issued', :iat, :exp)"
        ),
        {
            "id": job_id,
            "org": organisation_id,
            "c": connector_id,
            "t": job_type,
            "a": authorisation.id,
            "sha": authorisation.canonical_sha256,
            "iat": now,
            "exp": expires,
        },
    )
    return PendingJob(
        job_id=job_id,
        job_type=job_type,
        organisation_id=organisation_id,
        project_id=project_id,
        connector_id=connector_id,
        connector_type=connector_type,
        connector_version=connector_version,
        config=config,
        credential_ref=credential_ref,
        authorisation=authorisation,
        issued_at=now,
        expires_at=expires,
        nonce=new_nonce(),
        clear_suspend_killswitch=clear_suspend_killswitch,
    )


def mark_dispatch_failed(pending: PendingJob, ctx: RequestContext, error_code: str) -> None:
    """Job -> failed; a validating connector -> failed (event `job_failed`). Idempotent."""
    if pending.table == "execution_jobs":
        from gojeta.control_plane.assessments.results import fail_test_job

        with tenant_transaction(pending.organisation_id) as conn:
            fail_test_job(conn, pending.organisation_id, pending.job_id, error_code)
        return
    with tenant_transaction(pending.organisation_id) as conn:
        hit = conn.execute(
            text(
                "UPDATE connector_jobs SET status = 'failed', error_code = :e,"
                " completed_at = now() WHERE id = :j AND organisation_id = :o"
                " AND status = 'issued' RETURNING 1"
            ),
            {"e": error_code, "j": pending.job_id, "o": pending.organisation_id},
        ).first()
        if hit is None:
            return
        row = conn.execute(
            text("SELECT status FROM connectors WHERE id = :c AND organisation_id = :o FOR UPDATE"),
            {"c": pending.connector_id, "o": pending.organisation_id},
        ).first()
        if row is None or row.status != Status.validating:
            return
        if pending.job_type != "connector.validate":
            return
        new = next_status(Status.validating, Event.job_failed)
        conn.execute(
            text(
                "UPDATE connectors SET status = :s, status_reason = :e, updated_at = now()"
                " WHERE id = :c AND organisation_id = :o"
            ),
            {"s": new.value, "e": error_code, "c": pending.connector_id,
             "o": pending.organisation_id},
        )  # fmt: skip
        record_audit(
            conn,
            ctx,
            action="connector.validation_failed",
            resource_type="connector",
            resource_id=pending.connector_id,
            outcome="error",
            details={"job_id": pending.job_id, "error_code": error_code},
        )


@dataclass(frozen=True)
class Dispatcher:
    queue: EnqueueQueue
    store: SecretStore
    redis: Any
    signing_key: Ed25519PrivateKey = field(repr=False)
    key_id: str
    worker_public_key: X25519PublicKey = field(repr=False)
    clock: Callable[[], datetime] = utcnow

    @classmethod
    def from_settings(
        cls, settings: Settings, *, queue: EnqueueQueue, store: SecretStore, redis_client: Any
    ) -> "Dispatcher":
        if (
            settings.job_signing_key is None
            or not settings.job_signing_key_id
            or settings.worker_job_public_key is None
        ):
            raise JobKeysNotConfigured
        try:
            signing = load_private_key(settings.job_signing_key.get_secret_value())
            worker = load_x25519_public_key(settings.worker_job_public_key.get_secret_value())
        except ValueError:
            raise JobKeysNotConfigured from None
        return cls(
            queue=queue,
            store=store,
            redis=redis_client,
            signing_key=signing,
            key_id=settings.job_signing_key_id,
            worker_public_key=worker,
        )

    def build_signed(
        self, pending: PendingJob, credential: SecretBytes | None,
        attacker_credential: SecretBytes | None = None,
    ) -> SignedJob:  # fmt: skip
        attacker = None
        if pending.attacker_connector_id is not None:
            assert pending.attacker_connector_type and pending.attacker_connector_version
            attacker = AttackerRef(
                connector_id=pending.attacker_connector_id,
                connector=ConnectorRef(
                    connector_type=pending.attacker_connector_type,
                    connector_version=pending.attacker_connector_version,
                    config=pending.attacker_config or {},
                ),
                credential_grant=None if attacker_credential is None else seal_credential(
                    attacker_credential.reveal(), worker_public_key=self.worker_public_key,
                    job_id=f"{pending.job_id}:attacker",
                ),
            )  # fmt: skip
        grant = (
            None
            if credential is None
            else seal_credential(
                credential.reveal(), worker_public_key=self.worker_public_key, job_id=pending.job_id
            )
        )
        envelope = JobEnvelope(
            job_id=pending.job_id,
            job_type=pending.job_type,
            organisation_id=pending.organisation_id,
            project_id=pending.project_id,
            authorisation_id=pending.authorisation.id,
            authorisation_sha256=pending.authorisation.canonical_sha256,
            connector=ConnectorRef(
                connector_type=pending.connector_type,
                connector_version=pending.connector_version,
                config=pending.config,
            ),
            credential_grant=grant,
            attacker=attacker,
            payload={"connector_id": pending.connector_id, **pending.payload_extra},
            limits=limits_for(pending.job_type, pending.authorisation, pending.max_requests),
            evidence_uploads=[],
            issued_at=pending.issued_at,
            expires_at=pending.expires_at,
            nonce=pending.nonce,
        )
        return sign_job(envelope, private_key=self.signing_key, key_id=self.key_id)

    def dispatch(self, pending: PendingJob, ctx: RequestContext) -> bool:
        """Resolve, seal, sign, enqueue. Never raises: on failure marks the job failed."""
        stage = "resolve"
        try:
            if pending.clear_suspend_killswitch:
                # Before resolve/sign: a failed dispatch must not leave a stale suspend marker
                # that would make the worker refuse every later validate of this connector.
                stage = "killswitch"
                self.redis.eval(_CLEAR_SUSPEND, 1, killswitch_key(pending.connector_id))
            stage = "resolve"
            credential = (
                None
                if pending.credential_ref is None
                else resolve_credential(ctx=ctx, ref=pending.credential_ref, store=self.store)
            )
            attacker_credential = (
                None
                if pending.attacker_credential_ref is None
                else resolve_credential(ctx=ctx, ref=pending.attacker_credential_ref,
                                        store=self.store)
            )  # fmt: skip
            stage = "sign"
            signed = self.build_signed(pending, credential, attacker_credential)
            del credential, attacker_credential
            stage = "enqueue"
            self.queue.enqueue(
                signed,
                job_id=pending.job_id,
                job_type=pending.job_type,
                organisation_id=pending.organisation_id,
            )
            return True
        except Exception as e:  # noqa: BLE001 - every failure must end the job, not the loop
            code = _error_code(stage, e)
        logger.warning("job dispatch failed", extra={"job_id": pending.job_id, "error_code": code})
        try:
            mark_dispatch_failed(pending, ctx, code)
        except Exception:  # noqa: BLE001 - the Task 6 expiry sweep is the backstop
            logger.error("could not record dispatch failure", extra={"job_id": pending.job_id})
        return False


def _error_code(stage: str, e: Exception) -> str:
    if isinstance(e, SecretNotFound):
        return "credential_not_found"
    if isinstance(e, SecretDecryptError):
        return "credential_unreadable"
    if stage == "resolve":
        return "credential_resolution_failed"
    if stage == "sign":
        return "signing_failed"
    if stage == "killswitch":
        return "killswitch_clear_failed"
    return "enqueue_failed"
