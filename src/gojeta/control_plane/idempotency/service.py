"""Idempotency keys: replay a stored response, reject key reuse, serialise concurrent requests.

The claim on a key is a placeholder row written in its own committed transaction so that a
concurrent request (separate connection) sees it immediately. The final response is stored
through the request connection, atomically with the business write.
"""

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Connection, Engine, text

from gojeta.common.config import get_settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction

MAX_KEY_LENGTH = 128
RETENTION_HOURS = 24
IN_PROGRESS_TIMEOUT_MINUTES = 5  # a placeholder older than this is a crashed worker's
_CLAIM_ATTEMPTS = 3


_CREDENTIAL_DOMAIN = b"idem-credential|"


def redact_credential(body: bytes, pepper: bytes) -> bytes:
    """Replace a top-level string ``credential`` in a JSON object body with its HMAC-SHA256
    under the pepper, so the stored request hash is not an unsalted hash of a secret (which a
    database reader could brute-force). Equal credentials still give equal hashes. Any other
    body is returned unchanged."""
    if b"credential" not in body:
        return body
    try:
        doc = json.loads(body)
    except ValueError:
        return body
    if not isinstance(doc, dict) or not isinstance(doc.get("credential"), str):
        return body
    mac = hmac.new(
        pepper, _CREDENTIAL_DOMAIN + doc["credential"].encode(), hashlib.sha256
    ).hexdigest()
    doc["credential"] = f"hmac-sha256:{mac}"
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def request_hash(method: str, path: str, body: bytes) -> str:
    h = hashlib.sha256()
    h.update(method.encode() + b"|" + path.encode() + b"|" + body)
    return h.hexdigest()


def _claim(engine: Engine | None, org_id: str, key: str, digest: str) -> tuple[str, Any]:
    """Return ("owned", None), ("replay", (status, body)) or raise. Runs in its own transactions."""
    for _ in range(_CLAIM_ATTEMPTS):
        with tenant_transaction(org_id, engine=engine) as c:
            inserted = c.execute(
                text(
                    "INSERT INTO idempotency_keys (organisation_id, key, request_hash)"
                    " VALUES (:o, :k, :h) ON CONFLICT DO NOTHING RETURNING 1"
                ),
                {"o": org_id, "k": key, "h": digest},
            ).first()
            if inserted:
                return "owned", None
            taken = c.execute(
                text(
                    "UPDATE idempotency_keys SET request_hash = :h, created_at = now(),"
                    " response_status = NULL, response_body = NULL"
                    " WHERE organisation_id = :o AND key = :k AND ("
                    f"created_at < now() - interval '{RETENTION_HOURS} hours'"
                    " OR (response_status IS NULL AND"
                    f" created_at < now() - interval '{IN_PROGRESS_TIMEOUT_MINUTES} minutes'))"
                    " RETURNING 1"
                ),
                {"o": org_id, "k": key, "h": digest},
            ).first()
            if taken:
                return "owned", None
            row = c.execute(
                text(
                    "SELECT request_hash, response_status, response_body FROM idempotency_keys"
                    " WHERE organisation_id = :o AND key = :k"
                ),
                {"o": org_id, "k": key},
            ).first()
        if row is None:  # released between our insert and select; try again
            continue
        if row.request_hash != digest:
            raise ApiError(
                ErrorCode.IDEMPOTENCY_KEY_REUSED,
                "Idempotency-Key was already used with a different request.",
            )
        if row.response_status is None:
            raise ApiError(
                ErrorCode.CONFLICT, "A request with this Idempotency-Key is in progress."
            )
        return "replay", (row.response_status, row.response_body)
    raise ApiError(ErrorCode.CONFLICT, "A request with this Idempotency-Key is in progress.")


def _release(engine: Engine | None, org_id: str, key: str, digest: str) -> None:
    with tenant_transaction(org_id, engine=engine) as c:
        c.execute(
            text(
                "DELETE FROM idempotency_keys WHERE organisation_id = :o AND key = :k"
                " AND request_hash = :h AND response_status IS NULL"
            ),
            {"o": org_id, "k": key, "h": digest},
        )


@dataclass(frozen=True)
class Claim:
    """Outcome of `claim`: either a stored response to replay, or ownership of the key."""

    org_id: str
    key: str
    digest: str
    replay: tuple[int, dict[str, Any]] | None = None

    @property
    def owned(self) -> bool:
        return self.replay is None


def claim(
    engine: Engine | None,
    ctx: RequestContext,
    *,
    key: str | None,
    method: str,
    path: str,
    body: bytes,
) -> Claim:
    """Claim (organisation, key) in its own committed transaction.

    Must run before the request transaction checks out its connection (never hold two pooled
    connections at once). A replayed response carries the current request id.
    """
    if not key:
        raise ApiError(
            ErrorCode.BAD_REQUEST,
            "Idempotency-Key header is required.",
            {"header": "Idempotency-Key"},
        )
    if len(key) > MAX_KEY_LENGTH:
        raise ApiError(
            ErrorCode.VALIDATION_FAILED,
            f"Idempotency-Key must be at most {MAX_KEY_LENGTH} characters.",
            {"header": "Idempotency-Key"},
        )
    org_id = ctx.organisation_id
    pepper = get_settings().api_key_pepper.get_secret_value().encode()
    digest = request_hash(method, path, redact_credential(body, pepper))
    state, stored = _claim(engine, org_id, key, digest)
    if state == "replay":
        status, stored_body = stored
        replayed: dict[str, Any] = dict(stored_body)
        replayed["meta"] = {**replayed.get("meta", {}), "request_id": ctx.request_id}
        return Claim(org_id, key, digest, (int(status), replayed))
    return Claim(org_id, key, digest)


def complete(conn: Connection, claimed: Claim, status: int, response: dict[str, Any]) -> None:
    """Store the response through the request connection (atomic with the business write).

    Only succeeds while our placeholder is still ours (same hash, no response yet). If the claim
    was taken over meanwhile, raise CONFLICT so the request transaction rolls back its write.
    """
    done = conn.execute(
        text(
            "UPDATE idempotency_keys SET response_status = :s, response_body = CAST(:b AS jsonb)"
            " WHERE organisation_id = :o AND key = :k AND request_hash = :h"
            " AND response_status IS NULL"
        ),
        {
            "s": status,
            "b": json.dumps(response),
            "o": claimed.org_id,
            "k": claimed.key,
            "h": claimed.digest,
        },
    )
    if done.rowcount == 0:
        raise ApiError(ErrorCode.CONFLICT, "A request with this Idempotency-Key is in progress.")


def release(engine: Engine | None, claimed: Claim) -> None:
    """Delete our placeholder (own committed transaction); no-op for replays."""
    if claimed.owned:
        _release(engine, claimed.org_id, claimed.key, claimed.digest)
