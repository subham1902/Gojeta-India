"""Idempotency keys: replay a stored response, reject key reuse, serialise concurrent requests.

The claim on a key is a placeholder row written in its own committed transaction so that a
concurrent request (separate connection) sees it immediately. The final response is stored
through the request connection, atomically with the business write.
"""

import hashlib
import json
from collections.abc import Callable
from typing import Any

from sqlalchemy import Connection, text

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction

MAX_KEY_LENGTH = 128
RETENTION_HOURS = 24
IN_PROGRESS_TIMEOUT_MINUTES = 5  # a placeholder older than this is a crashed worker's
_CLAIM_ATTEMPTS = 3


def request_hash(method: str, path: str, body: bytes) -> str:
    h = hashlib.sha256()
    h.update(method.encode() + b"|" + path.encode() + b"|" + body)
    return h.hexdigest()


def _claim(conn: Connection, org_id: str, key: str, digest: str) -> tuple[str, Any]:
    """Return ("owned", None), ("replay", (status, body)) or raise. Runs in its own transactions."""
    engine = conn.engine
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


def _release(conn: Connection, org_id: str, key: str, digest: str) -> None:
    with tenant_transaction(org_id, engine=conn.engine) as c:
        c.execute(
            text(
                "DELETE FROM idempotency_keys WHERE organisation_id = :o AND key = :k"
                " AND request_hash = :h AND response_status IS NULL"
            ),
            {"o": org_id, "k": key, "h": digest},
        )


def run_idempotent(
    conn: Connection,
    ctx: RequestContext,
    *,
    key: str | None,
    method: str,
    path: str,
    body: bytes,
    handler: Callable[[], tuple[int, dict[str, Any]]],
) -> tuple[int, dict[str, Any]]:
    """Run `handler` at most once per (organisation, key); replay its stored response otherwise.

    A replayed response carries the current request id in `meta.request_id`.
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
    digest = request_hash(method, path, body)
    state, stored = _claim(conn, org_id, key, digest)
    if state == "replay":
        status, stored_body = stored
        replayed: dict[str, Any] = dict(stored_body)
        replayed["meta"] = {**replayed.get("meta", {}), "request_id": ctx.request_id}
        return int(status), replayed
    try:
        status, response = handler()
    except BaseException:
        _release(conn, org_id, key, digest)
        raise
    conn.execute(
        text(
            "UPDATE idempotency_keys SET response_status = :s, response_body = CAST(:b AS jsonb)"
            " WHERE organisation_id = :o AND key = :k"
        ),
        {"s": status, "b": json.dumps(response), "o": org_id, "k": key},
    )
    return status, response
