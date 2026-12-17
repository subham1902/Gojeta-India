"""Append-only audit trail. Callers own the transaction; nothing here commits."""

import json
import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel
from sqlalchemy import Connection, text

from gojeta.common.ids import new_id
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.control_plane.context import RequestContext

_ACTION_RE = re.compile(r"[a-z_]+\.[a-z_]+")
_SENSITIVE = ("secret", "password", "api_key", "token")
REDACTED = "[REDACTED]"


def _is_sensitive(key: str) -> bool:
    k = key.lower()
    return any(k == s or k.endswith("_" + s) for s in _SENSITIVE)


def _redact(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            k: REDACTED if isinstance(k, str) and _is_sensitive(k) else _redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [_redact(v) for v in value]
    return value


def record_audit(
    conn: Connection,
    ctx: RequestContext,
    *,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: Literal["success", "denied", "error"] = "success",
    details: Mapping[str, Any] | None = None,
) -> str:
    """Insert one audit row in the caller's transaction and return its `aud_` ID."""
    if not _ACTION_RE.fullmatch(action):
        raise ValueError(f"invalid audit action {action[:64]!r}; expected 'noun.verb'")
    audit_id = new_id("aud")
    conn.execute(
        text(
            "INSERT INTO audit_events (id, organisation_id, actor_type, actor_id, action,"
            " resource_type, resource_id, request_id, ip, user_agent, outcome, details)"
            " VALUES (:id, :org, :at, :aid, :action, :rt, :rid, :req, CAST(:ip AS inet), :ua,"
            " :outcome, CAST(:details AS jsonb))"
        ),
        {
            "id": audit_id,
            "org": ctx.organisation_id,
            "at": ctx.actor_type,
            "aid": ctx.actor_id,
            "action": action,
            "rt": resource_type,
            "rid": resource_id if resource_id is not None else "",
            "req": ctx.request_id,
            "ip": ctx.ip,
            "ua": ctx.user_agent,
            "outcome": outcome,
            "details": json.dumps(_redact(details or {})),
        },
    )
    return audit_id


class AuditEventOut(BaseModel):
    id: str
    occurred_at: datetime
    actor_type: str
    actor_id: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    request_id: str
    details: dict[str, Any]


_AUDIT_COLUMNS = (
    "id, occurred_at, actor_type, actor_id, action, resource_type, resource_id,"
    " outcome, request_id, details"
)


def list_audit_events(
    conn: Connection,
    ctx: RequestContext,
    *,
    limit: int,
    cursor: str | None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    action: str | None = None,
    since: datetime | None = None,
) -> Page[AuditEventOut]:
    """Newest first by (occurred_at, id); `since` is inclusive (occurred_at >= since)."""
    sql = f"SELECT {_AUDIT_COLUMNS} FROM audit_events WHERE organisation_id = :org"
    params: dict[str, Any] = {"org": ctx.organisation_id, "n": limit + 1}
    for column, value in (
        ("resource_type", resource_type),
        ("resource_id", resource_id),
        ("action", action),
    ):  # column names are literals from this tuple
        if value is not None:
            sql += f" AND {column} = :{column}"
            params[column] = value
    if since is not None:
        sql += " AND occurred_at >= :since"
        params["since"] = since
    if cursor is not None:
        c_at, c_id = decode_cursor(cursor)
        sql += " AND (occurred_at, id) < (CAST(:c AS timestamptz), :i)"
        params |= {"c": c_at, "i": c_id}
    sql += " ORDER BY occurred_at DESC, id DESC LIMIT :n"
    rows = [AuditEventOut(**r._mapping) for r in conn.execute(text(sql), params)]
    items = rows[:limit]
    next_cursor = encode_cursor(items[-1].occurred_at, items[-1].id) if len(rows) > limit else None
    return Page(items=items, next_cursor=next_cursor)
