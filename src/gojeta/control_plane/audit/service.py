"""Append-only audit trail. Callers own the transaction; nothing here commits."""

import json
import re
from collections.abc import Mapping
from typing import Any, Literal

from sqlalchemy import Connection, text

from gojeta.common.ids import new_id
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
