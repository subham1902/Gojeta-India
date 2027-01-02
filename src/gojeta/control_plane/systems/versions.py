"""Configuration versioning (M5 D4). Callers own the transaction; nothing here commits.

Every write path calls `lock_system` first (`SELECT ... FOR UPDATE` on the ai_systems row), then
changes rows, then `record_version`, which snapshots the database state as version N+1. The row
lock serialises writers, so versions never skip or repeat; `UNIQUE (system_id, version)` is the
backstop.
"""

import json
import re
from typing import Any

from sqlalchemy import Connection, Row, text

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.systems.models import (
    AiSystemOut,
    ComponentOut,
    ConfigVersionOut,
    ConfigVersionSummary,
)
from gojeta.control_plane.systems.snapshot import build_snapshot

SYSTEM_COLUMNS = (
    "id, organisation_id, project_id, name, description, environment, owner_contact, status,"
    " current_config_version, created_at, updated_at"
)
COMPONENT_COLUMNS = (
    "id, organisation_id, system_id, component_type, name, connector_id, parent_component_id,"
    " model_provider, model_name, model_version, config, in_scope, execution_location, runner_id,"
    " created_at, updated_at"
)
_VERSION_SUMMARY_COLUMNS = "id, system_id, version, change_summary, created_by, created_at"
_ID_BODY = r"_[0-9A-HJKMNP-TV-Z]{26}"
_SYSTEM_ID_RE = re.compile(rf"sys{_ID_BODY}")


def well_formed(prefix: str, value: str) -> bool:
    """A path ID that cannot exist (wrong shape, NUL) is a 404 without touching the database."""
    return re.fullmatch(rf"{prefix}{_ID_BODY}", value) is not None


# ---------------------------------------------------------------- row mappers (A14)


def system_from_row(row: Row[Any]) -> AiSystemOut:
    return AiSystemOut(**row._mapping)


def component_from_row(row: Row[Any]) -> ComponentOut:
    return ComponentOut(**row._mapping)


def system_not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "AI system not found.")


def _version_not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "Version not found.")


# ---------------------------------------------------------------- reads and lock


def _select_system(
    conn: Connection, ctx: RequestContext, system_id: str, *, lock: bool
) -> AiSystemOut:
    if not _SYSTEM_ID_RE.fullmatch(system_id):
        raise system_not_found()
    row = conn.execute(
        text(
            f"SELECT {SYSTEM_COLUMNS} FROM ai_systems WHERE id = :id AND organisation_id = :org"
            + (" FOR UPDATE" if lock else "")
        ),
        {"id": system_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise system_not_found()
    return system_from_row(row)


def read_system(conn: Connection, ctx: RequestContext, system_id: str) -> AiSystemOut:
    return _select_system(conn, ctx, system_id, lock=False)


def lock_system(conn: Connection, ctx: RequestContext, system_id: str) -> AiSystemOut:
    return _select_system(conn, ctx, system_id, lock=True)


def all_components(conn: Connection, ctx: RequestContext, system_id: str) -> list[ComponentOut]:
    rows = conn.execute(
        text(
            f"SELECT {COMPONENT_COLUMNS} FROM system_components"
            " WHERE system_id = :sid AND organisation_id = :org"
        ),
        {"sid": system_id, "org": ctx.organisation_id},
    )
    return [component_from_row(r) for r in rows]


# ---------------------------------------------------------------- writes


def record_version(
    conn: Connection,
    ctx: RequestContext,
    system_id: str,
    *,
    base_version: int,
    change_summary: str,
) -> int:
    """Snapshot the system as it is now in this transaction and make it version base+1.
    The caller holds the row lock from `lock_system` (or has just inserted the row)."""
    version = base_version + 1
    conn.execute(
        text(
            "UPDATE ai_systems SET current_config_version = :v, updated_at = now()"
            " WHERE id = :id AND organisation_id = :org"
        ),
        {"v": version, "id": system_id, "org": ctx.organisation_id},
    )
    system = read_system(conn, ctx, system_id)
    snapshot = build_snapshot(system, all_components(conn, ctx, system_id))
    conn.execute(
        text(
            "INSERT INTO system_config_versions (id, organisation_id, system_id, version,"
            " snapshot, change_summary, created_by)"
            " VALUES (:id, :org, :sid, :v, CAST(:snap AS jsonb), :summary, :by)"
        ),
        {
            "id": new_id("scv"),
            "org": ctx.organisation_id,
            "sid": system_id,
            "v": version,
            "snap": json.dumps(snapshot, ensure_ascii=False),
            "summary": change_summary,
            "by": ctx.actor_id,
        },
    )
    return version


# ---------------------------------------------------------------- version reads


def list_versions(
    conn: Connection, ctx: RequestContext, system_id: str, *, limit: int, cursor: str | None
) -> Page[ConfigVersionSummary]:
    read_system(conn, ctx, system_id)
    sql = (
        f"SELECT {_VERSION_SUMMARY_COLUMNS} FROM system_config_versions"
        " WHERE system_id = :sid AND organisation_id = :org"
    )
    params: dict[str, Any] = {"sid": system_id, "org": ctx.organisation_id, "n": limit + 1}
    if cursor is not None:
        c_at, c_id = decode_cursor(cursor)
        sql += " AND (created_at, id) < (CAST(:c AS timestamptz), :i)"
        params |= {"c": c_at, "i": c_id}
    sql += " ORDER BY created_at DESC, id DESC LIMIT :n"
    rows = [ConfigVersionSummary(**r._mapping) for r in conn.execute(text(sql), params)]
    items = rows[:limit]
    nxt = encode_cursor(items[-1].created_at, items[-1].id) if len(rows) > limit else None
    return Page(items=items, next_cursor=nxt)


def get_version(
    conn: Connection, ctx: RequestContext, system_id: str, version: int
) -> ConfigVersionOut:
    if not _SYSTEM_ID_RE.fullmatch(system_id):
        raise _version_not_found()
    row = conn.execute(
        text(
            f"SELECT {_VERSION_SUMMARY_COLUMNS}, snapshot FROM system_config_versions"
            " WHERE system_id = :sid AND organisation_id = :org AND version = :v"
        ),
        {"sid": system_id, "org": ctx.organisation_id, "v": version},
    ).first()
    if row is None:
        raise _version_not_found()
    return ConfigVersionOut(**row._mapping)
