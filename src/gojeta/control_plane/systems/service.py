"""AI system registry use-cases (M5). Callers own the transaction; nothing here commits.

Every write locks the system row, changes rows, writes the next configuration version and an
audit event, all in the caller's transaction (D4). A write that changes nothing writes nothing
(D5). Audit details carry IDs, versions and changed field names, never field values.
"""

from typing import Any

from sqlalchemy import Connection, text
from sqlalchemy.exc import IntegrityError

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.systems.models import (
    AiSystemCreate,
    AiSystemOut,
    AiSystemUpdate,
    SystemStatus,
)
from gojeta.control_plane.systems.versions import (
    SYSTEM_COLUMNS,
    lock_system,
    read_system,
    record_version,
    system_from_row,
)

_SYSTEM_UPDATABLE = ("name", "description", "environment", "owner_contact", "status")


def _conflict() -> ApiError:
    return ApiError(ErrorCode.CONFLICT, "The request conflicts with the current state.")


def _retired() -> ApiError:
    return ApiError(
        ErrorCode.INVALID_STATE_TRANSITION,
        "This AI system is retired; re-activate it first.",
        {"status": "retired"},
    )


# ---------------------------------------------------------------- systems


def create_system(conn: Connection, ctx: RequestContext, body: AiSystemCreate) -> AiSystemOut:
    visible = conn.execute(
        text("SELECT 1 FROM projects WHERE id = :id AND organisation_id = :org"),
        {"id": body.project_id, "org": ctx.organisation_id},
    ).first()
    if visible is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Project not found.")
    system_id = new_id("sys")
    try:
        with conn.begin_nested():
            conn.execute(
                text(
                    "INSERT INTO ai_systems (id, organisation_id, project_id, name, description,"
                    " environment, owner_contact, status, current_config_version)"
                    " VALUES (:id, :org, :pid, :name, :desc, :env, :owner, 'active', 1)"
                ),
                {
                    "id": system_id,
                    "org": ctx.organisation_id,
                    "pid": body.project_id,
                    "name": body.name,
                    "desc": body.description,
                    "env": body.environment,
                    "owner": body.owner_contact,
                },
            )
    except IntegrityError as e:
        raise _conflict() from e
    version = record_version(conn, ctx, system_id, base_version=0, change_summary="system created")
    record_audit(
        conn,
        ctx,
        action="ai_system.created",
        resource_type="ai_system",
        resource_id=system_id,
        details={"project_id": body.project_id, "config_version": version},
    )
    return read_system(conn, ctx, system_id)


def get_system(conn: Connection, ctx: RequestContext, system_id: str) -> AiSystemOut:
    return read_system(conn, ctx, system_id)


def list_systems(
    conn: Connection,
    ctx: RequestContext,
    *,
    project_id: str | None,
    status: SystemStatus | None,
    limit: int,
    cursor: str | None,
) -> Page[AiSystemOut]:
    sql = f"SELECT {SYSTEM_COLUMNS} FROM ai_systems WHERE organisation_id = :org"
    params: dict[str, Any] = {"org": ctx.organisation_id, "n": limit + 1}
    if project_id is not None:
        sql += " AND project_id = :pid"
        params["pid"] = project_id
    if status is not None:
        sql += " AND status = :st"
        params["st"] = status
    if cursor is not None:
        c_at, c_id = decode_cursor(cursor)
        sql += " AND (created_at, id) < (CAST(:c AS timestamptz), :i)"
        params |= {"c": c_at, "i": c_id}
    sql += " ORDER BY created_at DESC, id DESC LIMIT :n"
    rows = [system_from_row(r) for r in conn.execute(text(sql), params)]
    items = rows[:limit]
    nxt = encode_cursor(items[-1].created_at, items[-1].id) if len(rows) > limit else None
    return Page(items=items, next_cursor=nxt)


def update_system(
    conn: Connection, ctx: RequestContext, system_id: str, patch: AiSystemUpdate
) -> AiSystemOut:
    current = lock_system(conn, ctx, system_id)
    changes = {
        f: getattr(patch, f)
        for f in _SYSTEM_UPDATABLE
        if f in patch.model_fields_set and getattr(patch, f) != getattr(current, f)
    }
    if not changes:  # D5, checked before the retired rule (A5)
        return current
    if current.status == "retired" and changes != {"status": "active"}:
        raise _retired()
    assignments = ", ".join(f"{f} = :{f}" for f in changes)  # f is from _SYSTEM_UPDATABLE
    try:
        with conn.begin_nested():
            conn.execute(
                text(
                    f"UPDATE ai_systems SET {assignments}, updated_at = now()"
                    " WHERE id = :id AND organisation_id = :org"
                ),
                {**changes, "id": system_id, "org": ctx.organisation_id},
            )
    except IntegrityError as e:  # rename or re-activation into a taken active name (A7)
        raise _conflict() from e
    fields = sorted(changes)
    version = record_version(
        conn,
        ctx,
        system_id,
        base_version=current.current_config_version,
        change_summary="system updated: " + ", ".join(fields),
    )
    action = "ai_system.updated"
    if changes.get("status") == "retired":
        action = "ai_system.retired"
    elif changes.get("status") == "active":
        action = "ai_system.reactivated"
    record_audit(
        conn,
        ctx,
        action=action,
        resource_type="ai_system",
        resource_id=system_id,
        details={"fields": fields, "config_version": version},
    )
    return read_system(conn, ctx, system_id)
