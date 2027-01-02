"""AI system registry use-cases (M5). Callers own the transaction; nothing here commits.

Every write locks the system row, changes rows, writes the next configuration version and an
audit event, all in the caller's transaction (D4). A write that changes nothing writes nothing
(D5). Audit details carry IDs, versions and changed field names, never field values.
"""

import json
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
    ComponentCreate,
    ComponentOut,
    ComponentUpdate,
    SystemStatus,
)
from gojeta.control_plane.systems.rules import (
    MAX_COMPONENTS,
    ComponentType,
    RuleViolation,
    canonical_json,
    check_config,
    check_connector_family,
    check_parent,
    check_placement,
)
from gojeta.control_plane.systems.versions import (
    COMPONENT_COLUMNS,
    SYSTEM_COLUMNS,
    all_components,
    component_from_row,
    lock_system,
    read_system,
    record_version,
    system_from_row,
    well_formed,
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


# ---------------------------------------------------------------- components

_COMPONENT_UPDATABLE = (
    "name",
    "connector_id",
    "parent_component_id",
    "model_provider",
    "model_name",
    "model_version",
    "config",
    "in_scope",
    "execution_location",
    "runner_id",
)
_UNUSABLE_CONNECTOR = "connector_id must reference a usable connector in this system's project"
_UNKNOWN_PARENT = "parent_component_id must reference a component of this system"


def _invalid(loc: list[str | int], msg: str) -> ApiError:
    return ApiError(
        ErrorCode.VALIDATION_FAILED,
        "Request validation failed.",
        {"errors": [{"loc": loc, "msg": msg}]},
    )


def _violation(v: RuleViolation) -> ApiError:
    return _invalid(list(v.loc), v.msg)


def _component_not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "Component not found.")


def _active_system(conn: Connection, ctx: RequestContext, system_id: str) -> AiSystemOut:
    system = lock_system(conn, ctx, system_id)
    if system.status == "retired":  # before any other check (A5)
        raise _retired()
    return system


def _load_component(
    conn: Connection, ctx: RequestContext, system_id: str, component_id: str
) -> ComponentOut:
    if not well_formed("cmp", component_id):
        raise _component_not_found()
    row = conn.execute(
        text(
            f"SELECT {COMPONENT_COLUMNS} FROM system_components"
            " WHERE id = :id AND system_id = :sid AND organisation_id = :org"
        ),
        {"id": component_id, "sid": system_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise _component_not_found()
    return component_from_row(row)


def _check_runner(execution_location: str | None, runner_id: str | None) -> None:
    """D9: runners arrive in M13 (G-ADR-021)."""
    if execution_location == "runner":
        raise _invalid(["body", "execution_location"], "runner execution is not available yet")
    if runner_id is not None:
        raise _invalid(["body", "runner_id"], "runner execution is not available yet")


def _check_config(config: dict[str, Any]) -> None:
    try:
        check_config(config)
    except RuleViolation as v:
        raise _violation(v) from None


def _check_connector(
    conn: Connection,
    ctx: RequestContext,
    system: AiSystemOut,
    component_type: ComponentType,
    connector_id: str,
) -> None:
    """D8: missing, other tenant, other project and revoked all give one identical 422."""
    row = None
    if well_formed("con", connector_id):
        row = conn.execute(
            text(
                "SELECT project_id, family, status FROM connectors"
                " WHERE id = :id AND organisation_id = :org"
            ),
            {"id": connector_id, "org": ctx.organisation_id},
        ).first()
    if row is None or row.project_id != system.project_id or row.status == "revoked":
        raise _invalid(["body", "connector_id"], _UNUSABLE_CONNECTOR)
    try:
        check_connector_family(component_type, row.family)
    except RuleViolation as v:
        raise _violation(v) from None


def _check_parent(
    components: list[ComponentOut],
    component_id: str,
    component_type: ComponentType,
    parent_id: str | None,
) -> None:
    by_id = {c.id: c for c in components}
    if parent_id is not None and parent_id not in by_id:
        raise _invalid(["body", "parent_component_id"], _UNKNOWN_PARENT)
    try:
        check_parent(component_type, None if parent_id is None else by_id[parent_id].component_type)
        check_placement({c.id: c.parent_component_id for c in components}, component_id, parent_id)
    except RuleViolation as v:
        raise _violation(v) from None


def _component_audit(
    conn: Connection,
    ctx: RequestContext,
    action: str,
    component_id: str,
    details: dict[str, Any],
) -> None:
    record_audit(
        conn,
        ctx,
        action=action,
        resource_type="system_component",
        resource_id=component_id,
        details=details,
    )


def list_components(
    conn: Connection, ctx: RequestContext, system_id: str, *, limit: int, cursor: str | None
) -> Page[ComponentOut]:
    read_system(conn, ctx, system_id)
    sql = (
        f"SELECT {COMPONENT_COLUMNS} FROM system_components"
        " WHERE system_id = :sid AND organisation_id = :org"
    )
    params: dict[str, Any] = {"sid": system_id, "org": ctx.organisation_id, "n": limit + 1}
    if cursor is not None:
        c_at, c_id = decode_cursor(cursor)
        sql += " AND (created_at, id) < (CAST(:c AS timestamptz), :i)"
        params |= {"c": c_at, "i": c_id}
    sql += " ORDER BY created_at DESC, id DESC LIMIT :n"
    rows = [component_from_row(r) for r in conn.execute(text(sql), params)]
    items = rows[:limit]
    nxt = encode_cursor(items[-1].created_at, items[-1].id) if len(rows) > limit else None
    return Page(items=items, next_cursor=nxt)


def create_component(
    conn: Connection, ctx: RequestContext, system_id: str, body: ComponentCreate
) -> ComponentOut:
    system = _active_system(conn, ctx, system_id)
    _check_runner(body.execution_location, body.runner_id)
    _check_config(body.config)
    components = all_components(conn, ctx, system_id)
    if len(components) >= MAX_COMPONENTS:
        raise _invalid(["body"], "too many components")
    component_id = new_id("cmp")
    _check_parent(components, component_id, body.component_type, body.parent_component_id)
    if body.connector_id is not None:
        _check_connector(conn, ctx, system, body.component_type, body.connector_id)
    try:
        with conn.begin_nested():
            conn.execute(
                text(
                    "INSERT INTO system_components (id, organisation_id, system_id,"
                    " component_type, name, connector_id, parent_component_id, model_provider,"
                    " model_name, model_version, config, in_scope, execution_location, runner_id)"
                    " VALUES (:id, :org, :sid, :ctype, :name, :con, :parent, :mp, :mn, :mv,"
                    " CAST(:config AS jsonb), :in_scope, :loc, :runner)"
                ),
                {
                    "id": component_id,
                    "org": ctx.organisation_id,
                    "sid": system_id,
                    "ctype": body.component_type,
                    "name": body.name,
                    "con": body.connector_id,
                    "parent": body.parent_component_id,
                    "mp": body.model_provider,
                    "mn": body.model_name,
                    "mv": body.model_version,
                    "config": json.dumps(body.config, ensure_ascii=False),
                    "in_scope": body.in_scope,
                    "loc": body.execution_location,
                    "runner": body.runner_id,
                },
            )
    except IntegrityError as e:  # duplicate name in this system
        raise _conflict() from e
    version = record_version(
        conn,
        ctx,
        system_id,
        base_version=system.current_config_version,
        change_summary=f"component {component_id} added",
    )
    _component_audit(
        conn,
        ctx,
        "system_component.created",
        component_id,
        {"system_id": system_id, "component_type": body.component_type, "config_version": version},
    )
    return _load_component(conn, ctx, system_id, component_id)


def update_component(
    conn: Connection,
    ctx: RequestContext,
    system_id: str,
    component_id: str,
    patch: ComponentUpdate,
) -> ComponentOut:
    system = _active_system(conn, ctx, system_id)
    current = _load_component(conn, ctx, system_id, component_id)
    supplied = {f: getattr(patch, f) for f in _COMPONENT_UPDATABLE if f in patch.model_fields_set}
    _check_runner(supplied.get("execution_location"), supplied.get("runner_id"))
    if "config" in supplied:
        _check_config(supplied["config"])  # before canonical_json, which assumes valid input
    changes: dict[str, Any] = {}
    for f, v in supplied.items():
        if f == "config":
            if canonical_json(v) != canonical_json(current.config):  # A4
                changes[f] = v
        elif v != getattr(current, f):
            changes[f] = v
    if not changes:  # D5
        return current
    if "parent_component_id" in changes:
        _check_parent(
            all_components(conn, ctx, system_id),
            component_id,
            current.component_type,
            changes["parent_component_id"],
        )
    if changes.get("connector_id") is not None:
        _check_connector(conn, ctx, system, current.component_type, changes["connector_id"])
    params = dict(changes)
    if "config" in params:
        params["config"] = json.dumps(params["config"], ensure_ascii=False)
    assignments = ", ".join(
        f"{f} = CAST(:{f} AS jsonb)" if f == "config" else f"{f} = :{f}" for f in changes
    )  # f is from _COMPONENT_UPDATABLE
    try:
        with conn.begin_nested():
            conn.execute(
                text(
                    f"UPDATE system_components SET {assignments}, updated_at = now()"
                    " WHERE id = :id AND system_id = :sid AND organisation_id = :org"
                ),
                {**params, "id": component_id, "sid": system_id, "org": ctx.organisation_id},
            )
    except IntegrityError as e:  # duplicate name in this system
        raise _conflict() from e
    fields = sorted(changes)
    version = record_version(
        conn,
        ctx,
        system_id,
        base_version=system.current_config_version,
        change_summary=f"component {component_id} updated: " + ", ".join(fields),
    )
    _component_audit(
        conn,
        ctx,
        "system_component.updated",
        component_id,
        {"system_id": system_id, "fields": fields, "config_version": version},
    )
    return _load_component(conn, ctx, system_id, component_id)


def delete_component(
    conn: Connection, ctx: RequestContext, system_id: str, component_id: str
) -> None:
    system = _active_system(conn, ctx, system_id)
    _load_component(conn, ctx, system_id, component_id)
    has_children = conn.execute(
        text(
            "SELECT 1 FROM system_components WHERE parent_component_id = :id"
            " AND system_id = :sid AND organisation_id = :org LIMIT 1"
        ),
        {"id": component_id, "sid": system_id, "org": ctx.organisation_id},
    ).first()
    if has_children is not None:
        raise ApiError(ErrorCode.CONFLICT, "Remove or re-parent this component's children first.")
    tested = conn.execute(
        text(
            "SELECT 1 FROM test_executions WHERE component_id = :id"
            " AND organisation_id = :org LIMIT 1"
        ),
        {"id": component_id, "org": ctx.organisation_id},
    ).first()
    if tested is not None:
        # ON DELETE RESTRICT (owner decision, 1 Jan 2027): assessment history keeps it.
        raise ApiError(
            ErrorCode.CONFLICT,
            "An assessment tested this component; set in_scope to false instead of deleting it.",
        )
    conn.execute(
        text(
            "DELETE FROM system_components"
            " WHERE id = :id AND system_id = :sid AND organisation_id = :org"
        ),
        {"id": component_id, "sid": system_id, "org": ctx.organisation_id},
    )
    version = record_version(
        conn,
        ctx,
        system_id,
        base_version=system.current_config_version,
        change_summary=f"component {component_id} removed",
    )
    _component_audit(
        conn,
        ctx,
        "system_component.deleted",
        component_id,
        {"system_id": system_id, "config_version": version},
    )
