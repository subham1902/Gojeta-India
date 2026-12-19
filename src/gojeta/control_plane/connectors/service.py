"""Connector persistence and use-cases (M4 Task 4). Callers own the transaction; nothing here
commits. Every state change goes through `lifecycle.next_status` under a row lock.

Credentials are write-only: stored with `SecretStore.put`, referenced by `credential_ref`, never
returned (responses carry `credential_configured`). Config is validated against the connector
type's `config_model`; validation errors give field paths and constant messages, never values.
"""

import json
import re
from datetime import datetime
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator
from sqlalchemy import Connection, text
from sqlalchemy.exc import IntegrityError

import gojeta.connectors  # noqa: F401  - registers the built-in connector types
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.pagination import decode_cursor, encode_cursor
from gojeta.connectors import registry
from gojeta.connectors.base.contract import AssuranceConnector
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.authorisations.service import find_covering_all
from gojeta.control_plane.connectors.lifecycle import (
    AuthorisationRequired,
    Event,
    InvalidTransition,
    Status,
    next_status,
)
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.jobs.dispatcher import PendingJob, killswitch_key, record_job
from gojeta.control_plane.secrets.store import SecretNotFound, SecretStore

CREDENTIAL_PURPOSE = "connector_credential"
MAX_CONFIG_BYTES = 16 * 1024
EDITABLE = frozenset({Status.draft, Status.failed, Status.pending_authorisation, Status.suspended})

_COLUMNS = (
    "id, organisation_id, project_id, name, connector_type, connector_version, family, status,"
    " status_reason, config, credential_ref, capabilities, last_validated_at, last_health,"
    " consecutive_health_failures, created_at, updated_at"
)
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


class RedisLike(Protocol):
    def set(self, name: str, value: str, *, nx: bool = ...) -> Any: ...


def _clean(v: str) -> str:
    if "\x00" in v:
        raise ValueError("must not contain NUL characters")
    return v


class ConnectorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    connector_type: str = Field(min_length=1, max_length=100)
    connector_version: str | None = Field(default=None, max_length=64)
    config: dict[str, Any] = Field(default_factory=dict)
    credential: SecretStr | None = Field(default=None, min_length=1, max_length=8192)

    @field_validator("name")
    @classmethod
    def _nul(cls, v: str) -> str:
        return _clean(v)


class ConnectorUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    config: dict[str, Any] | None = None
    credential: SecretStr | None = Field(default=None, min_length=1, max_length=8192)

    @field_validator("name")
    @classmethod
    def _nul(cls, v: str | None) -> str | None:
        return v if v is None else _clean(v)


class ConnectorOut(BaseModel):
    id: str
    organisation_id: str
    project_id: str
    name: str
    connector_type: str
    connector_version: str
    family: str
    status: Status
    status_reason: str | None
    config: dict[str, Any]
    capabilities: dict[str, Any]
    last_validated_at: datetime | None
    last_health: dict[str, Any] | None
    consecutive_health_failures: int
    credential_configured: bool
    created_at: datetime
    updated_at: datetime


class ConnectorHealthOut(BaseModel):
    connector_id: str
    status: Status
    last_health: dict[str, Any] | None
    consecutive_health_failures: int
    last_validated_at: datetime | None


# ---------------------------------------------------------------- helpers


def _not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "Connector not found.")


def _invalid(errors: list[dict[str, Any]]) -> ApiError:
    return ApiError(ErrorCode.VALIDATION_FAILED, "Request validation failed.", {"errors": errors})


def _transition(current: Status, event: Event) -> Status:
    try:
        return next_status(current, event)
    except InvalidTransition:
        raise ApiError(
            ErrorCode.INVALID_STATE_TRANSITION,
            "The connector's current status does not allow this action.",
            {"status": current.value},
        ) from None
    except AuthorisationRequired:
        raise ApiError(
            ErrorCode.AUTHORISATION_REQUIRED,
            "No active authorisation covers this connector's target.",
        ) from None


def _to_out(row: Any) -> ConnectorOut:
    m = dict(row._mapping)
    m["credential_configured"] = m.pop("credential_ref") is not None
    return ConnectorOut(**m)


def _connector_class(connector_type: str, version: str | None) -> type[AssuranceConnector]:
    try:
        return registry.get(connector_type, version)
    except KeyError:
        field = "connector_type" if version is None else "connector_version"
        raise _invalid(
            [{"loc": ["body", field], "msg": "unknown connector type or version"}]
        ) from None


def _validate_config(cls: type[AssuranceConnector], config: dict[str, Any]) -> BaseModel:
    """Validate against the type's config model. Errors carry paths and messages, never the
    input (pydantic-core messages do not interpolate input; connector validators raise
    constant messages)."""
    try:
        size = len(json.dumps(config, separators=(",", ":")).encode())
    except (TypeError, ValueError):
        size = MAX_CONFIG_BYTES + 1
    if size > MAX_CONFIG_BYTES:
        raise _invalid([{"loc": ["body", "config"], "msg": "config is too large"}])
    try:
        model = cls.config_model.model_validate(config)
    except ValidationError as e:
        errors = [
            {"loc": ["body", "config", *[str(p) for p in err["loc"]]], "msg": str(err["msg"])}
            for err in e.errors(include_url=False, include_input=False, include_context=False)
        ]
        raise _invalid(errors) from None
    if "\\u0000" in json.dumps(model.model_dump(mode="json")):
        raise _invalid([{"loc": ["body", "config"], "msg": "must not contain NUL characters"}])
    return model


def required_urls(cls: type[AssuranceConnector], config: dict[str, Any]) -> list[str]:
    """Every URL the connector type needs, from `required_permissions` ("METHOD template")
    with `{field}` placeholders expanded from the validated config. The target field is used
    without a trailing slash. A placeholder that cannot be expanded yields no URLs (uncovered).
    """
    values = {k: str(v) for k, v in config.items() if isinstance(v, str | int)}
    target = config.get(cls.target_field)
    if not isinstance(target, str) or not target:
        return []
    values[cls.target_field] = target.rstrip("/")
    urls: list[str] = []
    for perm in cls.required_permissions:
        template = perm.split(" ", 1)[-1].strip()
        names = _PLACEHOLDER.findall(template)
        if any(n not in values for n in names):
            return []
        urls.append(_PLACEHOLDER.sub(lambda m: values[m.group(1)], template))
    return urls or [values[cls.target_field]]


def _lock(conn: Connection, ctx: RequestContext, connector_id: str) -> Any:
    row = conn.execute(
        text(
            f"SELECT {_COLUMNS} FROM connectors WHERE id = :id AND organisation_id = :org"
            " FOR UPDATE"
        ),
        {"id": connector_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise _not_found()
    return row


def _audit(conn: Connection, ctx: RequestContext, action: str, cid: str, **details: Any) -> None:
    record_audit(
        conn, ctx, action=action, resource_type="connector", resource_id=cid, details=details
    )


def _delete_secret(conn: Connection, ctx: RequestContext, store: SecretStore, ref: str) -> None:
    try:
        store.delete(conn, ctx, ref)
    except SecretNotFound:
        pass  # already gone: the reference is cleared either way


# ---------------------------------------------------------------- use-cases


def create_connector(
    conn: Connection, ctx: RequestContext, body: ConnectorCreate, store: SecretStore
) -> ConnectorOut:
    cls = _connector_class(body.connector_type, body.connector_version)
    cfg = _validate_config(cls, body.config).model_dump(mode="json")
    project = conn.execute(
        text("SELECT 1 FROM projects WHERE id = :id AND organisation_id = :org"),
        {"id": body.project_id, "org": ctx.organisation_id},
    ).first()
    if project is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Project not found.")
    connector_id = new_id("con")
    try:
        with conn.begin_nested():
            ref = (
                None
                if body.credential is None
                else store.put(
                    conn, ctx, body.credential.get_secret_value().encode(), CREDENTIAL_PURPOSE
                )
            )
            row = conn.execute(
                text(
                    "INSERT INTO connectors (id, organisation_id, project_id, name,"
                    " connector_type, connector_version, family, status, config, credential_ref)"
                    " VALUES (:id, :org, :p, :name, :t, :v, :fam, 'draft', CAST(:cfg AS jsonb),"
                    f" :ref) RETURNING {_COLUMNS}"
                ),
                {
                    "id": connector_id,
                    "org": ctx.organisation_id,
                    "p": body.project_id,
                    "name": body.name,
                    "t": cls.connector_type,
                    "v": cls.version,
                    "fam": cls.family.value,
                    "cfg": json.dumps(cfg),
                    "ref": ref,
                },
            ).one()
    except IntegrityError as e:
        raise ApiError(
            ErrorCode.CONFLICT, "A live connector with this name already exists in the project."
        ) from e
    out = _to_out(row)
    _audit(
        conn,
        ctx,
        "connector.created",
        connector_id,
        project_id=out.project_id,
        connector_type=out.connector_type,
        connector_version=out.connector_version,
        credential_configured=out.credential_configured,
    )
    return out


def get_connector(conn: Connection, ctx: RequestContext, connector_id: str) -> ConnectorOut:
    row = conn.execute(
        text(f"SELECT {_COLUMNS} FROM connectors WHERE id = :id AND organisation_id = :org"),
        {"id": connector_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise _not_found()
    return _to_out(row)


def list_connectors(
    conn: Connection,
    ctx: RequestContext,
    *,
    project_id: str | None = None,
    limit: int,
    cursor: str | None,
) -> tuple[list[ConnectorOut], str | None]:
    sql = f"SELECT {_COLUMNS} FROM connectors WHERE organisation_id = :org"
    params: dict[str, Any] = {"org": ctx.organisation_id, "n": limit + 1}
    if project_id is not None:
        sql += " AND project_id = :project_id"
        params["project_id"] = project_id
    if cursor is not None:
        c_at, c_id = decode_cursor(cursor)
        sql += " AND (created_at, id) < (CAST(:c AS timestamptz), :i)"
        params |= {"c": c_at, "i": c_id}
    sql += " ORDER BY created_at DESC, id DESC LIMIT :n"
    rows = [_to_out(r) for r in conn.execute(text(sql), params)]
    items = rows[:limit]
    nxt = encode_cursor(items[-1].created_at, items[-1].id) if len(rows) > limit else None
    return items, nxt


def update_connector(
    conn: Connection,
    ctx: RequestContext,
    connector_id: str,
    body: ConnectorUpdate,
    store: SecretStore,
) -> ConnectorOut:
    fields = body.model_fields_set & {"name", "config", "credential"}
    fields = {f for f in fields if getattr(body, f) is not None}
    if not fields:
        raise _invalid([{"loc": ["body"], "msg": "at least one field is required"}])
    row = _lock(conn, ctx, connector_id)
    if Status(row.status) not in EDITABLE:
        raise ApiError(
            ErrorCode.INVALID_STATE_TRANSITION,
            "The connector's current status does not allow this action.",
            {"status": row.status},
        )
    sets: list[str] = ["updated_at = now()"]
    params: dict[str, Any] = {"id": connector_id, "org": ctx.organisation_id}
    if body.name is not None:
        sets.append("name = :name")
        params["name"] = body.name
    if body.config is not None:
        cls = _connector_class(row.connector_type, row.connector_version)
        cfg = _validate_config(cls, body.config).model_dump(mode="json")
        sets += [
            "config = CAST(:cfg AS jsonb)",
            "capabilities = '{}'::jsonb",
            "last_validated_at = NULL",
            "last_health = NULL",
        ]
        params["cfg"] = json.dumps(cfg)
    try:
        with conn.begin_nested():
            if body.credential is not None:
                new_ref = store.put(
                    conn, ctx, body.credential.get_secret_value().encode(), CREDENTIAL_PURPOSE
                )
                if row.credential_ref is not None:
                    _delete_secret(conn, ctx, store, row.credential_ref)
                sets.append("credential_ref = :ref")
                params["ref"] = new_ref
            updated = conn.execute(
                text(
                    f"UPDATE connectors SET {', '.join(sets)}"
                    f" WHERE id = :id AND organisation_id = :org RETURNING {_COLUMNS}"
                ),
                params,
            ).one()
    except IntegrityError as e:
        raise ApiError(
            ErrorCode.CONFLICT, "A live connector with this name already exists in the project."
        ) from e
    _audit(conn, ctx, "connector.updated", connector_id, fields=sorted(fields))
    return _to_out(updated)


def request_validation(
    conn: Connection, ctx: RequestContext, connector_id: str, now: datetime
) -> tuple[ConnectorOut, PendingJob | None]:
    """Covered -> `validating` plus a recorded job to dispatch after commit; uncovered ->
    `pending_authorisation` (or 403 from failed/suspended). 409 from any other status."""
    row = _lock(conn, ctx, connector_id)
    current = Status(row.status)
    cls = _connector_class(row.connector_type, row.connector_version)
    urls = required_urls(cls, row.config)
    covering = find_covering_all(conn, ctx, row.project_id, urls, now) if urls else None
    event = Event.validate_covered if covering else Event.validate_uncovered
    new = _transition(current, event)
    pending: PendingJob | None = None
    if covering is None:
        if new is not current:
            conn.execute(
                text(
                    "UPDATE connectors SET status = :s, status_reason = 'no_covering_authorisation',"
                    " updated_at = now() WHERE id = :id AND organisation_id = :org"
                ),
                {"s": new.value, "id": connector_id, "org": ctx.organisation_id},
            )
        _audit(conn, ctx, "connector.validate_requested", connector_id, covered=False)
    else:
        conn.execute(
            text(
                "UPDATE connectors SET status = :s, status_reason = NULL, updated_at = now()"
                " WHERE id = :id AND organisation_id = :org"
            ),
            {"s": new.value, "id": connector_id, "org": ctx.organisation_id},
        )
        pending = record_job(
            conn,
            organisation_id=ctx.organisation_id,
            project_id=row.project_id,
            connector_id=connector_id,
            connector_type=row.connector_type,
            connector_version=row.connector_version,
            config=row.config,
            credential_ref=row.credential_ref,
            authorisation=covering,
            job_type="connector.validate",
            now=now,
            clear_suspend_killswitch=current is Status.suspended,
        )
        _audit(
            conn,
            ctx,
            "connector.validate_requested",
            connector_id,
            covered=True,
            job_id=pending.job_id,
            authorisation_id=covering.id,
        )
    return get_connector(conn, ctx, connector_id), pending


def _set_killswitch(redis: RedisLike, connector_id: str, value: str, *, nx: bool) -> None:
    """Set before the caller commits: a failed commit leaves a stricter state (fails safe)."""
    try:
        redis.set(killswitch_key(connector_id), value, nx=nx)
    except Exception as e:  # redis.RedisError or a connection failure
        raise ApiError(
            ErrorCode.SERVICE_UNAVAILABLE, "Could not propagate the change; try again."
        ) from e


def suspend_connector(
    conn: Connection, ctx: RequestContext, connector_id: str, redis: RedisLike
) -> ConnectorOut:
    row = _lock(conn, ctx, connector_id)
    new = _transition(Status(row.status), Event.suspend)
    # NX: never downgrade an existing (revoke) marker to a clearable suspend marker.
    _set_killswitch(redis, connector_id, "suspended", nx=True)
    conn.execute(
        text(
            "UPDATE connectors SET status = :s, status_reason = 'suspended', updated_at = now()"
            " WHERE id = :id AND organisation_id = :org"
        ),
        {"s": new.value, "id": connector_id, "org": ctx.organisation_id},
    )
    _audit(conn, ctx, "connector.suspended", connector_id, previous_status=row.status)
    return get_connector(conn, ctx, connector_id)


def revoke_connector(
    conn: Connection,
    ctx: RequestContext,
    connector_id: str,
    redis: RedisLike,
    store: SecretStore,
    reason: str | None = None,
) -> ConnectorOut:
    row = _lock(conn, ctx, connector_id)
    new = _transition(Status(row.status), Event.revoke)
    _set_killswitch(redis, connector_id, "revoked", nx=False)
    if row.credential_ref is not None:
        _delete_secret(conn, ctx, store, row.credential_ref)
    conn.execute(
        text(
            "UPDATE connectors SET status = :s, status_reason = 'revoked', credential_ref = NULL,"
            " updated_at = now() WHERE id = :id AND organisation_id = :org"
        ),
        {"s": new.value, "id": connector_id, "org": ctx.organisation_id},
    )
    details: dict[str, Any] = {"previous_status": row.status}
    if reason:
        details["reason"] = reason
    _audit(conn, ctx, "connector.revoked", connector_id, **details)
    return get_connector(conn, ctx, connector_id)


def get_health(conn: Connection, ctx: RequestContext, connector_id: str) -> ConnectorHealthOut:
    c = get_connector(conn, ctx, connector_id)
    return ConnectorHealthOut(
        connector_id=c.id,
        status=c.status,
        last_health=c.last_health,
        consecutive_health_failures=c.consecutive_health_failures,
        last_validated_at=c.last_validated_at,
    )
