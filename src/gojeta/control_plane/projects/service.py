"""Project persistence and use-cases. Callers own the transaction; nothing here commits."""

from datetime import date, datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import Connection, text
from sqlalchemy.exc import IntegrityError

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext

EngagementType = Literal[
    "risk_snapshot", "red_team", "certin_readiness", "continuous", "value_audit"
]
ProjectStatus = Literal["active", "archived"]

_COLUMNS = (
    "id, organisation_id, name, engagement_type, status, starts_on, ends_on, created_at, updated_at"
)
_UPDATABLE = ("name", "engagement_type", "status", "starts_on", "ends_on")  # SQL column whitelist
_NOT_NULL = ("name", "engagement_type", "status")


def _clean_name(v: str) -> str:
    if "\x00" in v:
        raise ValueError("name must not contain NUL characters")
    return v


class ProjectOut(BaseModel):
    id: str
    organisation_id: str
    name: str
    engagement_type: EngagementType
    status: ProjectStatus
    starts_on: date | None
    ends_on: date | None
    created_at: datetime
    updated_at: datetime


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    engagement_type: EngagementType
    starts_on: date | None = None
    ends_on: date | None = None

    _name = field_validator("name")(_clean_name)

    @model_validator(mode="after")
    def _date_order(self) -> Self:
        if self.starts_on and self.ends_on and self.ends_on < self.starts_on:
            raise ValueError("ends_on must not be before starts_on")
        return self


class ProjectUpdate(BaseModel):
    """Only fields present in the request body change (`model_fields_set`)."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(None, min_length=1, max_length=200)
    engagement_type: EngagementType | None = None
    status: ProjectStatus | None = None
    starts_on: date | None = None
    ends_on: date | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        return None if v is None else _clean_name(v)

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        for f in _NOT_NULL:
            if f in self.model_fields_set and getattr(self, f) is None:
                raise ValueError(f"{f} must not be null")
        return self


def _conflict() -> ApiError:
    return ApiError(ErrorCode.CONFLICT, "The request conflicts with the current state.")


def _not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "Project not found.")


def create_project(conn: Connection, ctx: RequestContext, body: ProjectCreate) -> ProjectOut:
    project_id = new_id("prj")
    try:
        with conn.begin_nested():
            row = conn.execute(
                text(
                    "INSERT INTO projects (id, organisation_id, name, engagement_type, status,"
                    " starts_on, ends_on) VALUES (:id, :org, :name, :et, 'active', :s, :e)"
                    f" RETURNING {_COLUMNS}"
                ),
                {
                    "id": project_id,
                    "org": ctx.organisation_id,
                    "name": body.name,
                    "et": body.engagement_type,
                    "s": body.starts_on,
                    "e": body.ends_on,
                },
            ).one()
    except IntegrityError as e:
        raise _conflict() from e
    record_audit(
        conn,
        ctx,
        action="project.created",
        resource_type="project",
        resource_id=project_id,
    )
    return ProjectOut(**row._mapping)


def get_project(conn: Connection, ctx: RequestContext, project_id: str) -> ProjectOut:
    row = conn.execute(
        text(f"SELECT {_COLUMNS} FROM projects WHERE id = :id AND organisation_id = :org"),
        {"id": project_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise _not_found()
    return ProjectOut(**row._mapping)


def list_projects(
    conn: Connection, ctx: RequestContext, *, limit: int, cursor: str | None
) -> Page[ProjectOut]:
    sql = f"SELECT {_COLUMNS} FROM projects WHERE organisation_id = :org"
    params: dict[str, Any] = {"org": ctx.organisation_id, "n": limit + 1}
    if cursor is not None:
        c_at, c_id = decode_cursor(cursor)
        sql += " AND (created_at, id) < (CAST(:c AS timestamptz), :i)"
        params |= {"c": c_at, "i": c_id}
    sql += " ORDER BY created_at DESC, id DESC LIMIT :n"
    rows = [ProjectOut(**r._mapping) for r in conn.execute(text(sql), params)]
    has_more = len(rows) > limit
    items = rows[:limit]
    next_cursor = encode_cursor(items[-1].created_at, items[-1].id) if has_more else None
    return Page(items=items, next_cursor=next_cursor)


def update_project(
    conn: Connection, ctx: RequestContext, project_id: str, patch: ProjectUpdate
) -> ProjectOut:
    row = conn.execute(
        text(
            f"SELECT {_COLUMNS} FROM projects WHERE id = :id AND organisation_id = :org FOR UPDATE"
        ),
        {"id": project_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise _not_found()
    current = ProjectOut(**row._mapping)
    changes = {f: getattr(patch, f) for f in _UPDATABLE if f in patch.model_fields_set}
    starts = changes.get("starts_on", current.starts_on)
    ends = changes.get("ends_on", current.ends_on)
    if starts and ends and ends < starts:
        raise ApiError(
            ErrorCode.VALIDATION_FAILED,
            "Request validation failed.",
            {
                "errors": [
                    {"loc": ["body", "ends_on"], "msg": "ends_on must not be before starts_on"}
                ]
            },
        )
    assignments = ", ".join(f"{f} = :{f}" for f in changes)  # f comes from the _UPDATABLE whitelist
    try:
        with conn.begin_nested():
            updated = conn.execute(
                text(
                    f"UPDATE projects SET {assignments}, updated_at = now()"
                    f" WHERE id = :id AND organisation_id = :org RETURNING {_COLUMNS}"
                ),
                {**changes, "id": project_id, "org": ctx.organisation_id},
            ).one()
    except IntegrityError as e:
        raise _conflict() from e
    record_audit(
        conn,
        ctx,
        action="project.updated",
        resource_type="project",
        resource_id=project_id,
        details={"fields": sorted(changes)},
    )
    return ProjectOut(**updated._mapping)
