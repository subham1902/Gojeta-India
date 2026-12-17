"""Organisation persistence. Callers own the transaction unless stated otherwise."""

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel
from sqlalchemy import Connection, text
from sqlalchemy.exc import IntegrityError

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.control_plane.db import tenant_transaction

OrgKind = Literal["gojeta", "customer"]
_SLUG_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")


class OrganisationOut(BaseModel):
    id: str
    name: str
    slug: str
    kind: OrgKind
    policy: dict[str, Any]
    created_at: datetime


_COLUMNS = "id, name, slug, kind, policy, created_at"


def insert_organisation(
    conn: Connection, org_id: str, *, name: str, slug: str, kind: OrgKind = "customer"
) -> OrganisationOut:
    """Insert in the caller's transaction, which must be scoped to `org_id` (RLS check)."""
    if not _SLUG_RE.fullmatch(slug):
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Invalid organisation slug.")
    if not name.strip():
        raise ApiError(ErrorCode.VALIDATION_FAILED, "Organisation name is required.")
    try:
        with conn.begin_nested():
            row = conn.execute(
                text(
                    "INSERT INTO organisations (id, name, slug, kind) VALUES (:id, :n, :s, :k)"
                    f" RETURNING {_COLUMNS}"
                ),
                {"id": org_id, "n": name, "s": slug, "k": kind},
            ).one()
    except IntegrityError as e:
        raise ApiError(ErrorCode.CONFLICT, "Organisation slug already exists.") from e
    return OrganisationOut(**row._mapping)


def create_organisation(name: str, slug: str, kind: OrgKind = "customer") -> OrganisationOut:
    """Create an organisation in its own transaction (id generated first so RLS admits it)."""
    org_id = new_id("org")
    with tenant_transaction(org_id) as conn:
        return insert_organisation(conn, org_id, name=name, slug=slug, kind=kind)


def get_organisation(conn: Connection, org_id: str) -> OrganisationOut | None:
    row = conn.execute(
        text(f"SELECT {_COLUMNS} FROM organisations WHERE id = :id"), {"id": org_id}
    ).first()
    return OrganisationOut(**row._mapping) if row else None
