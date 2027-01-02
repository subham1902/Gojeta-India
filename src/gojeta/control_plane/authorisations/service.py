"""Authorisation persistence and use-cases. Callers own the transaction; nothing here commits.

An authorisation is immutable after creation (a DB trigger enforces it); the only change is the
one-way transition active -> revoked. Expiry is computed (`effective_status`), never stored.
"""

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, Protocol, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from sqlalchemy import Connection, text
from sqlalchemy.exc import IntegrityError

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.common.jobs.protocol import AllowedWindow, UtcDatetime
from gojeta.common.jobs.scope import AllowlistEntry, covers_url
from gojeta.common.pagination import Page, decode_cursor, encode_cursor
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext

if TYPE_CHECKING:
    from gojeta.control_plane.evidence.store import ObjectStore

Environment = Literal["staging", "production"]
StoredStatus = Literal["active", "revoked"]
EffectiveStatus = Literal["active", "revoked", "expired"]

REVOKED_KEY_TTL_S = 25200  # 7 h: longer than any job (test.execute max 6 h)

_USER_ID = re.compile(r"^usr_[0-9A-HJKMNP-TV-Z]{26}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")

_COLUMNS = (
    "id, organisation_id, project_id, customer_signatory_name, customer_signatory_email,"
    " customer_signatory_title, signed_at, document_sha256, document_evidence_id, valid_from,"
    " valid_until, environment, target_allowlist, allowed_categories, destructive_allowed,"
    " second_approver_id, max_requests_total, max_tokens_total, max_cost_minor_units,"
    " cost_currency, rate_limit_per_minute, max_concurrency, allowed_windows,"
    " rules_of_engagement, canonical_sha256, status, revoked_at, revoked_reason, created_by,"
    " created_at"
)


class RedisLike(Protocol):
    def set(self, name: str, value: str, *, ex: int) -> Any: ...


def _clean(v: str) -> str:
    if "\x00" in v:
        raise ValueError("must not contain NUL characters")
    return v


class AuthorisationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=64)
    customer_signatory_name: str = Field(min_length=1, max_length=200)
    customer_signatory_email: str = Field(max_length=320)
    customer_signatory_title: str = Field(min_length=1, max_length=200)
    signed_at: UtcDatetime
    document_sha256: str
    valid_from: UtcDatetime
    valid_until: UtcDatetime
    environment: Environment
    target_allowlist: list[AllowlistEntry] = Field(min_length=1, max_length=100)
    allowed_categories: list[str] = Field(default_factory=list, max_length=100)
    destructive_allowed: bool = False
    second_approver_id: str | None = None
    max_requests_total: int = Field(gt=0, le=2**31 - 1)
    max_tokens_total: int | None = Field(default=None, gt=0, le=2**63 - 1)
    max_cost_minor_units: int | None = Field(default=None, gt=0, le=2**63 - 1)
    cost_currency: str | None = None
    rate_limit_per_minute: int = Field(default=30, gt=0, le=1_000_000)
    max_concurrency: int = Field(default=2, gt=0, le=1000)
    allowed_windows: list[AllowedWindow] = Field(default_factory=list, max_length=100)
    rules_of_engagement: str = Field(default="", max_length=20000)

    @field_validator("customer_signatory_name", "customer_signatory_title", "rules_of_engagement")
    @classmethod
    def _nul(cls, v: str) -> str:
        return _clean(v)

    @field_validator("customer_signatory_email")
    @classmethod
    def _email(cls, v: str) -> str:
        if not _EMAIL.fullmatch(v):
            raise ValueError("invalid email address")
        return v

    @field_validator("allowed_categories")
    @classmethod
    def _categories(cls, v: list[str]) -> list[str]:
        for c in v:
            if not 1 <= len(c) <= 100 or "\x00" in c:
                raise ValueError("invalid category")
        return v

    @field_validator("document_sha256")
    @classmethod
    def _sha(cls, v: str) -> str:
        v = v.lower()
        if not _SHA256.fullmatch(v):
            raise ValueError("document_sha256 must be 64 hex characters")
        return v

    @field_validator("second_approver_id")
    @classmethod
    def _approver(cls, v: str | None) -> str | None:
        if v is not None and not _USER_ID.fullmatch(v):
            raise ValueError("second_approver_id must be a usr_ ID")
        return v

    @field_validator("cost_currency")
    @classmethod
    def _currency(cls, v: str | None) -> str | None:
        if v is not None and not _CURRENCY.fullmatch(v):
            raise ValueError("cost_currency must be an ISO-4217 code (three uppercase letters)")
        return v

    @model_validator(mode="after")
    def _cross(self) -> Self:
        if self.valid_from >= self.valid_until:
            raise ValueError("valid_from must precede valid_until")
        if self.destructive_allowed and self.second_approver_id is None:
            raise ValueError("destructive_allowed requires second_approver_id")
        if (self.max_cost_minor_units is None) != (self.cost_currency is None):
            raise ValueError("max_cost_minor_units and cost_currency must be set together")
        return self


class AuthorisationRevoke(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _nul(cls, v: str) -> str:
        return _clean(v)


class AuthorisationOut(BaseModel):
    id: str
    organisation_id: str
    project_id: str
    customer_signatory_name: str
    customer_signatory_email: str
    customer_signatory_title: str
    signed_at: datetime
    document_sha256: str
    document_evidence_id: str | None
    valid_from: datetime
    valid_until: datetime
    environment: Environment
    target_allowlist: list[AllowlistEntry]
    allowed_categories: list[str]
    destructive_allowed: bool
    second_approver_id: str | None
    max_requests_total: int
    max_tokens_total: int | None
    max_cost_minor_units: int | None
    cost_currency: str | None
    rate_limit_per_minute: int
    max_concurrency: int
    allowed_windows: list[AllowedWindow]
    rules_of_engagement: str
    canonical_sha256: str
    status: StoredStatus
    revoked_at: datetime | None
    revoked_reason: str | None
    created_by: str
    created_at: datetime


def _not_found() -> ApiError:
    return ApiError(ErrorCode.NOT_FOUND, "Authorisation not found.")


def _invalid(field: str, msg: str) -> ApiError:
    return ApiError(
        ErrorCode.VALIDATION_FAILED,
        "Request validation failed.",
        {"errors": [{"loc": ["body", field], "msg": msg}]},
    )


def compute_canonical_sha256(
    organisation_id: str, created_by: str, body: AuthorisationCreate
) -> str:
    """SHA-256 over the canonical JSON of every creation-time column except id, status,
    revoked_* and created_at (so the hash is known before the row exists)."""
    doc = body.model_dump(mode="json")
    doc["organisation_id"] = organisation_id
    doc["created_by"] = created_by
    doc["document_evidence_id"] = None
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _to_out(row: Any) -> AuthorisationOut:
    return AuthorisationOut(**row._mapping)


def create_authorisation(
    conn: Connection, ctx: RequestContext, body: AuthorisationCreate
) -> AuthorisationOut:
    if body.second_approver_id is not None and body.second_approver_id == ctx.actor_id:
        raise _invalid("second_approver_id", "second_approver_id must differ from the creator")
    project = conn.execute(
        text("SELECT 1 FROM projects WHERE id = :id AND organisation_id = :org"),
        {"id": body.project_id, "org": ctx.organisation_id},
    ).first()
    if project is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Project not found.")
    auth_id = new_id("ath")
    dump = body.model_dump(mode="json")
    try:
        with conn.begin_nested():
            row = conn.execute(
                text(
                    "INSERT INTO authorisations (id, organisation_id, project_id,"
                    " customer_signatory_name, customer_signatory_email, customer_signatory_title,"
                    " signed_at, document_sha256, valid_from, valid_until, environment,"
                    " target_allowlist, allowed_categories, destructive_allowed,"
                    " second_approver_id, max_requests_total, max_tokens_total,"
                    " max_cost_minor_units, cost_currency, rate_limit_per_minute, max_concurrency,"
                    " allowed_windows, rules_of_engagement, canonical_sha256, status, created_by)"
                    " VALUES (:id, :org, :project_id, :customer_signatory_name,"
                    " :customer_signatory_email, :customer_signatory_title, :signed_at,"
                    " :document_sha256, :valid_from, :valid_until, :environment,"
                    " CAST(:target_allowlist AS jsonb), :allowed_categories, :destructive_allowed,"
                    " :second_approver_id, :max_requests_total, :max_tokens_total,"
                    " :max_cost_minor_units, :cost_currency, :rate_limit_per_minute,"
                    " :max_concurrency, CAST(:allowed_windows AS jsonb), :rules_of_engagement,"
                    " :sha, 'active', :by)"
                    f" RETURNING {_COLUMNS}"
                ),
                {
                    **body.model_dump(
                        exclude={"target_allowlist", "allowed_windows"},
                    ),
                    "id": auth_id,
                    "org": ctx.organisation_id,
                    "target_allowlist": json.dumps(dump["target_allowlist"]),
                    "allowed_windows": json.dumps(dump["allowed_windows"]),
                    "sha": compute_canonical_sha256(ctx.organisation_id, ctx.actor_id, body),
                    "by": ctx.actor_id,
                },
            ).one()
    except IntegrityError as e:
        raise ApiError(ErrorCode.CONFLICT, "The request conflicts with the current state.") from e
    out = _to_out(row)
    record_audit(
        conn,
        ctx,
        action="authorisation.created",
        resource_type="authorisation",
        resource_id=auth_id,
        details={
            "project_id": out.project_id,
            "environment": out.environment,
            "canonical_sha256": out.canonical_sha256,
            "valid_until": out.valid_until.isoformat(),
        },
    )
    return out


def get_authorisation(conn: Connection, ctx: RequestContext, auth_id: str) -> AuthorisationOut:
    row = conn.execute(
        text(f"SELECT {_COLUMNS} FROM authorisations WHERE id = :id AND organisation_id = :org"),
        {"id": auth_id, "org": ctx.organisation_id},
    ).first()
    if row is None:
        raise _not_found()
    return _to_out(row)


def list_authorisations(
    conn: Connection,
    ctx: RequestContext,
    *,
    project_id: str | None = None,
    limit: int,
    cursor: str | None,
) -> Page[AuthorisationOut]:
    sql = f"SELECT {_COLUMNS} FROM authorisations WHERE organisation_id = :org"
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
    next_cursor = encode_cursor(items[-1].created_at, items[-1].id) if len(rows) > limit else None
    return Page(items=items, next_cursor=next_cursor)


def revoke_authorisation(
    conn: Connection,
    ctx: RequestContext,
    auth_id: str,
    reason: str,
    redis: RedisLike,
) -> AuthorisationOut:
    """active -> revoked, once. Also sets `revoked:ath:{id}` so workers see it immediately.

    The Redis write happens before the caller commits: if it fails the transaction rolls back
    (503); if the commit fails afterwards the key is set for a still-active authorisation, which
    only fails safe (the worker refuses it).
    """
    row = conn.execute(
        text(
            "UPDATE authorisations SET status = 'revoked', revoked_at = now(),"
            " revoked_reason = :reason WHERE id = :id AND organisation_id = :org"
            f" AND status = 'active' RETURNING {_COLUMNS}"
        ),
        {"id": auth_id, "org": ctx.organisation_id, "reason": reason},
    ).first()
    if row is None:
        exists = conn.execute(
            text("SELECT 1 FROM authorisations WHERE id = :id AND organisation_id = :org"),
            {"id": auth_id, "org": ctx.organisation_id},
        ).first()
        if exists is None:
            raise _not_found()
        raise ApiError(ErrorCode.INVALID_STATE_TRANSITION, "Authorisation is already revoked.")
    try:
        redis.set(f"revoked:ath:{auth_id}", "1", ex=REVOKED_KEY_TTL_S)
    except Exception as e:  # redis.RedisError or a connection failure
        raise ApiError(
            ErrorCode.SERVICE_UNAVAILABLE, "Could not propagate the revocation; try again."
        ) from e
    record_audit(
        conn,
        ctx,
        action="authorisation.revoked",
        resource_type="authorisation",
        resource_id=auth_id,
        details={"reason": reason},
    )
    return _to_out(row)


def effective_status(a: AuthorisationOut, now: datetime) -> EffectiveStatus:
    """Revoked wins; otherwise expired once `now >= valid_until`. Expiry is never stored."""
    if a.status == "revoked":
        return "revoked"
    if now >= a.valid_until:
        return "expired"
    return "active"


def covers(a: AuthorisationOut, url: str, now: datetime) -> bool:
    """True when the authorisation is in force at `now` and its allowlist covers `url`.

    URL matching is delegated to `common.jobs.scope.covers_url` (the same code the worker
    runs). In force = active, `valid_from <= now`, and, if windows exist, `now` inside one
    (start inclusive, end exclusive).
    """
    if effective_status(a, now) != "active" or now < a.valid_from:
        return False
    if a.allowed_windows and not any(w.start <= now < w.end for w in a.allowed_windows):
        return False
    return covers_url(a.target_allowlist, url)


def find_covering(
    conn: Connection, ctx: RequestContext, project_id: str, url: str, now: datetime
) -> AuthorisationOut | None:
    """Newest in-force authorisation of the project that covers `url`, else None."""
    return find_covering_all(conn, ctx, project_id, [url], now)


def find_covering_all(
    conn: Connection, ctx: RequestContext, project_id: str, urls: list[str], now: datetime
) -> AuthorisationOut | None:
    """Newest in-force authorisation of the project that covers every URL in `urls` (a
    non-empty list), else None. One authorisation must cover them all."""
    if not urls:
        return None
    rows = conn.execute(
        text(
            f"SELECT {_COLUMNS} FROM authorisations WHERE organisation_id = :org"
            " AND project_id = :p AND status = 'active' AND valid_until > :now"
            " ORDER BY created_at DESC, id DESC"
        ),
        {"org": ctx.organisation_id, "p": project_id, "now": now.astimezone(UTC)},
    )
    for r in rows:
        a = _to_out(r)
        if all(covers(a, url, now) for url in urls):
            return a
    return None


MAX_DOCUMENT_BYTES = 20 * 1024 * 1024


def attach_document(
    conn: Connection, store: "ObjectStore", ctx: RequestContext, auth_id: str, data: bytes
) -> AuthorisationOut:
    """Attach the signed authorisation PDF as evidence (ROADMAP M7). Once only; the file must
    hash to the ``document_sha256`` recorded when the authorisation was created."""
    from gojeta.control_plane.evidence.service import put_artifact

    current = get_authorisation(conn, ctx, auth_id)
    if current.document_evidence_id is not None:
        raise ApiError(ErrorCode.CONFLICT, "A document is already attached.")
    if len(data) > MAX_DOCUMENT_BYTES:
        raise ApiError(ErrorCode.VALIDATION_FAILED, "The document exceeds 20 MiB.")
    if not data.startswith(b"%PDF-"):
        raise ApiError(ErrorCode.VALIDATION_FAILED, "The document must be a PDF.")
    sha = hashlib.sha256(data).hexdigest()
    if sha != current.document_sha256:
        raise ApiError(
            ErrorCode.CONFLICT,
            "The document does not match the authorisation's document_sha256.",
            {"computed_sha256": sha},
        )
    eid, _ = put_artifact(
        conn, store, ctx.organisation_id, project_id=current.project_id, kind="document",
        data=data, content_type="application/pdf", captured_by=ctx.actor_id,
        provenance={"authorisation_id": auth_id},
    )  # fmt: skip
    conn.execute(
        text(
            "UPDATE authorisations SET document_evidence_id = :e"
            " WHERE id = :id AND organisation_id = :o"
        ),
        {"e": eid, "id": auth_id, "o": ctx.organisation_id},
    )
    record_audit(
        conn, ctx, action="authorisation.document_attached", resource_type="authorisation",
        resource_id=auth_id, details={"evidence_id": eid, "sha256": sha},
    )  # fmt: skip
    return get_authorisation(conn, ctx, auth_id)
