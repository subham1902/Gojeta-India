"""Project-scoped imported test sets (M11A, G-ADR-029 §4). Immutable once written."""

import hashlib
import json
from datetime import datetime
from typing import Any

import yaml
from pydantic import BaseModel
from sqlalchemy import Connection, text

from gojeta.assurance.promptfoo import PromptfooImportError, parse_promptfoo
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.ids import new_id
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext

MAX_UPLOAD_BYTES = 10 * 1024 * 1024


class TestSetOut(BaseModel):
    __test__ = False

    id: str
    project_id: str
    name: str
    source: str
    source_version: str | None
    prompt_count: int
    sha256: str
    plugins: list[str]
    created_by: str
    created_at: datetime


def _out(row: Any) -> TestSetOut:
    plugins = sorted(
        {str(p["plugin"]) for p in row.prompts if isinstance(p, dict) and p.get("plugin")}
    )
    return TestSetOut(
        id=row.id, project_id=row.project_id, name=row.name, source=row.source,
        source_version=row.source_version, prompt_count=row.prompt_count, sha256=row.sha256,
        plugins=plugins[:100], created_by=row.created_by, created_at=row.created_at,
    )  # fmt: skip


def import_promptfoo(conn: Connection, ctx: RequestContext, project_id: str, *, name: str,
                     data: bytes, content_type: str) -> TestSetOut:  # fmt: skip
    org = ctx.organisation_id
    if conn.execute(text("SELECT 1 FROM projects WHERE id = :p AND organisation_id = :o"),
                    {"p": project_id, "o": org}).first() is None:  # fmt: skip
        raise ApiError(ErrorCode.NOT_FOUND, "Project not found.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ApiError(ErrorCode.PAYLOAD_TOO_LARGE, "Test sets are limited to 10 MiB.")
    try:
        parsed = yaml.safe_load(data) if "yaml" in content_type else json.loads(data)
        version, prompts = parse_promptfoo(parsed)
    except PromptfooImportError as e:
        raise ApiError(ErrorCode.VALIDATION_FAILED, str(e)) from None
    except (ValueError, yaml.YAMLError, RecursionError):
        raise ApiError(
            ErrorCode.VALIDATION_FAILED, "The upload is not valid JSON or YAML."
        ) from None
    canonical = json.dumps(prompts, sort_keys=True, separators=(",", ":"))
    sha = hashlib.sha256(canonical.encode()).hexdigest()
    sid = new_id("cts")
    conn.execute(
        text("INSERT INTO custom_test_sets (id, organisation_id, project_id, name, source,"
             " source_version, prompts, prompt_count, sha256, created_by) VALUES (:id, :o, :p,"
             " :n, 'promptfoo', :v, CAST(:pr AS jsonb), :c, :sha, :by)"),
        {"id": sid, "o": org, "p": project_id, "n": name, "v": version, "pr": canonical,
         "c": len(prompts), "sha": sha, "by": ctx.actor_id},
    )  # fmt: skip
    record_audit(conn, ctx, action="test_set.imported", resource_type="custom_test_set",
                 resource_id=sid, details={"source": "promptfoo", "prompts": len(prompts),
                                           "sha256": sha})  # fmt: skip
    return get_test_set(conn, ctx, sid)


def get_test_set(conn: Connection, ctx: RequestContext, set_id: str) -> TestSetOut:
    row = conn.execute(
        text("SELECT * FROM custom_test_sets WHERE id = :t AND organisation_id = :o"),
        {"t": set_id, "o": ctx.organisation_id},
    ).first()
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Test set not found.")
    return _out(row)


def list_test_sets(conn: Connection, ctx: RequestContext, project_id: str) -> list[TestSetOut]:
    rows = conn.execute(
        text("SELECT * FROM custom_test_sets WHERE organisation_id = :o AND project_id = :p"
             " ORDER BY created_at DESC, id DESC LIMIT 200"),
        {"o": ctx.organisation_id, "p": project_id},
    )  # fmt: skip
    return [_out(r) for r in rows]
