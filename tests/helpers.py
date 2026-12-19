"""Shared importable test helpers (fixtures live in conftest.py)."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import create_engine, text

from gojeta.control_plane.context import RequestContext


def system_ctx(org_id: str) -> RequestContext:
    return RequestContext(
        organisation_id=org_id,
        actor_type="system",
        actor_id="test",
        scopes=frozenset(),
        request_id="req_testfixture",
        ip=None,
        user_agent=None,
    )


@dataclass(frozen=True)
class OrgWithKey:
    org_id: str
    key_id: str
    key: str


MintOrg = Callable[..., OrgWithKey]


def auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


def owner_sql(owner_url: str, org: str, sql: str, **params: Any) -> list[Any]:
    """Run SQL as the owner role inside `org`'s context (owner is also subject to FORCE RLS).

    The owner-only lookup policies (api_keys, secrets, connectors, connector_jobs) let the owner
    read those tables across orgs, so filter them by `organisation_id` explicitly."""
    engine = create_engine(owner_url)
    try:
        with engine.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": org})
            res = c.execute(text(sql), params)
            return list(res.all()) if res.returns_rows else []
    finally:
        engine.dispose()
