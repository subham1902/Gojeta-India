from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from tenant_seed import Seeded

from gojeta.common.ids import new_id


def _set_org(conn, org: str) -> None:  # type: ignore[no-untyped-def]
    conn.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": org})


@pytest.fixture
def seeded(settings_for_db: Any) -> Iterator[Seeded]:
    """Two orgs with one project each and one API key for org A (inserted as owner)."""
    s = Seeded(
        org_a=new_id("org"),
        org_b=new_id("org"),
        project_a=new_id("prj"),
        project_b=new_id("prj"),
        key_a_prefix=f"gjk_t_{new_id('key')[-11:]}",
    )
    engine = create_engine(settings_for_db.owner_url)
    try:
        for org, prj, slug in ((s.org_a, s.project_a, "a"), (s.org_b, s.project_b, "b")):
            with engine.begin() as c:  # owner is subject to FORCE RLS too
                _set_org(c, org)
                c.execute(
                    text("INSERT INTO organisations (id, name, slug) VALUES (:id, :n, :slug)"),
                    {"id": org, "n": f"Org {slug}", "slug": f"{slug}-{org.lower()}"},
                )
                c.execute(
                    text(
                        "INSERT INTO projects (id, organisation_id, name, engagement_type, status) "
                        "VALUES (:id, :org, 'p', 'red_team', 'active')"
                    ),
                    {"id": prj, "org": org},
                )
        with engine.begin() as c:
            _set_org(c, s.org_a)
            c.execute(
                text(
                    "INSERT INTO api_keys (id, organisation_id, name, prefix, secret_hash, scopes, created_by) "
                    "VALUES (:id, :org, 'k', :p, 'placeholder-hash', ARRAY['projects:read'], 'test')"
                ),
                {"id": new_id("key"), "org": s.org_a, "p": s.key_a_prefix},
            )
        yield s
    finally:
        for org in (s.org_a, s.org_b):
            with engine.begin() as c:
                _set_org(c, org)
                for table in ("idempotency_keys", "api_keys", "projects"):
                    c.execute(text(f"DELETE FROM {table} WHERE organisation_id = :o"), {"o": org})
                c.execute(text("DELETE FROM organisations WHERE id = :o"), {"o": org})
        engine.dispose()
