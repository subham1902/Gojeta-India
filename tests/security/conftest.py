from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gojeta.api.app import create_app
from gojeta.common.ids import new_id
from gojeta.control_plane.api_keys.service import create_api_key
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.db import tenant_transaction
from gojeta.control_plane.organisations.service import OrgKind, insert_organisation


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


@pytest.fixture
def mint_org(settings_for_db: Any) -> MintOrg:
    """Factory: a fresh org (never deleted: audit rows are undeletable) plus one real key."""

    def _mint(
        kind: OrgKind = "customer",
        scopes: list[str] | None = None,
        expires_at: datetime | None = None,
    ) -> OrgWithKey:
        org_id = new_id("org")
        with tenant_transaction(org_id) as conn:
            insert_organisation(conn, org_id, name="n", slug=f"s-{org_id[4:].lower()}", kind=kind)
            out, full = create_api_key(
                conn,
                system_ctx(org_id),
                name="k",
                scopes=scopes if scopes is not None else ["projects:read"],
                expires_at=expires_at,
            )
        return OrgWithKey(org_id, out.id, full)

    return _mint


@dataclass(frozen=True)
class Seeded:
    org_a: str
    org_b: str
    key_a_id: str
    key_a: str
    key_b: str


@pytest.fixture
def seeded(mint_org: MintOrg) -> Seeded:
    a, b = mint_org(), mint_org()
    return Seeded(a.org_id, b.org_id, a.key_id, a.key, b.key)


@pytest.fixture
def api(settings_for_db: Any) -> Iterator[TestClient]:
    yield TestClient(create_app())


def auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}
