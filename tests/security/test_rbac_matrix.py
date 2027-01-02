"""M8 RBAC matrix: every role × every scoped endpoint, generated from the route table and
ROLE_SCOPES. A role without the endpoint's scope gets 403 INSUFFICIENT_SCOPE; a role with it
gets past the scope check (any other status)."""

import re
from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from gojeta.api.app import create_app
from gojeta.api.deps import get_context, get_redis
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.identity.roles import OPERATOR_TENANT_SCOPES, ROLE_SCOPES

pytestmark = pytest.mark.usefixtures("settings_for_db")
DUMMY_ID = "xxx_00000000000000000000000000"


def _requirements(route: APIRoute) -> tuple[str, frozenset[str]] | None:
    stack = list(route.dependant.dependencies)
    while stack:
        d = stack.pop()
        call = d.call
        if hasattr(call, "scopes"):
            return "all", frozenset(call.scopes)
        if hasattr(call, "any_of"):
            return "any", frozenset(call.any_of)
        stack.extend(d.dependencies)
    return None


def _scoped_routes() -> list[tuple[str, str, str, frozenset[str]]]:
    out = []
    routes: list[Any] = list(create_app().routes)
    flat: list[Any] = []
    while routes:  # included routers wrap their APIRoutes (newer FastAPI)
        r = routes.pop(0)
        inner = getattr(r, "original_router", None)
        if inner is not None:
            routes.extend(inner.routes)
        else:
            flat.append(r)
    for r in flat:
        if not isinstance(r, APIRoute):
            continue
        req = _requirements(r)
        if req is None:
            continue
        for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
            out.append((m, r.path, req[0], req[1]))
    return out


ROUTES = _scoped_routes()
ROLES = {**{k: v for k, v in ROLE_SCOPES.items()}, "operator_in_tenant": OPERATOR_TENANT_SCOPES}


def test_matrix_covers_the_api() -> None:
    assert len(ROUTES) >= 60, len(ROUTES)


@pytest.mark.parametrize("role", sorted(ROLES))
def test_role_against_every_endpoint(role: str, mint_org: Any, redis_client: Any) -> None:
    org = mint_org()
    scopes = ROLES[role]
    app = create_app()
    app.dependency_overrides[get_redis] = lambda: redis_client
    app.dependency_overrides[get_context] = lambda: RequestContext(
        organisation_id=org.org_id, actor_type="user", actor_id="usr_matrix", scopes=scopes,
        request_id="req_matrix", ip=None, user_agent=None,
    )  # fmt: skip
    client = TestClient(app, raise_server_exceptions=False)
    wrong: list[str] = []
    for n, (method, path, mode, needed) in enumerate(ROUTES):
        url = re.sub(r"\{[^}]+\}", DUMMY_ID, path)
        r = client.request(method, url, json={} if method in ("POST", "PATCH") else None,
                           headers={"Idempotency-Key": f"m-{role}-{n}"})  # fmt: skip
        denied = (
            r.status_code == 403 and r.json().get("error", {}).get("code") == "INSUFFICIENT_SCOPE"
        )
        allowed = needed <= scopes if mode == "all" else bool(needed & scopes)
        if allowed == denied:
            wrong.append(f"{method} {path} needs {sorted(needed)} ({mode}) -> {r.status_code}")
    assert wrong == []
