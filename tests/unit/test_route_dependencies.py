from collections.abc import Iterable, Iterator
from typing import Any

from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute

from gojeta.api.app import create_app
from gojeta.api.deps import get_tx
from gojeta.api.idempotency import get_claim


def _walk(dep: Dependant) -> Iterator[Dependant]:
    yield dep
    for sub in dep.dependencies:
        yield from _walk(sub)


def _api_routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    """Flatten the app's routes; `include_router` wraps routers lazily (`original_router`)."""
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        elif (inner := getattr(route, "original_router", None)) is not None:
            yield from _api_routes(inner.routes)


def test_every_get_tx_dependency_is_function_scoped() -> None:
    seen = 0
    for route in _api_routes(create_app().routes):
        for dep in _walk(route.dependant):
            if dep.call is get_tx:
                seen += 1
                assert dep.scope == "function", (
                    f"{route.path} uses get_tx without scope='function'; use `conn: Tx`"
                )
    assert seen >= 4  # organisations/current + the projects routes


def test_idempotency_dependency_precedes_tx() -> None:
    """The claim must commit before Tx checks out a connection (one pooled connection at a time)."""
    seen = 0
    for route in _api_routes(create_app().routes):
        calls = [d.call for d in route.dependant.dependencies]
        if get_claim in calls:
            seen += 1
            assert get_tx in calls, f"{route.path}: idempotent route without Tx"
            assert calls.index(get_claim) < calls.index(get_tx), (
                f"{route.path}: list the idempotency dependency before Tx"
            )
    assert seen >= 1


def test_scope_checks_precede_claim_and_tx() -> None:
    """A denied request must be audited while no request transaction is held (R23)."""
    seen = 0
    for route in _api_routes(create_app().routes):
        calls = [d.call for d in route.dependant.dependencies]
        scope_idx = [i for i, c in enumerate(calls) if getattr(c, "__name__", "") == "dependency"]
        later = [calls.index(c) for c in (get_claim, get_tx) if c in calls]
        if scope_idx and later:
            seen += 1
            assert max(scope_idx) < min(later), (
                f"{route.path}: declare the scope dependency before Tx / idempotency"
            )
    assert seen >= 4
