from collections.abc import Iterable, Iterator
from typing import Any

from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute

from gojeta.api.app import create_app
from gojeta.api.deps import get_tx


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
