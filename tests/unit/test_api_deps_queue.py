"""The API reuses one RedisStreamsQueue per Redis client (no XGROUP CREATE per request)."""

from typing import Any

import pytest
import redis

from gojeta.api import deps
from gojeta.control_plane.jobs.dispatcher import Dispatcher


def test_dispatcher_factory_reuses_one_queue_per_client(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    def fake_from_settings(_settings: Any, *, queue: Any, **_kw: Any) -> Any:
        seen.append(queue)
        return queue

    monkeypatch.setattr(Dispatcher, "from_settings", staticmethod(fake_from_settings))
    monkeypatch.setattr(deps, "get_settings", lambda: object())
    client = redis.Redis.from_url("redis://never-connects.invalid:6379/0")
    other = redis.Redis.from_url("redis://never-connects.invalid:6379/0")
    for _ in range(3):
        deps.get_dispatcher(client)(object())  # type: ignore[arg-type]
    deps.get_dispatcher(other)(object())  # type: ignore[arg-type]
    assert seen[0] is seen[1] is seen[2]
    assert seen[3] is not seen[0]
    assert seen[0]._r is client and seen[3]._r is other
