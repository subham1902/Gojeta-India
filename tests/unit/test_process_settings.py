"""Process settings for containerised services: owner URL optional, Redis timeouts."""

import pytest

from gojeta.common.config import Settings, require_migration_url


def _settings(monkeypatch: pytest.MonkeyPatch, **env: str) -> Settings:
    for k in ("MIGRATION_DATABASE_URL", "DATABASE_ADMIN_URL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://app@db/x")
    monkeypatch.setenv("GOJETA_API_KEY_PEPPER", "pepper")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return Settings(_env_file=None)  # type: ignore[call-arg]


def test_services_start_without_migration_url(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _settings(monkeypatch)
    assert s.migration_database_url is None
    with pytest.raises(RuntimeError, match="MIGRATION_DATABASE_URL is not set"):
        require_migration_url(s)


def test_migration_url_is_returned_when_set(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _settings(monkeypatch, MIGRATION_DATABASE_URL="postgresql+psycopg://owner@db/x")
    assert require_migration_url(s) == "postgresql+psycopg://owner@db/x"


def test_queue_client_socket_timeout_exceeds_longest_block() -> None:
    """redis-py 8 defaults to a ~5 s read timeout; the queue must outlast its own blocks."""
    from gojeta.common.jobs.queue import MAX_BLOCK_MS, SOCKET_TIMEOUT_S, RedisStreamsQueue

    q = RedisStreamsQueue.from_url("redis://localhost:6379/0")
    kwargs = q._r.connection_pool.connection_kwargs
    assert kwargs["socket_timeout"] == SOCKET_TIMEOUT_S
    assert SOCKET_TIMEOUT_S * 1000 > MAX_BLOCK_MS
