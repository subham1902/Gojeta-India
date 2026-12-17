"""Database engines and transaction helpers.

Every tenant request runs in one transaction with `app.org_id` set
transaction-locally, so a pooled connection never carries tenant context
across requests.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import Connection, Engine, create_engine, text

from gojeta.common.config import get_settings


@lru_cache
def app_engine() -> Engine:
    """Engine for the `gojeta_app` role (cannot bypass row-level security)."""
    return create_engine(get_settings().database_url, pool_pre_ping=True, hide_parameters=True)


@contextmanager
def tenant_transaction(org_id: str, *, engine: Engine | None = None) -> Iterator[Connection]:
    """Open a transaction scoped to one organisation (transaction-local `app.org_id`)."""
    with (engine or app_engine()).begin() as conn:
        conn.execute(text("SELECT set_config('app.org_id', :org, true)"), {"org": org_id})
        yield conn


@contextmanager
def system_transaction(*, engine: Engine | None = None) -> Iterator[Connection]:
    """Open a transaction with no org context (auth lookup function and bootstrap CLI only)."""
    with (engine or app_engine()).begin() as conn:
        yield conn
