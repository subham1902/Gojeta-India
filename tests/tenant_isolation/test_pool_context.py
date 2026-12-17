from typing import Any

from sqlalchemy import create_engine, text
from tenant_seed import Seeded

from gojeta.control_plane.db import tenant_transaction


def test_pool_context_does_not_leak(settings_for_db: Any, seeded: Seeded) -> None:
    engine = create_engine(settings_for_db.app_url, pool_size=1, max_overflow=0)
    try:
        with tenant_transaction(seeded.org_a, engine=engine) as c:
            pid_a = c.execute(text("SELECT pg_backend_pid()")).scalar()
            assert (
                c.execute(text("SELECT current_setting('app.org_id', true)")).scalar()
                == seeded.org_a
            )
        with engine.begin() as c:  # same physical connection, new transaction
            pid_b = c.execute(text("SELECT pg_backend_pid()")).scalar()
            assert c.execute(text("SELECT current_setting('app.org_id', true)")).scalar() in (
                None,
                "",
            )
            assert c.execute(text("SELECT count(*) FROM projects")).scalar() == 0
        assert pid_a == pid_b
    finally:
        engine.dispose()
