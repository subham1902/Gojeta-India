from alembic import context
from sqlalchemy import create_engine

from gojeta.common.config import get_settings

target_metadata = None


def run_migrations_online() -> None:
    # Tests may inject a URL via config.attributes; otherwise use the owner URL.
    url = context.config.attributes.get("url") or get_settings().migration_database_url
    engine = create_engine(url)
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


run_migrations_online()
