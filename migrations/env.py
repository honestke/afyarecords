"""Alembic environment. The database URL comes from AFYA_DATABASE_URL, never from a file."""

import os

from alembic import context
from sqlalchemy import create_engine

from afya.db import Base

target_metadata = Base.metadata


def run() -> None:
    url = os.environ.get("AFYA_DATABASE_URL")
    if not url:
        raise SystemExit("set AFYA_DATABASE_URL")
    if context.is_offline_mode():
        context.configure(url=url, target_metadata=target_metadata, literal_binds=True)
        with context.begin_transaction():
            context.run_migrations()
        return
    engine = create_engine(url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


run()
