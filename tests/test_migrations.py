"""The real migrations on real PostgreSQL (CI sets TEST_DATABASE_URL)."""

import os
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.exc import DBAPIError

URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="needs TEST_DATABASE_URL (PostgreSQL)")
ROOT = Path(__file__).resolve().parents[1]


def test_migrations_build_the_schema_and_lock_history(monkeypatch):
    assert URL
    monkeypatch.setenv("AFYA_DATABASE_URL", URL)
    engine = sa.create_engine(URL)
    with engine.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    cfg = Config(str(ROOT / "alembic.ini"))
    command.upgrade(cfg, "head")
    command.check(cfg)  # the migrations match the models exactly

    with engine.begin() as c:
        c.execute(
            sa.text(
                "INSERT INTO audit_records (seq, at, actor, action, outcome, prev_hash, hash) "
                "VALUES (1, now(), 'a', 'read', 'success', :z, :z)"
            ),
            {"z": "0" * 64},
        )
    for statement in ("UPDATE audit_records SET actor = 'b'", "DELETE FROM audit_records"):
        with pytest.raises(DBAPIError, match="append-only"), engine.begin() as c:
            c.execute(sa.text(statement))

    command.downgrade(cfg, "base")
    with engine.connect() as c:
        assert "audit_records" not in sa.inspect(c).get_table_names()
    engine.dispose()
