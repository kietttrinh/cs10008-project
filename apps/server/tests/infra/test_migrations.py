"""Alembic migrations build exactly the schema described by ``ogk_server.infra.models``.

Owner: SV-Server · Task: T-006
"""

from __future__ import annotations

import io
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from ogk_server.infra.db import SCHEMA_REVISION
from ogk_server.infra.models import Base
from sqlalchemy import Engine, create_engine, inspect, text

SERVER_DIR = Path(__file__).resolve().parents[2]


@pytest.fixture
def db_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    url = f"sqlite:///{tmp_path / 'ogk_test.db'}"
    monkeypatch.setenv("OGK_DATABASE_URL", url)
    return url


@pytest.fixture
def alembic_cfg(db_url: str) -> Config:
    cfg = Config(str(SERVER_DIR / "alembic.ini"))
    cfg.attributes["configure_logger"] = False  # keep pytest's logging setup intact
    return cfg


@pytest.fixture
def engine(db_url: str) -> Iterator[Engine]:
    eng = create_engine(db_url)
    yield eng
    eng.dispose()


def _tables(engine: Engine) -> set[str]:
    return set(inspect(engine).get_table_names()) - {"alembic_version"}


def test_single_head(alembic_cfg: Config) -> None:
    assert len(ScriptDirectory.from_config(alembic_cfg).get_heads()) == 1


def test_upgrade_head_creates_every_model_table(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    assert _tables(engine) == set(Base.metadata.tables)


def test_models_and_migrations_do_not_drift(alembic_cfg: Config, engine: Engine) -> None:
    """Fails when someone edits models.py but forgets `alembic revision --autogenerate`."""
    command.upgrade(alembic_cfg, "head")
    with engine.connect() as conn:
        mc = MigrationContext.configure(conn, opts={"compare_type": True, "render_as_batch": True})
        diff = compare_metadata(mc, Base.metadata)
    assert diff == []


def test_downgrade_base_removes_everything_and_upgrade_again(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, "base")
    assert _tables(engine) == set()
    command.upgrade(alembic_cfg, "head")
    assert _tables(engine) == set(Base.metadata.tables)


def _ddl(engine: Engine) -> dict[str, list[str]]:
    """Schema as SQLite stores it: one sorted list of DDL lines per table/index (order-insensitive)."""
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name <> 'alembic_version'")
        ).all()
    return {name: sorted(line.strip().rstrip(",") for line in sql.splitlines()) for name, sql in rows}


def test_migration_ddl_equals_models_ddl(alembic_cfg: Config, engine: Engine, tmp_path: Path) -> None:
    """Catches what autogenerate cannot see (CHECK constraints, partial-index WHERE, server defaults)."""
    command.upgrade(alembic_cfg, "head")
    models_engine = create_engine(f"sqlite:///{tmp_path / 'models.db'}")
    Base.metadata.create_all(models_engine)
    try:
        assert _ddl(engine) == _ddl(models_engine)
    finally:
        models_engine.dispose()


def test_migration_renders_valid_postgresql(monkeypatch: pytest.MonkeyPatch) -> None:
    """docs/02 §2 plans PostgreSQL for production: the offline SQL must be valid there too."""
    monkeypatch.setenv("OGK_DATABASE_URL", "postgresql://ogk@localhost/ogk")
    out = io.StringIO()
    cfg = Config(str(SERVER_DIR / "alembic.ini"), output_buffer=out)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "head", sql=True)
    sql = out.getvalue()
    assert "used BOOLEAN DEFAULT false NOT NULL" in sql  # not "DEFAULT 0" (rejected by PostgreSQL)
    assert "JSONB" in sql
    assert "WHERE status = 'active'" in sql  # partial unique index on device


def test_the_app_expects_the_current_head(alembic_cfg: Config) -> None:
    """``/readyz`` compares the database with ``SCHEMA_REVISION``: bump it with every new migration."""
    assert ScriptDirectory.from_config(alembic_cfg).get_current_head() == SCHEMA_REVISION
