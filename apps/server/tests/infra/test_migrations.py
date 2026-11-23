"""Alembic migrations build exactly the schema described by ``ogk_server.infra.models``.

Owner: SV-Server · Task: T-006
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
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


def test_check_constraints_are_in_the_migrated_schema(alembic_cfg: Config, engine: Engine) -> None:
    """Autogenerate can miss CHECKs; the DB must still reject an unknown event type."""
    command.upgrade(alembic_cfg, "head")
    with engine.connect() as conn:
        sql = conn.execute(text("SELECT sql FROM sqlite_master WHERE name = 'usage_event'")).scalar_one()
    assert "app_start" in sql
    assert "CHECK" in sql
