"""Alembic migrations build exactly the schema described by ``ogk_server.infra.models``.

Owner: SV-Server · Task: T-006
"""

from __future__ import annotations

import io
import re
import uuid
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
BEFORE_T044 = "c1aee2860fb3"  # pragma: allowlist secret (Alembic revision id)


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
    """Schema as SQLite stores it: per table/index, its sorted parts (order- and layout-insensitive)."""
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name <> 'alembic_version'")
        ).all()
    return {name: _ddl_parts(sql) for name, sql in rows}


def _ddl_parts(sql: str) -> list[str]:
    """Split ``CREATE TABLE`` into its columns and constraints; keep other statements whole.

    Layout is not schema: ``ALTER TABLE … ADD COLUMN`` puts new columns on one line, and a table
    rebuilt by a batch migration gets a quoted name. Everything else (types, CHECKs, defaults,
    partial-index ``WHERE``) is still compared.
    """
    sql = re.sub(r'^CREATE TABLE "(\w+)"', r"CREATE TABLE \1", " ".join(sql.split()))
    if not sql.startswith("CREATE TABLE "):
        return [sql]
    head, _, body = sql.partition("(")
    parts, depth, current = [], 0, ""
    for char in body.removesuffix(")"):
        depth += {"(": 1, ")": -1}.get(char, 0)
        if char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += char
    return [head.strip(), *sorted([*parts, current.strip()])]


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


# --- T-012: device health snapshot (spec T-012 §3, decision Q2) ----------------------------

T011_HEAD = "793ccf94cc2f"
HEALTH_COLUMNS = {"last_policy_version", "agent_version", "last_flags"}


def test_f4_6_device_health_columns_are_nullable(alembic_cfg: Config, engine: Engine) -> None:
    """Devices paired before T-012 have no heartbeat yet: every new column starts empty."""
    command.upgrade(alembic_cfg, "head")
    columns = {c["name"]: c for c in inspect(engine).get_columns("device")}
    assert HEALTH_COLUMNS <= set(columns)
    assert all(columns[name]["nullable"] for name in HEALTH_COLUMNS)


def test_f4_6_device_health_downgrade_restores_the_t011_table(
    alembic_cfg: Config, engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLite drops a column by rebuilding the table: the partial unique index must survive it."""
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, T011_HEAD)
    reference_url = f"sqlite:///{tmp_path / 't011.db'}"
    monkeypatch.setenv("OGK_DATABASE_URL", reference_url)  # env.py reads the target from here
    command.upgrade(alembic_cfg, T011_HEAD)
    reference = create_engine(reference_url)
    try:
        assert _ddl(engine) == _ddl(reference)
    finally:
        reference.dispose()


def test_f4_2_command_migration_backfills_existing_rows(alembic_cfg: Config, engine: Engine) -> None:
    """A command row from before T-044 gets the child of its device and ``created_at + 5 min``."""
    command.upgrade(alembic_cfg, BEFORE_T044)
    ids = {name: str(uuid.uuid4()).replace("-", "") for name in ("parent", "child", "device", "cmd")}
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO parent (id, email_enc, email_hash, account_name_enc, pw_hash)"
                " VALUES (:parent, 'e', :h, 'n', 'p')"
            ),
            {**ids, "h": "a" * 64},
        )
        conn.execute(
            text("INSERT INTO child (id, parent_id, display_name_enc, birth_year) VALUES (:child, :parent, 'c', 2016)"),
            ids,
        )
        conn.execute(
            text(
                "INSERT INTO device (id, child_id, fingerprint_hash, agent_pubkey)"
                " VALUES (:device, :child, :h, zeroblob(32))"
            ),
            {**ids, "h": "b" * 64},
        )
        conn.execute(
            text(
                "INSERT INTO command (id, device_id, kind, args, created_at, status)"
                " VALUES (:cmd, :device, 'lock', '{}', '2026-12-01 10:00:00', 'pending')"
            ),
            ids,
        )
    command.upgrade(alembic_cfg, "head")
    with engine.connect() as conn:
        row = conn.execute(text("SELECT child_id, not_after, result, code FROM command")).one()
    assert row[0].replace("-", "") == ids["child"]
    assert str(row[1]).startswith("2026-12-01 10:05:00")
    assert (row[2], row[3]) == (None, None)
    command.downgrade(alembic_cfg, BEFORE_T044)
    assert "child_id" not in {c["name"] for c in inspect(engine).get_columns("command")}
