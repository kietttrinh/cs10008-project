"""Alembic environment: runs migrations against ``Base.metadata`` from ``ogk_server.infra.models``.

Migrations use a synchronous engine (the app uses aiosqlite at runtime; an async URL from
``OGK_DATABASE_URL`` is converted to its sync driver here). ``render_as_batch`` is on because
SQLite cannot ALTER most constraints in place.

Owner: SV-Server · Task: T-006
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from ogk_server.infra.models import Base
from sqlalchemy import engine_from_config, pool

config = context.config
if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

_ASYNC_TO_SYNC = {"sqlite+aiosqlite": "sqlite", "postgresql+asyncpg": "postgresql+psycopg"}


def _database_url() -> str:
    """Env var wins over alembic.ini; async drivers are swapped for sync ones."""
    url = os.environ.get("OGK_DATABASE_URL") or config.get_main_option("sqlalchemy.url") or ""
    scheme, sep, rest = url.partition("://")
    return f"{_ASYNC_TO_SYNC.get(scheme, scheme)}{sep}{rest}"


def run_migrations_offline() -> None:
    """Emit SQL to stdout (``alembic upgrade head --sql``) without a DB connection."""
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Connect to the DB and apply migrations."""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = _database_url()
    connectable = engine_from_config(section, prefix="sqlalchemy.", poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=True,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
