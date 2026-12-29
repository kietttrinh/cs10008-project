"""Async database access: one engine + session factory per process.

SQLite (lab) runs with ``foreign_keys=ON`` and WAL on every connection
(``enable_sqlite_foreign_keys``); switching to PostgreSQL only changes ``OGK_DATABASE_URL``.
Requests reach the database only through the Unit of Work (``infra/uow.get_uow``): each use case
is one transaction, so related writes (e.g. device + tokens + audit) land together or not at all.

Two kinds of session (spec T-011 §8):

- ``sessions`` (write): SQLite transactions start with ``BEGIN IMMEDIATE``, so the write lock is
  taken when the transaction begins and concurrent writers queue up (``busy_timeout`` = 10 s)
  instead of two of them reading the same state and then colliding on write (a forked audit
  chain, or a 500 where a clean 409/401 is due). Fits the single-instance SQLite of 02 §1.
- ``read_sessions`` (read): a plain deferred ``BEGIN`` with ``PRAGMA query_only``. Under WAL any
  number of them run next to each other and next to the writer, so lookups (authenticating a
  device, rejecting an unknown refresh token) never wait for the write lock. A write attempted on
  one fails with "readonly" instead of silently racing.

``hide_parameters=True`` (T-050, T-040 review): a failed statement's error, which ends up in the
server log with its traceback, shows the SQL but never the bound values (a child's events, emails,
names, tokens, hashes).

Owner: SV-Server · Task: T-011, T-040, T-050, T-124
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import Connection, event, text
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from ogk_server.infra.models import enable_sqlite_foreign_keys

SCHEMA_REVISION = "e4b7a2d09c16"  # pragma: allowlist secret (Alembic revision id)
"""Alembic head this code expects; ``/readyz`` compares it with ``alembic_version`` (a test keeps it in sync)."""

_READ_ONLY = "ogk_read_only"  # execution option set on the engine behind ``read_sessions``


class Database:
    """Owns the async engine and the session factory; created once by the composition root."""

    def __init__(self, url: str) -> None:
        # hide_parameters: a DBAPIError's text reaches uvicorn's traceback log, outside the structlog
        # allowlist, and its bound values are emails, names, hashes and children's events (T-040).
        self.engine: AsyncEngine = create_async_engine(url, hide_parameters=True)
        enable_sqlite_foreign_keys(self.engine.sync_engine)
        _begin_immediate_on_sqlite(self.engine)
        # expire_on_commit=False: reading an attribute after commit must not trigger lazy async I/O.
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        reader = self.engine.execution_options(**{_READ_ONLY: True})
        self.read_sessions = async_sessionmaker(reader, expire_on_commit=False)

    async def schema_revision(self) -> str | None:
        """The revision ``alembic upgrade`` last applied; raises if the database was never migrated."""
        async with self.read_sessions() as session:
            return (await session.execute(text("SELECT version_num FROM alembic_version"))).scalar_one_or_none()

    async def dispose(self) -> None:
        """Close every pooled connection (application shutdown)."""
        await self.engine.dispose()


def _begin_immediate_on_sqlite(engine: AsyncEngine) -> None:
    """Emit ``BEGIN`` ourselves (SQLAlchemy aiosqlite recipe): ``IMMEDIATE`` for writes, read-only otherwise.

    ``query_only`` is per connection and pooled connections are shared, so it is set on every begin.
    """
    if engine.dialect.name != "sqlite":
        return

    @event.listens_for(engine.sync_engine, "connect")
    def _driver_must_not_begin(dbapi_connection: Any, _record: Any) -> None:
        dbapi_connection.isolation_level = None  # the "begin" event below emits it instead

    @event.listens_for(engine.sync_engine, "begin")
    def _begin(connection: Connection) -> None:
        if connection.get_execution_options().get(_READ_ONLY):
            connection.exec_driver_sql("PRAGMA query_only = ON")
            connection.exec_driver_sql("BEGIN")
        else:
            connection.exec_driver_sql("PRAGMA query_only = OFF")
            connection.exec_driver_sql("BEGIN IMMEDIATE")
