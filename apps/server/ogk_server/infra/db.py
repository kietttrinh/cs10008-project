"""Async database access: one engine + session factory per process, and the FastAPI dependency.

SQLite (lab) runs with ``foreign_keys=ON`` and WAL on every connection
(``enable_sqlite_foreign_keys``); switching to PostgreSQL only changes ``OGK_DATABASE_URL``.
Sessions never commit on their own: each use case opens exactly one transaction
(``async with session.begin():``) so related writes (e.g. device + tokens + audit) land together
or not at all. Anything left uncommitted when the request ends is rolled back.

SQLite transactions start with ``BEGIN IMMEDIATE`` (spec T-011 §8): the write lock is taken when
the transaction begins, so concurrent requests queue up (``timeout`` = 5 s busy wait) instead
of two of them reading the same state and then colliding on write (a forked audit chain, or a
500 where a clean 409/401 is due). Fits the single-instance SQLite deployment of 02 §1.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from fastapi import Request
from sqlalchemy import Connection, event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from ogk_server.infra.models import enable_sqlite_foreign_keys


class Database:
    """Owns the async engine and the session factory; created once by the composition root."""

    def __init__(self, url: str) -> None:
        self.engine: AsyncEngine = create_async_engine(url)
        enable_sqlite_foreign_keys(self.engine.sync_engine)
        _begin_immediate_on_sqlite(self.engine)
        # expire_on_commit=False: reading an attribute after commit must not trigger lazy async I/O.
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def dispose(self) -> None:
        """Close every pooled connection (application shutdown)."""
        await self.engine.dispose()


def _begin_immediate_on_sqlite(engine: AsyncEngine) -> None:
    """Replace the driver's lazy ``BEGIN`` with ``BEGIN IMMEDIATE`` (SQLAlchemy aiosqlite recipe)."""
    if engine.dialect.name != "sqlite":
        return

    @event.listens_for(engine.sync_engine, "connect")
    def _driver_must_not_begin(dbapi_connection: Any, _record: Any) -> None:
        dbapi_connection.isolation_level = None  # the "begin" event below emits it instead

    @event.listens_for(engine.sync_engine, "begin")
    def _begin_immediate(connection: Connection) -> None:
        connection.exec_driver_sql("BEGIN IMMEDIATE")


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """FastAPI dependency: one session per request, closed (and rolled back if open) at the end."""
    database: Database = request.app.state.db
    async with database.sessions() as session:
        yield session
