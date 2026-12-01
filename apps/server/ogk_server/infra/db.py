"""Async database access: one engine + session factory per process, and the FastAPI dependency.

SQLite (lab) runs with ``foreign_keys=ON`` and WAL on every connection
(``enable_sqlite_foreign_keys``); switching to PostgreSQL only changes ``OGK_DATABASE_URL``.
Sessions never commit on their own: each use case opens exactly one transaction
(``async with session.begin():``) so related writes (e.g. device + tokens + audit) land together
or not at all. Anything left uncommitted when the request ends is rolled back.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from ogk_server.infra.models import enable_sqlite_foreign_keys


class Database:
    """Owns the async engine and the session factory; created once by the composition root."""

    def __init__(self, url: str) -> None:
        self.engine: AsyncEngine = create_async_engine(url)
        enable_sqlite_foreign_keys(self.engine.sync_engine)
        # expire_on_commit=False: reading an attribute after commit must not trigger lazy async I/O.
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def dispose(self) -> None:
        """Close every pooled connection (application shutdown)."""
        await self.engine.dispose()


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """FastAPI dependency: one session per request, closed (and rolled back if open) at the end."""
    database: Database = request.app.state.db
    async with database.sessions() as session:
        yield session
