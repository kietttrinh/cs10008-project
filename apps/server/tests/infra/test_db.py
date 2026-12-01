"""Async database access: SQLite pragmas, session behaviour and the FastAPI session dependency.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi import Depends, FastAPI
from ogk_server.infra.db import Database, get_session
from ogk_server.infra.models import Base, Device, Parent
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[Database]:
    database = Database(f"sqlite+aiosqlite:///{tmp_path / 'ogk.db'}")
    async with database.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield database
    await database.dispose()


def _parent() -> Parent:
    return Parent(email_enc="enc", email_hash="a" * 64, pw_hash="argon2id$x", account_name_enc="enc")


# --- SQLite pragmas --------------------------------------------------------------------------


async def test_every_session_enforces_foreign_keys(db: Database) -> None:
    """Without PRAGMA foreign_keys=ON, SQLite silently ignores FKs and ON DELETE CASCADE."""
    async with db.sessions() as session:
        assert (await session.execute(text("PRAGMA foreign_keys"))).scalar_one() == 1


async def test_file_database_uses_wal(db: Database) -> None:
    """WAL lets the dashboard read while an agent request writes (02 §2)."""
    async with db.sessions() as session:
        assert (await session.execute(text("PRAGMA journal_mode"))).scalar_one() == "wal"


async def test_a_device_for_a_missing_child_is_refused(db: Database) -> None:
    async with db.sessions() as session, session.begin():
        session.add(Device(child_id=uuid.uuid4(), fingerprint_hash="f" * 64, agent_pubkey=b"k" * 32))
        with pytest.raises(IntegrityError):
            await session.flush()


# --- Session behaviour -----------------------------------------------------------------------


async def test_objects_stay_readable_after_commit(db: Database) -> None:
    """expire_on_commit=False: reading an attribute after commit must not trigger hidden async I/O
    (which would raise MissingGreenlet), e.g. building the response after the transaction."""
    async with db.sessions() as session:
        async with session.begin():
            parent = _parent()
            session.add(parent)
        assert isinstance(parent.id, uuid.UUID)
        assert parent.email_hash == "a" * 64


# --- get_session (FastAPI dependency) --------------------------------------------------------


def _app(db: Database) -> FastAPI:
    app = FastAPI()
    app.state.db = db

    @app.get("/one")
    async def one(session: AsyncSession = Depends(get_session)) -> int:  # noqa: B008 (FastAPI idiom)
        return int((await session.execute(text("SELECT 1"))).scalar_one())

    @app.post("/forget-to-commit")
    async def forget(session: AsyncSession = Depends(get_session)) -> None:  # noqa: B008
        session.add(_parent())
        await session.flush()

    return app


async def _call(db: Database, method: str, path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=_app(db))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.request(method, path)


async def test_get_session_gives_a_working_session(db: Database) -> None:
    response = await _call(db, "GET", "/one")
    assert response.status_code == 200 and response.json() == 1


async def test_get_session_rolls_back_what_was_not_committed(db: Database) -> None:
    """Use cases commit explicitly (one transaction each); anything else is discarded at the end."""
    assert (await _call(db, "POST", "/forget-to-commit")).status_code == 200
    async with db.sessions() as session:
        assert (await session.execute(select(func.count()).select_from(Parent))).scalar_one() == 0
