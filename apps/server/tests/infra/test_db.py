"""Async database access: SQLite pragmas and session behaviour (requests go through get_uow).

Owner: SV-Server · Task: T-011, T-050, T-124
"""

from __future__ import annotations

import asyncio
import uuid
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra.db import Database
from ogk_server.infra.models import Device, Parent
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import HoldWriteLock

NOT_BLOCKED_SEC = 2.0  # well under the 10 s SQLite busy timeout: "did not queue on the write lock"

# The `db` fixture (fresh SQLite file with every table) comes from tests/conftest.py.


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


async def test_f6_every_connection_waits_10_s_for_the_lock_and_syncs_each_commit(db: Database) -> None:
    """Both kinds of session. ``FULL`` (2): a power cut never loses a commit the agent was told about (T-124)."""
    for factory in (db.sessions, db.read_sessions):
        async with factory() as session:
            assert (await session.execute(text("PRAGMA busy_timeout"))).scalar_one() == 10_000
            assert (await session.execute(text("PRAGMA synchronous"))).scalar_one() == 2


async def test_a_device_for_a_missing_parent_is_refused(db: Database) -> None:
    async with db.sessions() as session, session.begin():
        session.add(Device(parent_id=uuid.uuid4(), fingerprint_hash="f" * 64, agent_pubkey=b"k" * 32))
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


# --- Readers do not queue on the write lock (review PR #50 #4) -------------------------------


async def test_two_read_sessions_run_at_the_same_time(db: Database) -> None:
    """Both stay open: with BEGIN IMMEDIATE on every transaction the second one waited 5 s and failed."""
    async with db.read_sessions() as a, db.read_sessions() as b:
        await a.execute(text("SELECT 1"))
        await asyncio.wait_for(b.execute(text("SELECT 1")), NOT_BLOCKED_SEC)


async def test_a_reader_is_not_blocked_by_a_writer(db: Database, hold_write_lock: HoldWriteLock) -> None:
    """WAL: a read sees the last committed state while a write transaction is open."""
    async with hold_write_lock(), db.read_sessions() as reader:
        await asyncio.wait_for(reader.execute(text("SELECT count(*) FROM device")), NOT_BLOCKED_SEC)


async def test_read_sessions_cannot_write(db: Database) -> None:
    """A read transaction is opened with ``query_only``: a write by mistake fails instead of racing."""
    async with db.read_sessions() as reader:
        with pytest.raises(OperationalError, match="readonly"):
            await reader.execute(text("DELETE FROM device"))


async def test_write_sessions_are_not_left_read_only(db: Database) -> None:
    """Pooled connections are shared: after a read session, a write session must still write."""
    async with db.read_sessions() as reader:
        await reader.execute(text("SELECT 1"))
    async with db.sessions() as writer, writer.begin():
        await writer.execute(text("DELETE FROM device"))


# --- No bound values in error messages (T-050) -----------------------------------------------


async def test_f5_db_error_message_hides_bound_values(db: Database) -> None:
    """A failed INSERT's message reaches uvicorn's traceback log, outside the structlog allowlist.

    Until T-051 the bound values are clear-text emails and names, plus password and session
    hashes, so the engine must leave them out of ``DBAPIError`` text (``hide_parameters``).
    """
    marker = "marker-value-that-must-not-leak"
    async with db.sessions() as session:
        session.add(_parent())
        await session.commit()
    with pytest.raises(IntegrityError) as caught:
        async with db.sessions() as session:
            duplicate = _parent()
            duplicate.account_name_enc = marker
            session.add(duplicate)
            await session.commit()
    assert marker not in str(caught.value)
    assert "a" * 64 not in str(caught.value)
