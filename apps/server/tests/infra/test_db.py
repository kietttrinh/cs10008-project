"""Async database access: SQLite pragmas and session behaviour (requests go through get_uow).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import uuid

import pytest
from ogk_server.infra.db import Database
from ogk_server.infra.models import Device, Parent
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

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
