"""Shared server fixtures: a migrated-schema SQLite file per test, a family seeder, a policy row.

Owner: SV-Server · Task: T-011, T-012, T-046, T-051, T-094
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from ogk_server.application.ports import EncryptedColumn
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import SCHEMA_REVISION, Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import (
    Base,
    Child,
    ChildRequest,
    DailyRollup,
    Device,
    DeviceProfile,
    Parent,
    Policy,
    UsageEvent,
)
from sqlalchemy import Executable, text

TEST_DATA_KEY = bytes(range(0x40, 0x60))  # 32 bytes; the API tests' settings write it to OGK_DATA_KEY_FILE


@pytest.fixture
def data_key() -> bytes:
    """The AES-256-GCM key of the test server (T-051): seeded rows and the app use the same one."""
    return TEST_DATA_KEY


@pytest.fixture
def field_cipher(data_key: bytes) -> AesGcmFieldCipher:
    return AesGcmFieldCipher(data_key)


@pytest.fixture
def clock() -> FixedClock:
    """Server time pinned at 2026-11-29 09:15:02 UTC; move it with ``clock.advance(...)``."""
    return FixedClock(datetime(2026, 11, 29, 9, 15, 2, tzinfo=UTC))


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[Database]:
    """A fresh file database (WAL needs a file) with every table created."""
    database = Database(f"sqlite+aiosqlite:///{tmp_path / 'ogk.db'}")
    async with database.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # What `alembic upgrade head` leaves behind (tests/infra/test_migrations.py checks the real path).
        await conn.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY)"))
        await conn.execute(text("INSERT INTO alembic_version VALUES (:rev)"), {"rev": SCHEMA_REVISION})
    yield database
    await database.dispose()


TamperAudit = Callable[[Database, Executable], Awaitable[None]]


@pytest.fixture
def tamper_audit() -> TamperAudit:
    """``await tamper_audit(db, stmt)``: rewrite ``audit_log`` as someone with a shell would.

    Drops the append-only triggers first (T-047), so the hash chain is tested as the second line
    of defence. Only the test database loses them.
    """

    async def _tamper(database: Database, stmt: Executable) -> None:
        async with database.sessions() as session, session.begin():
            await session.execute(text("DROP TRIGGER IF EXISTS audit_log_no_update"))
            await session.execute(text("DROP TRIGGER IF EXISTS audit_log_no_delete"))
            await session.execute(stmt)

    return _tamper


HoldWriteLock = Callable[[], AbstractAsyncContextManager[None]]


@pytest.fixture
def hold_write_lock(db: Database) -> HoldWriteLock:
    """``async with hold_write_lock():`` another request sits inside a write transaction meanwhile."""

    @asynccontextmanager
    async def _hold() -> AsyncIterator[None]:
        async with db.sessions() as session:
            await session.execute(text("SELECT 1"))  # opens BEGIN IMMEDIATE: the write lock is held from here
            yield

    return _hold


@dataclass(frozen=True)
class Family:
    parent_id: uuid.UUID
    child_id: uuid.UUID
    device_id: uuid.UUID


Seed = Callable[..., Awaitable[Family]]


@pytest.fixture
def seed(db: Database, field_cipher: AesGcmFieldCipher) -> Seed:
    """``await seed()`` → a new parent with one child and one device bound to it (``device_status`` to change it).

    The parent's and the child's names are both ``"enc"``, encrypted as the server writes them.
    """

    async def _seed(device_status: str = "active") -> Family:
        pid, cid = uuid.uuid4(), uuid.uuid4()
        async with db.sessions() as session, session.begin():
            parent = Parent(
                id=pid,
                email_enc=field_cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, f"{pid.hex[:8]}@example.test"),
                email_hash=secrets.token_hex(32),
                pw_hash="x",
                account_name_enc=field_cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, pid, "enc"),
            )
            session.add(parent)
            await session.flush()
            name_enc = field_cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, cid, "enc")
            year_enc = field_cipher.encrypt(EncryptedColumn.CHILD_BIRTH_YEAR, cid, "2016")
            child = Child(id=cid, parent_id=parent.id, display_name_enc=name_enc, birth_year_enc=year_enc)
            session.add(child)
            await session.flush()
            fingerprint = secrets.token_hex(32)  # unique: at most one active device per machine
            device = Device(parent_id=parent.id, fingerprint_hash=fingerprint, agent_pubkey=b"k" * 32)
            device.status = device_status
            session.add(device)
            await session.flush()
            if device_status == "active":  # a revoked device serves nobody (T-094)
                session.add(DeviceProfile(device_id=device.id, child_id=child.id, pc_number=1))
            return Family(parent.id, child.id, device.id)

    return _seed


AddSibling = Callable[..., Awaitable[uuid.UUID]]


@pytest.fixture
def add_sibling(db: Database, field_cipher: AesGcmFieldCipher) -> AddSibling:
    """``await add_sibling(family)`` → a second child of the same parent, bound to the family's device.

    ``device_id`` binds it to another device of the same parent instead.
    """

    async def _add(family: Family, device_id: uuid.UUID | None = None) -> uuid.UUID:
        cid = uuid.uuid4()
        async with db.sessions() as session, session.begin():
            name_enc = field_cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, cid, "sib")
            year_enc = field_cipher.encrypt(EncryptedColumn.CHILD_BIRTH_YEAR, cid, "2018")
            session.add(Child(id=cid, parent_id=family.parent_id, display_name_enc=name_enc, birth_year_enc=year_enc))
            await session.flush()
            session.add(DeviceProfile(device_id=device_id or family.device_id, child_id=cid, pc_number=1))
        return cid

    return _add


POLICY_ISSUED = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)
AddPolicy = Callable[..., Awaitable[None]]


@pytest.fixture
def add_policy(db: Database) -> AddPolicy:
    """``await add_policy(child_id, version)`` → one ``policy`` row, until T-020 publishes real ones.

    ``body``, ``signature`` and ``kid`` default to placeholders: enough for version lookups.
    """

    async def _add(
        child_id: uuid.UUID,
        version: int,
        body: dict[str, Any] | None = None,
        signature: bytes | None = None,
        kid: str = "srv-2026-12",
    ) -> None:
        async with db.sessions() as session, session.begin():
            session.add(
                Policy(
                    child_id=child_id,
                    version=version,
                    body=body if body is not None else {"version": version},
                    signature=signature if signature is not None else bytes([version % 256]) * 64,
                    kid=kid,
                    issued_at=POLICY_ISSUED,
                    expires_at=POLICY_ISSUED + timedelta(days=7),
                    created_by=uuid.uuid4(),
                )
            )

    return _add


AddHistory = Callable[..., Awaitable[None]]


@pytest.fixture
def add_history(db: Database) -> AddHistory:
    """``await add_history(family, at=...)`` → ``events`` usage events, one rollup row and one request (T-046).

    ``child_id``/``device_id`` default to the family's; each call uses a new subject, so calls never collide.
    """

    async def _add(
        family: Family,
        *,
        at: datetime,
        events: int = 1,
        child_id: uuid.UUID | None = None,
        device_id: uuid.UUID | None = None,
    ) -> None:
        cid, did = child_id or family.child_id, device_id or family.device_id
        subject = f"a{uuid.uuid4().hex[:8]}.exe"
        async with db.sessions() as session, session.begin():
            for _ in range(events):
                session.add(
                    UsageEvent(
                        eid=uuid.uuid4(),
                        ts=at,
                        device_id=did,
                        child_id=cid,
                        type="app_stop",
                        subject=subject,
                        duration_sec=60,
                        policy_id=uuid.uuid4(),
                    )
                )
            session.add(
                DailyRollup(child_id=cid, day=at.date(), type="app_stop", subject=subject, total_sec=60, count=1)
            )
            session.add(
                ChildRequest(eid=uuid.uuid4(), child_id=cid, device_id=did, kind="more_time", minutes=15, created_at=at)
            )

    return _add
