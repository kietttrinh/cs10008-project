"""``SqlPurgeRepo``: the ``history_purge`` rows that drive ``purge`` and close the ingest gate (T-046).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from ogk_server.application.ports import PurgeRecord
from ogk_server.infra.db import Database
from ogk_server.infra.models import Child, Device
from ogk_server.infra.purge_repos import SqlPurgeRepo
from sqlalchemy import delete

if TYPE_CHECKING:
    from conftest import AddSibling, Seed

T0 = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)


async def _open(db: Database, device_id: uuid.UUID) -> list[PurgeRecord]:
    async with db.sessions() as session:
        return await SqlPurgeRepo(session).open_for_device(device_id)


async def _gate(db: Database, device_id: uuid.UUID) -> set[uuid.UUID]:
    async with db.sessions() as session:
        return await SqlPurgeRepo(session).open_children(device_id)


async def _upsert(db: Database, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> None:
    async with db.sessions() as session, session.begin():
        await SqlPurgeRepo(session).upsert(device_id, child_id, now)


async def _mint(
    db: Database, device_id: uuid.UUID, child_id: uuid.UUID, old: uuid.UUID | None, now: datetime
) -> uuid.UUID | None:
    new = uuid.uuid4()
    async with db.sessions() as session, session.begin():
        return new if await SqlPurgeRepo(session).mint(device_id, child_id, old, new, now) else None


async def test_f3_4_purge_upsert_reopens_with_a_new_request(db: Database, seed: Seed) -> None:
    family = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    await _mint(db, family.device_id, family.child_id, None, T0)
    later = T0 + timedelta(hours=2)
    await _upsert(db, family.device_id, family.child_id, later)  # the parent pressed the button again
    assert await _open(db, family.device_id) == [
        PurgeRecord(family.device_id, family.child_id, later, None, None, None)
    ]


async def test_f3_4_purge_mint_is_conditional(db: Database, seed: Seed) -> None:
    family = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    first = await _mint(db, family.device_id, family.child_id, None, T0)
    assert first is not None
    assert await _mint(db, family.device_id, family.child_id, None, T0) is None  # a racing heartbeat loses
    second = await _mint(db, family.device_id, family.child_id, first, T0 + timedelta(minutes=6))
    (row,) = await _open(db, family.device_id)
    assert (row.last_cmd_id, row.last_issued_at, row.rejected_at) == (second, T0 + timedelta(minutes=6), None)


async def test_f3_4_purge_open_children_is_per_device(db: Database, seed: Seed, add_sibling: AddSibling) -> None:
    family = await seed()
    sibling = await add_sibling(family)
    other = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    assert await _gate(db, family.device_id) == {family.child_id}  # the sibling is not gated
    assert await _gate(db, other.device_id) == set()
    assert sibling not in await _gate(db, family.device_id)


async def test_f3_4_purge_close_done_deletes_the_row(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    cmd = await _mint(db, family.device_id, family.child_id, None, T0)
    assert cmd is not None
    async with db.sessions() as session, session.begin():
        repo = SqlPurgeRepo(session)
        assert await repo.close(other.device_id, cmd, "done", "", T0) is None  # another device
        assert await repo.close(family.device_id, uuid.uuid4(), "done", "", T0) is None  # an older command
        closed = await repo.close(family.device_id, cmd, "done", "", T0)
        assert closed is not None and closed.child_id == family.child_id
        assert await repo.close(family.device_id, cmd, "done", "", T0) is None  # already gone
    assert await _gate(db, family.device_id) == set()


async def test_f3_4_purge_close_rejected_keeps_the_row_and_waits(db: Database, seed: Seed) -> None:
    family = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    cmd = await _mint(db, family.device_id, family.child_id, None, T0)
    assert cmd is not None
    async with db.sessions() as session, session.begin():
        assert await SqlPurgeRepo(session).close(family.device_id, cmd, "rejected", "execution_failed", T0)
    (row,) = await _open(db, family.device_id)
    assert (row.last_cmd_id, row.rejected_at) == (None, T0)
    cmd = await _mint(db, family.device_id, family.child_id, None, T0 + timedelta(hours=1))
    async with db.sessions() as session, session.begin():
        assert await SqlPurgeRepo(session).close(family.device_id, cmd, "rejected", "expired", T0)  # type: ignore[arg-type]
    (row,) = await _open(db, family.device_id)
    assert (row.last_cmd_id, row.rejected_at) == (None, None)  # expired: mint again at once
    assert await _gate(db, family.device_id) == {family.child_id}


async def test_f3_4_purge_clear_wait_and_delete(db: Database, seed: Seed) -> None:
    family = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    cmd = await _mint(db, family.device_id, family.child_id, None, T0)
    async with db.sessions() as session, session.begin():
        await SqlPurgeRepo(session).close(family.device_id, cmd, "rejected", "execution_failed", T0)  # type: ignore[arg-type]
        await SqlPurgeRepo(session).clear_wait(family.device_id)
    assert (await _open(db, family.device_id))[0].rejected_at is None
    async with db.sessions() as session, session.begin():
        assert await SqlPurgeRepo(session).delete(family.device_id, family.child_id) is True
        assert await SqlPurgeRepo(session).delete(family.device_id, family.child_id) is False
    assert await _open(db, family.device_id) == []


async def test_f3_4_purge_row_dies_with_device_or_child(db: Database, seed: Seed) -> None:
    first, second = await seed(), await seed()
    await _upsert(db, first.device_id, first.child_id, T0)
    await _upsert(db, second.device_id, second.child_id, T0)
    async with db.sessions() as session, session.begin():
        await session.execute(delete(Device).where(Device.id == first.device_id))
        await session.execute(delete(Child).where(Child.id == second.child_id))
    assert await _open(db, first.device_id) == []
    assert await _open(db, second.device_id) == []
