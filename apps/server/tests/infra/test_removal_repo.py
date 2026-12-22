"""``SqlRemovalRepo``: the ``device_removal`` rows that drive ``deprovision`` (T-094, T-084 §3.10).

Owner: SV-Server · Task: T-094
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from ogk_server.application.ports import RemovalRecord
from ogk_server.infra.db import Database
from ogk_server.infra.repositories import SqlRemovalRepo

if TYPE_CHECKING:
    from conftest import Seed

T0 = datetime(2026, 12, 22, 9, 0, tzinfo=UTC)


async def _open(db: Database, device_id: uuid.UUID) -> list[RemovalRecord]:
    async with db.sessions() as session:
        return await SqlRemovalRepo(session).open_for_device(device_id)


async def _upsert(db: Database, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> None:
    async with db.sessions() as session, session.begin():
        await SqlRemovalRepo(session).upsert(device_id, child_id, now)


async def _mint(
    db: Database, device_id: uuid.UUID, child_id: uuid.UUID, old: uuid.UUID | None, now: datetime
) -> uuid.UUID | None:
    new = uuid.uuid4()
    async with db.sessions() as session, session.begin():
        return new if await SqlRemovalRepo(session).mint(device_id, child_id, old, new, now) else None


async def test_f4_1_upsert_resets_a_closed_row(db: Database, seed: Seed) -> None:
    family = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    cmd = await _mint(db, family.device_id, family.child_id, None, T0)
    async with db.sessions() as session, session.begin():
        assert await SqlRemovalRepo(session).close(family.device_id, cmd, "done", "", T0) is not None  # type: ignore[arg-type]
    assert await _open(db, family.device_id) == []
    later = T0 + timedelta(days=1)
    await _upsert(db, family.device_id, family.child_id, later)  # unbound again after a new bind
    assert await _open(db, family.device_id) == [
        RemovalRecord(family.device_id, family.child_id, later, None, None, None, None)
    ]


async def test_f4_1_mint_is_conditional_on_the_last_command(db: Database, seed: Seed) -> None:
    """Two heartbeats racing mint once: the second one's expected ``last_cmd_id`` is stale."""
    family = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    first = await _mint(db, family.device_id, family.child_id, None, T0)
    assert first is not None
    assert await _mint(db, family.device_id, family.child_id, None, T0) is None
    second = await _mint(db, family.device_id, family.child_id, first, T0 + timedelta(minutes=6))
    (row,) = await _open(db, family.device_id)
    assert (row.last_cmd_id, row.last_issued_at) == (second, T0 + timedelta(minutes=6))


async def test_f4_1_close_matches_device_and_last_command(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    cmd = await _mint(db, family.device_id, family.child_id, None, T0)
    assert cmd is not None
    async with db.sessions() as session, session.begin():
        repo = SqlRemovalRepo(session)
        assert await repo.close(other.device_id, cmd, "done", "", T0) is None  # another device
        assert await repo.close(family.device_id, uuid.uuid4(), "done", "", T0) is None  # an older command
        closed = await repo.close(family.device_id, cmd, "done", "", T0)
        assert closed is not None and closed.done_at == T0
        assert await repo.close(family.device_id, cmd, "done", "", T0) is None  # already done
        assert await repo.open_count(family.device_id) == 0


async def test_f4_1_rejected_sets_a_wait_but_expired_clears_the_command(db: Database, seed: Seed) -> None:
    family = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    cmd = await _mint(db, family.device_id, family.child_id, None, T0)
    async with db.sessions() as session, session.begin():
        await SqlRemovalRepo(session).close(family.device_id, cmd, "rejected", "unknown_kind", T0)  # type: ignore[arg-type]
    (row,) = await _open(db, family.device_id)
    assert (row.last_cmd_id, row.last_issued_at, row.rejected_at) == (None, None, T0)  # never re-sent, waits
    async with db.sessions() as session, session.begin():
        await SqlRemovalRepo(session).clear_wait(family.device_id)  # agent upgraded
    (row,) = await _open(db, family.device_id)
    assert row.rejected_at is None
    cmd = await _mint(db, family.device_id, family.child_id, None, T0)
    async with db.sessions() as session, session.begin():
        await SqlRemovalRepo(session).close(family.device_id, cmd, "rejected", "expired", T0)  # type: ignore[arg-type]
    (row,) = await _open(db, family.device_id)
    assert (row.last_cmd_id, row.last_issued_at, row.rejected_at) == (None, None, None)


async def test_f4_1_delete_pending_keeps_done_rows(db: Database, seed: Seed) -> None:
    family = await seed()
    await _upsert(db, family.device_id, family.child_id, T0)
    async with db.sessions() as session, session.begin():
        repo = SqlRemovalRepo(session)
        assert await repo.delete_pending(family.device_id, family.child_id) is True
        assert await repo.delete_pending(family.device_id, family.child_id) is False
    assert await _open(db, family.device_id) == []
