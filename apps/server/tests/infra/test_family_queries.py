"""The two family-wide reads of the "Child profiles" page (spec T-095 §3.3).

Owner: SV-Server · Task: T-095, T-123
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, FamilyBinding, NotFound
from ogk_server.infra.db import Database
from ogk_server.infra.models import Device, DeviceRemoval
from ogk_server.infra.repositories import SqlDeviceRepo, SqlProfileRepo, SqlRemovalRepo
from sqlalchemy import update

if TYPE_CHECKING:
    from conftest import AddSibling, Seed

T0 = datetime(2026, 12, 26, 9, 0, tzinfo=UTC)


async def test_f4_1_family_bindings_own_active_pcs_only(db: Database, seed: Seed, add_sibling: AddSibling) -> None:
    mine, _other = await seed(), await seed()
    sibling = await add_sibling(mine)
    async with db.sessions() as session, session.begin():
        await session.execute(
            update(Device).where(Device.id == mine.device_id).values(last_seen=T0, last_flags=["clock_tamper"])
        )
        extra = await SqlDeviceRepo(session).add(mine.parent_id, mine.child_id, "e" * 64, b"k" * 32)
        gone = await SqlDeviceRepo(session).add(mine.parent_id, mine.child_id, "d" * 64, b"k" * 32)
        assert await SqlDeviceRepo(session).revoke(gone.id, Actor.system())
    async with db.sessions() as session:
        rows = await SqlProfileRepo(session).list_of_family(Actor.parent(mine.parent_id))
    assert [r for r in rows if r.child_id == mine.child_id] == [
        FamilyBinding(mine.device_id, mine.child_id, 1, T0, ("clock_tamper",)),
        FamilyBinding(extra.id, mine.child_id, 2, None),
    ]
    assert [r for r in rows if r.child_id != mine.child_id] == [
        FamilyBinding(mine.device_id, sibling, 1, T0, ("clock_tamper",))
    ]


async def test_f4_1_family_removals_open_on_own_active_pcs(db: Database, seed: Seed, add_sibling: AddSibling) -> None:
    mine, other = await seed(), await seed()
    sibling = await add_sibling(mine)
    async with db.sessions() as session, session.begin():
        repo = SqlRemovalRepo(session)
        await repo.upsert(mine.device_id, sibling, T0 + timedelta(hours=1))
        await repo.upsert(mine.device_id, mine.child_id, T0)
        await repo.upsert(other.device_id, other.child_id, T0)
    parent = Actor.parent(mine.parent_id)
    async with db.sessions() as session:
        rows = await SqlRemovalRepo(session).open_of_family(parent)
    assert [(r.child_id, r.created_at) for r in rows] == [(mine.child_id, T0), (sibling, T0 + timedelta(hours=1))]
    async with db.sessions() as session, session.begin():
        await session.execute(update(DeviceRemoval).where(DeviceRemoval.child_id == sibling).values(done_at=T0))
        await session.execute(update(Device).where(Device.id == mine.device_id).values(status="revoked"))
    async with db.sessions() as session:
        assert await SqlRemovalRepo(session).open_of_family(parent) == []


async def test_f5_family_queries_refuse_other_roles(db: Database, seed: Seed) -> None:
    family = await seed()
    async with db.sessions() as session:
        for actor in (Actor.system(), Actor.child_view(family.child_id)):
            with pytest.raises(NotFound):
                await SqlProfileRepo(session).list_of_family(actor)
            with pytest.raises(NotFound):
                await SqlRemovalRepo(session).open_of_family(actor)
