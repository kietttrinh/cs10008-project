"""GetChildNotices: which child a PC may ask about (NT5, T-108 AC7, AC8).

Owner: SV-Server · Task: T-108
"""

from __future__ import annotations

import asyncio
import uuid
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.child_notices import ChildNotBound, GetChildNotices
from ogk_server.application.policy_sync import ChildIdRequired
from ogk_server.application.ports import Actor, DeviceRecord
from ogk_server.application.profiles import PROFILE_UNBOUND
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import DeviceProfile
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import delete

if TYPE_CHECKING:
    from conftest import AddSibling, Family, HoldWriteLock, Seed


@pytest.fixture
def get_notices(db: Database, clock: FixedClock) -> GetChildNotices:
    return GetChildNotices(SqlUnitOfWork(db.read_sessions, clock, read_only=True))


@pytest.fixture
async def family(seed: Seed) -> Family:
    return await seed()


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


async def _unbound_notice(db: Database, clock: FixedClock, child_id: uuid.UUID) -> None:
    async with db.sessions() as session, session.begin():
        await SqlAuditRepo(session, clock).append(Actor.system(), None, PROFILE_UNBOUND, f"child:{child_id}")


async def test_nt5_notices_of_the_only_child_without_naming_it(
    db: Database, clock: FixedClock, get_notices: GetChildNotices, family: Family
) -> None:
    await _unbound_notice(db, clock, family.child_id)
    unnamed = await get_notices(_device(family), None, 50)
    assert [row.action_code for row in unnamed] == [PROFILE_UNBOUND]
    assert await get_notices(_device(family), family.child_id, 50) == unnamed


async def test_nt5_notices_need_a_child_id_when_several_are_bound(
    db: Database, clock: FixedClock, get_notices: GetChildNotices, family: Family, add_sibling: AddSibling
) -> None:
    sibling = await add_sibling(family)
    await _unbound_notice(db, clock, sibling)
    with pytest.raises(ChildIdRequired):
        await get_notices(_device(family), None, 50)
    assert len(await get_notices(_device(family), sibling, 50)) == 1
    assert await get_notices(_device(family), family.child_id, 50) == ()


async def test_nt5_notices_of_a_child_not_bound_here(
    db: Database, get_notices: GetChildNotices, family: Family, seed: Seed
) -> None:
    """Unknown, another family's, removed: one answer. An idle PC has no child to ask about."""
    other = await seed()
    for child in (uuid.uuid4(), other.child_id):
        with pytest.raises(ChildNotBound):
            await get_notices(_device(family), child, 50)
    async with db.sessions() as session, session.begin():
        await session.execute(delete(DeviceProfile).where(DeviceProfile.device_id == family.device_id))
    for named in (family.child_id, None):
        with pytest.raises(ChildNotBound):
            await get_notices(_device(family), named, 50)


async def test_nt5_notices_never_wait_for_the_write_lock(
    get_notices: GetChildNotices, family: Family, hold_write_lock: HoldWriteLock
) -> None:
    async with hold_write_lock():
        assert await asyncio.wait_for(get_notices(_device(family), None, 50), 2.0) == ()
