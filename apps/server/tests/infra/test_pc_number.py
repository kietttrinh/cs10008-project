"""``device_profile.pc_number``: "An's PC 1", fixed while bound, smallest free one reused (T-095 D3).

Owner: SV-Server · Task: T-095
"""

from __future__ import annotations

import secrets
import uuid
from typing import TYPE_CHECKING

from ogk_server.application.ports import Actor
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import DeviceProfile
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select

if TYPE_CHECKING:
    from conftest import AddSibling, Family, Seed


async def _pair(
    db: Database, clock: FixedClock, family: Family, child_id: uuid.UUID, fingerprint: str = ""
) -> uuid.UUID:
    """What ``/enroll`` does: revoke this machine's old device, then add the new one."""
    fingerprint = fingerprint or secrets.token_hex(32)
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        await uow.devices.revoke_active_by_fingerprint(fingerprint)
        device = await uow.devices.add(family.parent_id, child_id, fingerprint, b"k" * 32)
        await uow.commit()
    return device.id


async def _numbers(db: Database, child_id: uuid.UUID) -> dict[uuid.UUID, int]:
    stmt = select(DeviceProfile.device_id, DeviceProfile.pc_number).where(DeviceProfile.child_id == child_id)
    async with db.sessions() as session:
        return {row.device_id: row.pc_number for row in await session.execute(stmt)}


async def _unbind(db: Database, clock: FixedClock, family: Family, device_id: uuid.UUID) -> None:
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        assert await uow.profiles.unbind(device_id, family.child_id, Actor.parent(family.parent_id))
        await uow.commit()


async def test_f4_1_pc_numbers_start_at_one(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    await _unbind(db, clock, family, family.device_id)
    first, second = await _pair(db, clock, family, family.child_id), await _pair(db, clock, family, family.child_id)
    assert await _numbers(db, family.child_id) == {first: 1, second: 2}


async def test_f4_1_freed_number_is_reused(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()  # PC 1
    second, third = await _pair(db, clock, family, family.child_id), await _pair(db, clock, family, family.child_id)
    await _unbind(db, clock, family, second)
    assert await _numbers(db, family.child_id) == {family.device_id: 1, third: 3}  # nobody is renumbered
    new = await _pair(db, clock, family, family.child_id)
    assert (await _numbers(db, family.child_id))[new] == 2


async def test_f4_1_numbers_are_per_child(db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling) -> None:
    """A PC added with ``bind`` (T-110) takes the sibling's next number, whatever the first child calls it."""
    family = await seed()
    sibling = await add_sibling(family)  # on the same PC: also "PC 1"
    second = await _pair(db, clock, family, family.child_id)
    third = await _pair(db, clock, family, family.child_id)
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        assert await uow.profiles.bind(third, sibling, clock.wall())
        await uow.commit()
    assert await _numbers(db, family.child_id) == {family.device_id: 1, second: 2, third: 3}
    assert await _numbers(db, sibling) == {family.device_id: 1, third: 2}


async def test_f4_1_revoked_pc_frees_its_number(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    machine = secrets.token_hex(32)
    old = await _pair(db, clock, family, family.child_id, machine)
    third = await _pair(db, clock, family, family.child_id)
    again = await _pair(db, clock, family, family.child_id, machine)  # reinstalled: same machine, new device
    assert await _numbers(db, family.child_id) == {family.device_id: 1, third: 3, again: 2}
    assert old != again
