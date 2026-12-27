"""SqlAuditRepo.notices_for_child: the three notices a PC may show its child (NT5, T-108 AC3-AC6).

Owner: SV-Server · Task: T-108
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.heartbeat import CLOCK_TAMPER_AUDIT
from ogk_server.application.ingest_events import EVENT_QUOTA_AUDIT
from ogk_server.application.ports import Actor, ChildNoticeRow, NotFound
from ogk_server.application.profiles import PROFILE_UNBOUND
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import Device, DeviceProfile
from sqlalchemy import update

if TYPE_CHECKING:
    from conftest import AddSibling, Family, Seed

START = datetime(2026, 12, 26, 9, 0, 0, tzinfo=UTC)


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(START)


async def _bound_at(db: Database, device_id: uuid.UUID, child_id: uuid.UUID, at: datetime) -> None:
    """The seeders stamp a binding with the real time; the audit rows of these tests use ``clock``."""
    async with db.sessions() as session, session.begin():
        pair = (DeviceProfile.device_id == device_id, DeviceProfile.child_id == child_id)
        await session.execute(update(DeviceProfile).where(*pair).values(created_at=at))


@pytest.fixture
async def family(db: Database, seed: Seed) -> Family:
    fam = await seed()
    await _bound_at(db, fam.device_id, fam.child_id, START)
    return fam


async def _append(db: Database, clock: FixedClock, target: str, action: str) -> datetime:
    """One system row at the current time, then one second passes."""
    at = clock.wall()
    async with db.sessions() as session, session.begin():
        await SqlAuditRepo(session, clock).append(Actor.system(), None, action, target, None, {"n": 1})
    clock.advance(timedelta(seconds=1))
    return at


async def _notices(
    db: Database, clock: FixedClock, device_id: uuid.UUID, child_id: uuid.UUID, limit: int = 50
) -> list[tuple[datetime, str]]:
    async with db.sessions() as session:
        repo = SqlAuditRepo(session, clock)
        rows = await repo.notices_for_child(Actor.child_view(child_id), device_id, child_id, limit)
    return [(row.ts, row.action_code) for row in rows]


async def _second_pc(db: Database, family: Family) -> uuid.UUID:
    """Another PC of the family, bound to the same child since ``START``."""
    async with db.sessions() as session, session.begin():
        pc = Device(parent_id=family.parent_id, fingerprint_hash=uuid.uuid4().hex * 2, agent_pubkey=b"k" * 32)
        session.add(pc)
        await session.flush()
        session.add(DeviceProfile(device_id=pc.id, child_id=family.child_id, pc_number=2, created_at=START))
        return pc.id


async def test_nt5_notices_are_the_three_codes_newest_first(db: Database, clock: FixedClock, family: Family) -> None:
    pc, child = f"device:{family.device_id}", f"child:{family.child_id}"
    t1 = await _append(db, clock, pc, CLOCK_TAMPER_AUDIT)
    t2 = await _append(db, clock, child, PROFILE_UNBOUND)
    for target, action in ((pc, "device.enrolled"), (child, "policy.quota_updated"), (child, "command.issued")):
        await _append(db, clock, target, action)
    t3 = await _append(db, clock, pc, EVENT_QUOTA_AUDIT)
    assert await _notices(db, clock, family.device_id, family.child_id) == [
        (t3, EVENT_QUOTA_AUDIT),
        (t2, PROFILE_UNBOUND),
        (t1, CLOCK_TAMPER_AUDIT),
    ]


def test_nt5_notice_row_holds_a_time_and_a_code_only() -> None:
    assert list(ChildNoticeRow.__dataclass_fields__) == ["ts", "action_code"]


async def test_nt5_notices_are_filtered_before_the_limit(db: Database, clock: FixedClock, family: Family) -> None:
    at = await _append(db, clock, f"device:{family.device_id}", CLOCK_TAMPER_AUDIT)
    for _ in range(60):
        await _append(db, clock, f"child:{family.child_id}", "policy.quota_updated")
    assert await _notices(db, clock, family.device_id, family.child_id) == [(at, CLOCK_TAMPER_AUDIT)]


async def test_nt5_notices_limit_spans_both_targets(db: Database, clock: FixedClock, family: Family) -> None:
    for _ in range(3):
        await _append(db, clock, f"device:{family.device_id}", CLOCK_TAMPER_AUDIT)
        await _append(db, clock, f"child:{family.child_id}", PROFILE_UNBOUND)
    found = await _notices(db, clock, family.device_id, family.child_id, limit=3)
    assert [code for _, code in found] == [PROFILE_UNBOUND, CLOCK_TAMPER_AUDIT, PROFILE_UNBOUND]


async def test_nt5_notices_order_follows_the_log_not_the_clock(db: Database, clock: FixedClock, family: Family) -> None:
    clock.advance(timedelta(hours=1))
    late = await _append(db, clock, f"device:{family.device_id}", CLOCK_TAMPER_AUDIT)
    set_back = FixedClock(START + timedelta(minutes=30))
    early = await _append(db, set_back, f"child:{family.child_id}", PROFILE_UNBOUND)
    assert [ts for ts, _ in await _notices(db, clock, family.device_id, family.child_id)] == [early, late]


async def test_nt5_notices_never_cover_another_pc(
    db: Database, clock: FixedClock, family: Family, seed: Seed, add_sibling: AddSibling
) -> None:
    """Not even a PC bound to the same child or to a sibling."""
    second = await _second_pc(db, family)
    await add_sibling(family, second)
    stranger = await seed()
    for pc in (second, stranger.device_id):
        await _append(db, clock, f"device:{pc}", CLOCK_TAMPER_AUDIT)
        await _append(db, clock, f"device:{pc}", EVENT_QUOTA_AUDIT)
    assert await _notices(db, clock, family.device_id, family.child_id) == []


async def test_nt5_notices_of_the_pc_start_at_the_binding(db: Database, clock: FixedClock, family: Family) -> None:
    """A child added later does not inherit the earlier users' warnings; the exact moment counts."""
    pc = f"device:{family.device_id}"
    await _append(db, clock, pc, CLOCK_TAMPER_AUDIT)
    await _append(db, clock, pc, EVENT_QUOTA_AUDIT)
    await _bound_at(db, family.device_id, family.child_id, clock.wall())
    at = await _append(db, clock, pc, CLOCK_TAMPER_AUDIT)
    assert await _notices(db, clock, family.device_id, family.child_id) == [(at, CLOCK_TAMPER_AUDIT)]


async def test_nt5_unbinding_is_shown_on_the_other_pc_to_that_child_only(
    db: Database, clock: FixedClock, family: Family, add_sibling: AddSibling
) -> None:
    second = await _second_pc(db, family)
    sibling = await add_sibling(family, second)
    at = await _append(db, clock, f"child:{family.child_id}", PROFILE_UNBOUND)
    assert await _notices(db, clock, second, family.child_id) == [(at, PROFILE_UNBOUND)]
    assert await _notices(db, clock, second, sibling) == []


async def test_nt5_notices_of_an_unbound_child_or_revoked_pc_are_not_found(
    db: Database, clock: FixedClock, family: Family, seed: Seed
) -> None:
    other = await seed()
    for child in (other.child_id, uuid.uuid4()):
        with pytest.raises(NotFound):
            await _notices(db, clock, family.device_id, child)
    async with db.sessions() as session, session.begin():
        await session.execute(update(Device).where(Device.id == family.device_id).values(status="revoked"))
    with pytest.raises(NotFound):
        await _notices(db, clock, family.device_id, family.child_id)


async def test_nt5_only_the_child_view_of_that_child_reads_notices(
    db: Database, clock: FixedClock, family: Family, add_sibling: AddSibling
) -> None:
    sibling = await add_sibling(family)
    async with db.sessions() as session:
        repo = SqlAuditRepo(session, clock)
        for actor in (Actor.parent(family.parent_id), Actor.system(), Actor.child_view(sibling)):
            with pytest.raises(NotFound):
                await repo.notices_for_child(actor, family.device_id, family.child_id, 50)


@pytest.mark.parametrize("limit", [0, 51])
async def test_nt5_notices_limit_is_bounded(db: Database, clock: FixedClock, family: Family, limit: int) -> None:
    with pytest.raises(ValueError, match="limit"):
        await _notices(db, clock, family.device_id, family.child_id, limit)
