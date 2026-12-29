"""``BindProfile``: a paired PC trades a pairing code for one more child (F4.1, F4.5; spec T-110).

Owner: SV-Server · Task: T-110
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_core.protocol.messages import ProfileBindRequest
from ogk_server.application.enroll import (
    CONSENT_VERSION,
    EnrollCodeExpired,
    EnrollCodeNotFound,
    EnrollCodeUsed,
    IssueEnrollCode,
)
from ogk_server.application.heartbeat import DeviceNotActive
from ogk_server.application.ports import Actor, DeviceRecord, NotFound
from ogk_server.application.profiles import BindProfile, BindResult, DeviceIdle, ProfileLimitReached
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Child, DeviceProfile, DeviceRemoval, EnrollCode
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select

if TYPE_CHECKING:
    from conftest import AddSibling, Family, Seed
    from ogk_server.infra.clock import FixedClock

IP = "203.0.113.7"
ISSUED_ONLY = ["device.enroll_code_issued"]  # issuing a code is audited; a refused bind adds nothing

Issue = Callable[..., Awaitable[str]]
Bind = Callable[..., Awaitable[BindResult]]


@pytest.fixture
async def family(seed: Seed) -> Family:
    return await seed()


@pytest.fixture
async def minh(db: Database, family: Family, add_sibling: AddSibling) -> uuid.UUID:
    """A second child of the family, not bound to the PC yet."""
    child = await add_sibling(family)
    await _drop_binding(db, family.device_id, child)
    return child


@pytest.fixture
def issue(db: Database, clock: FixedClock) -> Issue:
    async def _issue(family: Family, child_id: uuid.UUID) -> str:
        use_case = IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)
        return (
            await use_case(Actor.parent(family.parent_id), child_id, CONSENT_VERSION, None, child_consent=True)
        ).code

    return _issue


@pytest.fixture
def bind(db: Database, clock: FixedClock) -> Bind:
    """``await bind(family, code)``: a fresh use case per call, as each HTTP request gets."""

    async def _bind(family: Family, code: str, device_id: uuid.UUID | None = None) -> BindResult:
        device = DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")
        use_case = BindProfile(SqlUnitOfWork(db.sessions, clock), clock)
        return await use_case(device, device_id or family.device_id, ProfileBindRequest(code=code), IP)

    return _bind


async def _drop_binding(db: Database, device_id: uuid.UUID, child_id: uuid.UUID) -> None:
    async with db.sessions() as session, session.begin():
        row = await session.get(DeviceProfile, (device_id, child_id))
        await session.delete(row)


async def _bound(db: Database, device_id: uuid.UUID) -> set[uuid.UUID]:
    async with db.sessions() as session:
        stmt = select(DeviceProfile.child_id).where(DeviceProfile.device_id == device_id)
        return set((await session.scalars(stmt)).all())


async def _unused_codes(db: Database) -> int:
    async with db.sessions() as session:
        return len((await session.scalars(select(EnrollCode).where(EnrollCode.used_at.is_(None)))).all())


async def _audit(db: Database) -> list[AuditLog]:
    async with db.sessions() as session:
        return list((await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all())


async def test_f4_1_bind_second_child(db: Database, family: Family, minh: uuid.UUID, issue: Issue, bind: Bind) -> None:
    assert await bind(family, await issue(family, minh)) == BindResult(minh, created=True)
    assert await _bound(db, family.device_id) == {family.child_id, minh}
    assert await _unused_codes(db) == 0


async def test_f4_1_bind_is_audited(db: Database, family: Family, minh: uuid.UUID, issue: Issue, bind: Bind) -> None:
    """NT4 and Decree 356/2025 Art. 6(2): whose consent, from which IP, which child on which PC; never the code."""
    code = await issue(family, minh)
    await bind(family, code)
    issued, consent, bound = await _audit(db)
    assert (issued.action, consent.action, bound.action) == (
        "device.enroll_code_issued", "consent_recorded", "device.profile_bound",
    )  # fmt: skip
    for row in (consent, bound):
        assert (row.actor_role, row.actor_id, row.ip) == ("parent", family.parent_id, IP)
        assert (row.target, row.new_value) == (f"child:{minh}", {"device_id": str(family.device_id)})
    assert bound.prev_hash == consent.hash


async def test_f4_1_bind_retry_same_code_is_200(
    db: Database, clock: FixedClock, family: Family, minh: uuid.UUID, issue: Issue, bind: Bind
) -> None:
    """The 201 was lost: the code is the idempotency key, also after it expired, and nothing more is written."""
    code = await issue(family, minh)
    await bind(family, code)
    written = len(await _audit(db))
    clock.advance(timedelta(minutes=11))
    assert await bind(family, code) == BindResult(minh, created=False)
    assert len(await _audit(db)) == written


async def test_f4_1_rebind_bound_child_uses_the_code(db: Database, family: Family, issue: Issue, bind: Bind) -> None:
    """A recreated Windows account needs a fresh code: it is used up and the consent recorded (D3)."""
    assert await bind(family, await issue(family, family.child_id)) == BindResult(family.child_id, created=False)
    assert (await _bound(db, family.device_id), await _unused_codes(db)) == ({family.child_id}, 0)
    assert [r.action for r in await _audit(db)] == [*ISSUED_ONLY, "consent_recorded"]


@pytest.mark.parametrize("state", ["fresh", "used", "expired"])
async def test_f4_5_other_family_code_is_unknown(
    db: Database, clock: FixedClock, family: Family, seed: Seed, issue: Issue, bind: Bind, state: str
) -> None:
    """404 in every state: a used or expired answer would tell a stranger's PC that the code existed."""
    other = await seed()
    code = await issue(other, other.child_id)
    if state == "used":
        await bind(other, code)
    if state == "expired":
        clock.advance(timedelta(minutes=10))
    before = len(await _audit(db)), await _unused_codes(db)
    with pytest.raises(EnrollCodeNotFound):
        await bind(family, code)
    with pytest.raises(EnrollCodeNotFound):
        await bind(family, "ZZZZ-ZZZZ")  # never issued: the same answer
    assert (len(await _audit(db)), await _unused_codes(db)) == before
    assert await _bound(db, family.device_id) == {family.child_id}


async def test_f4_5_bind_used_and_expired_code(
    db: Database, clock: FixedClock, family: Family, minh: uuid.UUID, issue: Issue, bind: Bind
) -> None:
    used = await issue(family, minh)
    await bind(family, used)
    await _drop_binding(db, family.device_id, minh)  # unbound since: the old code opens nothing again
    with pytest.raises(EnrollCodeUsed):
        await bind(family, used)
    late = await issue(family, minh)
    clock.advance(timedelta(minutes=10))
    with pytest.raises(EnrollCodeExpired):
        await bind(family, late)
    assert await _bound(db, family.device_id) == {family.child_id}


async def test_profile_cap_refused(
    db: Database, family: Family, minh: uuid.UUID, add_sibling: AddSibling, issue: Issue, bind: Bind
) -> None:
    """A fourth child is refused and the code stays usable: the parent can unbind one and try again (D9)."""
    second = await add_sibling(family)
    await add_sibling(family)
    code = await issue(family, minh)
    with pytest.raises(ProfileLimitReached):
        await bind(family, code)
    assert await _unused_codes(db) == 1
    assert (await bind(family, await issue(family, second))).created is False  # a full PC still re-maps its own
    await _drop_binding(db, family.device_id, second)
    assert (await bind(family, code)).created is True


async def test_profile_bind_concurrent_cap(
    db: Database, family: Family, minh: uuid.UUID, add_sibling: AddSibling, issue: Issue, bind: Bind
) -> None:
    await add_sibling(family)
    lan = await add_sibling(family)
    await _drop_binding(db, family.device_id, lan)  # two bound, two waiting for the last place
    codes = [await issue(family, minh), await issue(family, lan)]
    results = await asyncio.gather(*(bind(family, c) for c in codes), return_exceptions=True)
    assert sorted(type(r).__name__ for r in results) == ["BindResult", "ProfileLimitReached"]
    assert (len(await _bound(db, family.device_id)), await _unused_codes(db)) == (3, 1)


async def test_f4_5_one_code_sent_twice_at_once_binds_once(
    db: Database, family: Family, minh: uuid.UUID, issue: Issue, bind: Bind
) -> None:
    code = await issue(family, minh)
    results = await asyncio.gather(bind(family, code), bind(family, code))
    assert sorted(r.created for r in results) == [False, True]
    assert [r.action for r in await _audit(db)].count("device.profile_bound") == 1


async def test_f4_1_idle_device_cannot_bind(db: Database, family: Family, issue: Issue, bind: Bind) -> None:
    await _drop_binding(db, family.device_id, family.child_id)
    code = await issue(family, family.child_id)
    with pytest.raises(DeviceIdle):
        await bind(family, code)
    assert (await _bound(db, family.device_id), await _unused_codes(db)) == (set(), 1)


async def test_rebind_clears_pending_removal(
    db: Database, clock: FixedClock, family: Family, minh: uuid.UUID, issue: Issue, bind: Bind
) -> None:
    """Minh was unbound and is paired again before the PC cleaned up: no late ``deprovision`` wipes Minh."""
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        await uow.removals.upsert(family.device_id, minh, clock.wall())
        await uow.commit()
    await bind(family, await issue(family, minh))
    async with db.sessions() as session:
        assert (await session.scalars(select(DeviceRemoval))).all() == []


async def test_f4_1_bind_path_must_be_the_token_device(
    db: Database, family: Family, minh: uuid.UUID, seed: Seed, issue: Issue, bind: Bind
) -> None:
    code = await issue(family, minh)
    for device_id in ((await seed()).device_id, uuid.uuid4()):
        with pytest.raises(NotFound):
            await bind(family, code, device_id=device_id)
    assert await _unused_codes(db) == 1


async def test_f4_1_bind_revoked_device_is_401(
    db: Database, clock: FixedClock, family: Family, minh: uuid.UUID, issue: Issue, bind: Bind
) -> None:
    """Revoked after authentication: the status is read again under the lock."""
    code = await issue(family, minh)
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        await uow.devices.revoke(family.device_id, Actor.system())
        await uow.commit()
    with pytest.raises(DeviceNotActive):
        await bind(family, code)
    assert await _unused_codes(db) == 1


async def test_f4_5_bind_rolls_back_whole(
    db: Database, family: Family, minh: uuid.UUID, issue: Issue, bind: Bind, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last write fails: no binding, no consent row, and the code can be used again."""
    code = await issue(family, minh)

    async def broken(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr("ogk_server.infra.audit.SqlAuditRepo.append", broken)
        with pytest.raises(RuntimeError):
            await bind(family, code)
    assert (await _bound(db, family.device_id), await _unused_codes(db)) == ({family.child_id}, 1)
    assert [r.action for r in await _audit(db)] == ISSUED_ONLY
    assert (await bind(family, code)).created is True


async def test_f4_1_bind_leaves_other_pcs_alone(
    db: Database, family: Family, minh: uuid.UUID, seed: Seed, issue: Issue, bind: Bind
) -> None:
    other = await seed()
    await bind(family, await issue(family, minh))
    assert await _bound(db, other.device_id) == {other.child_id}
    async with db.sessions() as session:
        assert len((await session.scalars(select(Child).where(Child.parent_id == family.parent_id))).all()) == 2
