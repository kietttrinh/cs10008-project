"""``DeleteChild``: a parent deletes a child's profile for good (F4.1, F3.4, spec T-111).

Owner: SV-Server · Task: T-111
"""

from __future__ import annotations

import base64
import secrets
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import sign, verify
from ogk_core.protocol.messages import CommandBody, SignedEnvelope
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.delete_child import CHILD_DELETED, DeleteChild
from ogk_server.application.history import HISTORY_DELETED
from ogk_server.application.ports import Actor, EncryptedColumn, NotFound
from ogk_server.application.profiles import PROFILE_UNBOUND
from ogk_server.application.removals import RemovalDelivery
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import (
    AuditLog,
    Child,
    ChildRequest,
    Command,
    DailyRollup,
    Device,
    DeviceProfile,
    DeviceRemoval,
    EnrollCode,
    HistoryPurge,
    Policy,
    UsageEvent,
)
from ogk_server.infra.retention_repos import SqlHistoryRepo
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, select

if TYPE_CHECKING:
    from conftest import AddHistory, AddPolicy, AddSibling, Family, Seed

KEY = Ed25519PrivateKey.generate()
KID = "srv-test"
IP = "198.51.100.7"
CHILD_TABLES = (
    DeviceProfile, Policy, UsageEvent, DailyRollup, ChildRequest, Command, EnrollCode, HistoryPurge,
)  # fmt: skip


class _Signer:
    kid = KID

    def sign(self, body: dict[str, object]) -> bytes:
        return base64.b64decode(sign(KEY, body, KID).sig)


class _NoCipher:
    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str:
        raise AssertionError("deprovision has no actor_display")

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        raise AssertionError("deprovision has no actor_display")


SIGNER = CommandSigner(_Signer(), _NoCipher())
Pushed = list[tuple[uuid.UUID, SignedEnvelope]]


@pytest.fixture
async def family(seed: Seed) -> Family:
    return await seed()


@pytest.fixture
def delete_child(db: Database, clock: FixedClock) -> DeleteChild:
    return DeleteChild(SqlUnitOfWork(db.sessions, clock), SIGNER, clock)


async def _count(db: Database, table: type, child_id: uuid.UUID) -> int:
    column = Child.id if table is Child else table.child_id  # type: ignore[attr-defined]
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(table).where(column == child_id)) or 0


async def _audit(db: Database, action: str) -> list[AuditLog]:
    async with db.sessions() as session:
        return list(await session.scalars(select(AuditLog).where(AuditLog.action == action)))


async def _add_pc(db: Database, family: Family, child_id: uuid.UUID, number: int) -> uuid.UUID:
    async with db.sessions() as session, session.begin():
        device = Device(parent_id=family.parent_id, fingerprint_hash=secrets.token_hex(32), agent_pubkey=b"k" * 32)
        session.add(device)
        await session.flush()
        session.add(DeviceProfile(device_id=device.id, child_id=child_id, pc_number=number))
        return device.id


async def _add_rows(db: Database, clock: FixedClock, family: Family, child_id: uuid.UUID) -> None:
    """One command, one unused pairing code and one open purge of the child."""
    now = clock.wall()
    async with db.sessions() as session, session.begin():
        session.add(
            Command(device_id=family.device_id, child_id=child_id, kind="lock", args={}, created_at=now,
                    not_after=now + timedelta(minutes=5))
        )  # fmt: skip
        session.add(
            EnrollCode(code_hash=secrets.token_hex(32), child_id=child_id, created_at=now,
                       expires_at=now + timedelta(minutes=10))
        )  # fmt: skip
        session.add(HistoryPurge(device_id=family.device_id, child_id=child_id, requested_at=now))


async def test_f3_4_delete_child_leaves_no_row(
    delete_child: DeleteChild, db: Database, clock: FixedClock, family: Family,
    add_policy: AddPolicy, add_history: AddHistory,
) -> None:  # fmt: skip
    await add_policy(family.child_id, 1)
    await add_history(family, at=clock.wall(), events=3)
    await _add_rows(db, clock, family, family.child_id)
    assert [await _count(db, table, family.child_id) for table in CHILD_TABLES] == [1, 1, 3, 1, 1, 1, 1, 1]
    assert await delete_child(Actor.parent(family.parent_id), family.child_id, IP) == 1
    assert [await _count(db, table, family.child_id) for table in (Child, *CHILD_TABLES)] == [0] * 9


async def test_f4_1_delete_child_keeps_the_sibling(
    delete_child: DeleteChild, db: Database, clock: FixedClock, family: Family,
    add_sibling: AddSibling, add_policy: AddPolicy, add_history: AddHistory,
) -> None:  # fmt: skip
    sibling = await add_sibling(family)
    await add_policy(sibling, 1)
    await add_history(family, at=clock.wall(), child_id=sibling)
    await _add_rows(db, clock, family, sibling)
    await delete_child(Actor.parent(family.parent_id), family.child_id, IP)
    assert [await _count(db, table, sibling) for table in (Child, *CHILD_TABLES)] == [1] * 9
    assert await _count(db, DeviceRemoval, sibling) == 0


async def test_f4_1_delete_child_deprovisions_every_pc(
    delete_child: DeleteChild, db: Database, clock: FixedClock, family: Family
) -> None:
    second = await _add_pc(db, family, family.child_id, 2)
    pushed: Pushed = []
    count = await delete_child(Actor.parent(family.parent_id), family.child_id, IP, pushed.extend)
    assert count == 2 and {device for device, _ in pushed} == {family.device_id, second}
    for device_id, envelope in pushed:
        body = CommandBody.model_validate(verify({KID: KEY.public_key()}, envelope))
        assert (body.kind, body.device_id, body.child_id) == ("deprovision", str(device_id), str(family.child_id))
        async with SqlUnitOfWork(db.sessions, clock) as uow:  # an offline PC gets the same command later
            (later,) = await RemovalDelivery(SIGNER).for_heartbeat(uow, device_id, clock.wall())
        assert later == envelope


async def test_f4_1_delete_foreign_child_is_404(
    delete_child: DeleteChild, db: Database, clock: FixedClock, family: Family, seed: Seed, add_history: AddHistory
) -> None:
    other = await seed()
    await add_history(other, at=clock.wall())
    parent = Actor.parent(family.parent_id)
    for actor, child_id in [
        (parent, other.child_id),
        (parent, uuid.uuid4()),
        (Actor.system(), family.child_id),
        (Actor.child_view(family.child_id), family.child_id),
    ]:
        with pytest.raises(NotFound):
            await delete_child(actor, child_id, IP)
    for owner in (family, other):
        assert (await _count(db, Child, owner.child_id), await _count(db, DeviceProfile, owner.child_id)) == (1, 1)
    assert await _count(db, UsageEvent, other.child_id) == 1
    assert await _audit(db, CHILD_DELETED) == []


async def test_f4_1_delete_child_twice_is_404(delete_child: DeleteChild, db: Database, family: Family) -> None:
    await delete_child(Actor.parent(family.parent_id), family.child_id, IP)
    with pytest.raises(NotFound):
        await delete_child(Actor.parent(family.parent_id), family.child_id, IP)
    assert len(await _audit(db, CHILD_DELETED)) == 1


async def test_f4_4_delete_child_is_audited_once(
    delete_child: DeleteChild, db: Database, clock: FixedClock, family: Family
) -> None:
    await delete_child(Actor.parent(family.parent_id), family.child_id, IP)
    (row,) = await _audit(db, CHILD_DELETED)
    assert (row.actor_id, row.actor_role, row.ip) == (family.parent_id, "parent", IP)
    assert (row.target, row.old_value, row.new_value) == (f"child:{family.child_id}", None, {"devices": 1})
    (cleared,) = await _audit(db, HISTORY_DELETED)  # on record before the events go; no purge is sent
    assert (cleared.actor_id, cleared.ip, cleared.new_value) == (family.parent_id, IP, {"devices": 0})
    (unbound,) = await _audit(db, PROFILE_UNBOUND)  # each PC is on record even if the request stops midway
    assert unbound.new_value == {"device_id": str(family.device_id), "device_idle": True}
    async with SqlUnitOfWork(db.read_sessions, clock) as uow:
        assert (await uow.audit.verify_chain()).ok


async def test_f4_1_delete_child_without_pc(delete_child: DeleteChild, db: Database, seed: Seed) -> None:
    family = await seed(device_status="revoked")
    pushed: Pushed = []
    assert await delete_child(Actor.parent(family.parent_id), family.child_id, IP, pushed.extend) == 0
    assert (await _count(db, Child, family.child_id), pushed) == (0, [])


async def test_f3_4_delete_child_deletes_events_in_batches(
    db: Database, clock: FixedClock, family: Family, add_history: AddHistory, monkeypatch: pytest.MonkeyPatch
) -> None:
    await add_history(family, at=clock.wall(), events=5)
    original, sizes = SqlHistoryRepo.delete_cleared_events, []

    async def spy(self: SqlHistoryRepo, limit: int, actor: Actor, child_id: uuid.UUID | None = None) -> int:
        sizes.append(await original(self, limit, actor, child_id))
        return sizes[-1]

    monkeypatch.setattr(SqlHistoryRepo, "delete_cleared_events", spy)
    use_case = DeleteChild(SqlUnitOfWork(db.sessions, clock), SIGNER, clock, batch=2)
    await use_case(Actor.parent(family.parent_id), family.child_id, IP)
    assert sizes == [2, 2, 1]


async def test_f4_1_delete_child_can_be_retried(
    delete_child: DeleteChild, db: Database, clock: FixedClock, family: Family,
    add_history: AddHistory, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    await add_history(family, at=clock.wall())
    await _add_rows(db, clock, family, family.child_id)

    async def broken(*_args: object) -> int:
        raise ConnectionResetError

    with monkeypatch.context() as patch:
        patch.setattr(SqlHistoryRepo, "delete_cleared_events", broken)
        with pytest.raises(ConnectionResetError):  # never answered as a success
            await delete_child(Actor.parent(family.parent_id), family.child_id, IP)
    assert (await _count(db, Child, family.child_id), await _count(db, DeviceProfile, family.child_id)) == (1, 0)
    assert await _count(db, EnrollCode, family.child_id) == 0  # nobody can pair the half-deleted child
    assert await _audit(db, CHILD_DELETED) == []
    assert len(await _audit(db, HISTORY_DELETED)) == 1  # the interrupted deletion left a trace
    assert await delete_child(Actor.parent(family.parent_id), family.child_id, IP) == 0  # its PC left the first time
    assert (await _count(db, Child, family.child_id), await _count(db, UsageEvent, family.child_id)) == (0, 0)
    assert await _count(db, DeviceRemoval, family.child_id) == 1  # and still has to clean up


async def test_f4_1_delete_child_unbinds_a_late_pairing(
    db: Database, clock: FixedClock, family: Family, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A PC paired while the events are being deleted is detached by the last transaction."""
    original, late = SqlHistoryRepo.delete_cleared_events, []

    async def pair_meanwhile(self: SqlHistoryRepo, limit: int, actor: Actor, child_id: uuid.UUID | None = None) -> int:
        deleted = await original(self, limit, actor, child_id)
        device = Device(parent_id=family.parent_id, fingerprint_hash="e" * 64, agent_pubkey=b"k" * 32)
        self._s.add(device)
        await self._s.flush()
        self._s.add(DeviceProfile(device_id=device.id, child_id=family.child_id, pc_number=1))
        late.append(device.id)
        return deleted

    monkeypatch.setattr(SqlHistoryRepo, "delete_cleared_events", pair_meanwhile)
    pushed: Pushed = []
    use_case = DeleteChild(SqlUnitOfWork(db.sessions, clock), SIGNER, clock)
    assert await use_case(Actor.parent(family.parent_id), family.child_id, IP, pushed.extend) == 2
    assert [device for device, _ in pushed] == [family.device_id, *late]
    assert await _count(db, DeviceRemoval, family.child_id) == 2
    (row,) = await _audit(db, CHILD_DELETED)
    assert row.new_value == {"devices": 2}


async def test_f4_1_delete_child_repos_are_parent_only(db: Database, clock: FixedClock, family: Family) -> None:
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        for actor in (Actor.system(), Actor.child_view(family.child_id)):
            with pytest.raises(NotFound):
                await uow.children.delete(family.child_id, actor)
            with pytest.raises(NotFound):
                await uow.enroll_codes.delete_unused_of_child(family.child_id, actor)
        stranger = Actor.parent(uuid.uuid4())
        assert not await uow.children.delete(family.child_id, stranger)
        assert await uow.enroll_codes.delete_unused_of_child(family.child_id, stranger) == 0
