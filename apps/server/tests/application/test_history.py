"""``ClearChildHistory``: "Delete all my child's data" on the server, and a signed ``purge`` per PC (F3.4, T-046).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import base64
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import sign, verify
from ogk_core.protocol.messages import CommandBody, SignedEnvelope
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.history import HISTORY_DELETED, ClearChildHistory
from ogk_server.application.ports import Actor, EncryptedColumn, NotFound
from ogk_server.application.retention import STEPS, ApplyRetention
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import (
    AuditLog,
    Child,
    ChildRequest,
    DailyRollup,
    Device,
    DeviceProfile,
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


class _Signer:
    kid = KID

    def sign(self, body: dict[str, object]) -> bytes:
        return base64.b64decode(sign(KEY, body, KID).sig)


class _NoCipher:
    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str:
        raise AssertionError("purge has no actor_display")

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        raise AssertionError("purge has no actor_display")


SIGNER = CommandSigner(_Signer(), _NoCipher())


def _clear(db: Database, clock: FixedClock, batch: int = 5_000) -> ClearChildHistory:
    return ClearChildHistory(SqlUnitOfWork(db.sessions, clock), SIGNER, clock, batch=batch)


async def _clearing(db: Database, child_id: uuid.UUID) -> object:
    async with db.sessions() as session:
        return await session.scalar(select(Child.history_clearing_since).where(Child.id == child_id))


def _body(envelope: SignedEnvelope) -> CommandBody:
    return CommandBody.model_validate(verify({KID: KEY.public_key()}, envelope))


async def _count(db: Database, table: type, **where: object) -> int:
    stmt = select(func.count()).select_from(table)
    for column, value in where.items():
        stmt = stmt.where(getattr(table, column) == value)
    async with db.sessions() as session:
        return int(await session.scalar(stmt) or 0)


async def _second_pc(db: Database, seed: Seed, family: Family) -> uuid.UUID:
    """Another active PC of the same family, bound to the family's child."""
    other = await seed()  # borrow a fresh device row, then move it to this family
    async with db.sessions() as session, session.begin():
        device = await session.get(Device, other.device_id)
        assert device is not None
        device.parent_id = family.parent_id
        await session.execute(DeviceProfile.__table__.delete().where(DeviceProfile.device_id == other.device_id))
        session.add(DeviceProfile(device_id=other.device_id, child_id=family.child_id, pc_number=2))
    return other.device_id


async def test_f3_4_clear_deletes_history_and_opens_one_purge_per_pc(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    family = await seed()
    p2 = await _second_pc(db, seed, family)
    await add_history(family, at=clock.wall(), events=3)
    result = await _clear(db, clock)(Actor.parent(family.parent_id), family.child_id, IP)
    assert result.devices == 2
    assert {device for device, _ in result.envelopes} == {family.device_id, p2}
    for table in (UsageEvent, DailyRollup, ChildRequest):
        assert await _count(db, table, child_id=family.child_id) == 0  # PDD: "DB query = 0 rows"
    async with db.sessions() as session:
        purges = {(r.device_id, r.last_cmd_id) for r in await session.scalars(select(HistoryPurge))}
        (audit,) = (await session.scalars(select(AuditLog))).all()
    for device_id, envelope in result.envelopes:
        body = _body(envelope)
        assert (body.kind, body.device_id, body.child_id, body.actor_display) == (
            "purge",
            str(device_id),
            str(family.child_id),
            None,
        )
        assert (device_id, uuid.UUID(body.cmd_id)) in purges
    assert (audit.action, audit.target, audit.ip, audit.actor_role) == (
        HISTORY_DELETED,
        f"child:{family.child_id}",
        IP,
        "parent",
    )
    assert audit.new_value == {"devices": 2}


async def test_f3_4_clear_keeps_profile_policies_bindings_and_siblings(
    db: Database,
    clock: FixedClock,
    seed: Seed,
    add_history: AddHistory,
    add_sibling: AddSibling,
    add_policy: AddPolicy,
) -> None:
    family = await seed()
    sibling = await add_sibling(family)
    await add_policy(family.child_id, 1)
    await add_history(family, at=clock.wall())
    await add_history(family, at=clock.wall(), child_id=sibling)
    await _clear(db, clock)(Actor.parent(family.parent_id), family.child_id, IP)
    assert await _count(db, Policy, child_id=family.child_id) == 1
    assert await _count(db, DeviceProfile, child_id=family.child_id) == 1
    for table in (UsageEvent, DailyRollup, ChildRequest):
        assert await _count(db, table, child_id=sibling) == 1  # "clear history" is per child
    assert await _count(db, HistoryPurge, child_id=sibling) == 0


async def test_f3_4_clear_other_family_or_unknown_is_not_found(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    family, other = await seed(), await seed()
    await add_history(family, at=clock.wall())
    for actor, child_id in (
        (Actor.parent(other.parent_id), family.child_id),  # another family's child
        (Actor.parent(family.parent_id), uuid.uuid4()),  # unknown child
        (Actor.system(), family.child_id),  # no system path to a family's history
        (Actor.child_view(family.child_id), family.child_id),  # the child cannot clear it
    ):
        with pytest.raises(NotFound):
            await _clear(db, clock)(actor, child_id, IP)
    assert await _count(db, UsageEvent, child_id=family.child_id) == 1
    assert await _count(db, HistoryPurge) == 0
    assert await _count(db, AuditLog) == 0


async def test_f3_4_clear_child_without_pc(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    family = await seed()
    await add_history(family, at=clock.wall())
    async with db.sessions() as session, session.begin():
        await session.execute(DeviceProfile.__table__.delete())
    result = await _clear(db, clock)(Actor.parent(family.parent_id), family.child_id, IP)
    assert (result.devices, result.envelopes) == (0, ())
    assert await _count(db, UsageEvent) == 0
    assert await _count(db, HistoryPurge) == 0


async def test_f3_4_clear_twice_reopens_the_purge(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    family = await seed()
    await add_history(family, at=clock.wall())
    first = await _clear(db, clock)(Actor.parent(family.parent_id), family.child_id, IP)
    clock.advance(timedelta(minutes=10))
    second = await _clear(db, clock)(Actor.parent(family.parent_id), family.child_id, IP)
    assert _body(first.envelopes[0][1]).cmd_id != _body(second.envelopes[0][1]).cmd_id
    async with db.sessions() as session:
        (row,) = (await session.scalars(select(HistoryPurge))).all()
    assert (row.requested_at, str(row.last_cmd_id)) == (clock.wall(), _body(second.envelopes[0][1]).cmd_id)
    assert await _count(db, AuditLog, action=HISTORY_DELETED) == 2


async def test_f3_4_clear_keeps_pairing_codes(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        session.add(
            EnrollCode(
                code_hash="c" * 64,
                child_id=family.child_id,
                created_at=clock.wall(),
                expires_at=clock.wall().replace(hour=23),
            )
        )
    await _clear(db, clock)(Actor.parent(family.parent_id), family.child_id, IP)
    assert await _count(db, EnrollCode) == 1


# --- net review I1: the gate commits first, the events go in batches --------------------------------


def _spy_batches(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    deleted: list[int] = []
    original = SqlHistoryRepo.delete_cleared_events

    async def spy(self: SqlHistoryRepo, limit: int, actor: Actor, child_id: uuid.UUID | None = None) -> int:
        deleted.append(await original(self, limit, actor, child_id))
        return deleted[-1]

    monkeypatch.setattr(SqlHistoryRepo, "delete_cleared_events", spy)
    return deleted


async def test_f3_4_clear_deletes_events_in_batches(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory, monkeypatch: pytest.MonkeyPatch
) -> None:
    family = await seed()
    await add_history(family, at=clock.wall(), events=5)
    deleted = _spy_batches(monkeypatch)
    await _clear(db, clock, batch=2)(Actor.parent(family.parent_id), family.child_id, IP)
    assert deleted == [2, 2, 1]  # one short write transaction each
    assert await _count(db, UsageEvent, child_id=family.child_id) == 0
    assert await _clearing(db, family.child_id) is None  # the last batch reopens the child's uploads


async def test_f3_4_clear_pushes_before_the_events_go(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    """The gate, the rollups, the requests and the audit row commit first; then the PCs are told."""
    family = await seed()
    await add_history(family, at=clock.wall(), events=3)
    seen: list[tuple[int, int, int, object]] = []

    async def on_committed(result: object) -> None:
        seen.append(
            (
                await _count(db, UsageEvent, child_id=family.child_id),
                await _count(db, DailyRollup, child_id=family.child_id),
                await _count(db, HistoryPurge),
                await _clearing(db, family.child_id),
            )
        )

    await _clear(db, clock)(Actor.parent(family.parent_id), family.child_id, IP, on_committed=on_committed)
    assert seen == [(3, 0, 1, clock.wall())]


async def test_f3_4_interrupted_clear_is_finished_by_retention(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory, monkeypatch: pytest.MonkeyPatch
) -> None:
    family = await seed()
    await add_history(family, at=clock.wall(), events=3)
    original = SqlHistoryRepo.delete_cleared_events

    async def fail(self: SqlHistoryRepo, limit: int, actor: Actor, child_id: uuid.UUID | None = None) -> int:
        raise RuntimeError("database went away")

    monkeypatch.setattr(SqlHistoryRepo, "delete_cleared_events", fail)
    result = await _clear(db, clock)(Actor.parent(family.parent_id), family.child_id, IP)
    assert result.devices == 1  # the parent still gets 202: the gate and the audit row are committed
    assert await _clearing(db, family.child_id) == clock.wall()
    monkeypatch.setattr(SqlHistoryRepo, "delete_cleared_events", original)
    report = await ApplyRetention(SqlUnitOfWork(db.sessions, clock), clock)()
    assert report.counts["history"] == 3
    assert await _count(db, UsageEvent, child_id=family.child_id) == 0
    assert await _clearing(db, family.child_id) is None


async def test_f3_4_retention_finishes_clears_first() -> None:
    assert STEPS[0][0] == "history"


async def test_f3_4_cleared_events_repo_is_system_only(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    for actor in (Actor.parent(family.parent_id), Actor.child_view(family.child_id)):
        async with SqlUnitOfWork(db.sessions, clock) as uow:
            with pytest.raises(NotFound):
                await uow.history.delete_cleared_events(10, actor)
            with pytest.raises(NotFound):
                await uow.history.clearing_among({family.child_id}, actor)
