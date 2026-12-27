"""Unbinding a child and delivering its signed ``deprovision`` (T-094, T-084 §3.10, decisions D2/D3).

Owner: SV-Server · Task: T-094, T-112
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import sign, verify
from ogk_core.protocol.messages import CommandAck, CommandBody, Heartbeat, SignedEnvelope
from ogk_server.application.ack_command import AckCommand
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.command_status import GetCommandStatus
from ogk_server.application.heartbeat import RecordHeartbeat
from ogk_server.application.ports import Actor, DeviceRecord, EncryptedColumn, NewCommand, NotFound
from ogk_server.application.profiles import UnbindProfile
from ogk_server.application.removals import IDLE_BATCH, IDLE_TIMEOUT, REMOVAL_RETRY, ExpireIdleDevices, RemovalDelivery
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device, DeviceProfile, DeviceRemoval, RefreshToken
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.workers.idle_devices import IdleDeviceWorker
from sqlalchemy import func, select

if TYPE_CHECKING:
    from conftest import AddSibling, Family, Seed

KEY = Ed25519PrivateKey.generate()
KID = "srv-test"
IP = "198.51.100.7"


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


def _unbind(db: Database, clock: FixedClock) -> UnbindProfile:
    return UnbindProfile(SqlUnitOfWork(db.sessions, clock), SIGNER, clock)


async def _deliver(
    db: Database, clock: FixedClock, device_id: uuid.UUID, previous_seen: datetime | None = None
) -> list[SignedEnvelope]:
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        envelopes = await RemovalDelivery(SIGNER).for_heartbeat(uow, device_id, clock.wall(), previous_seen)
        await uow.commit()
    return envelopes


async def _replay(db: Database, clock: FixedClock, device_id: uuid.UUID) -> list[SignedEnvelope]:
    async with SqlUnitOfWork(db.read_sessions, clock, read_only=True) as reader:
        return await RemovalDelivery(SIGNER).for_replay(reader, device_id, clock.wall())


async def _close(db: Database, clock: FixedClock, family: Family, cmd_id: str, result: str, code: str) -> None:
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        await uow.removals.close(family.device_id, uuid.UUID(cmd_id), result, code, clock.wall())
        await uow.commit()


def _body(envelope: SignedEnvelope) -> CommandBody:
    return CommandBody.model_validate(verify({KID: KEY.public_key()}, envelope))


async def _count(db: Database, table: type) -> int:
    async with db.sessions() as session:
        return int(await session.scalar(select(func.count()).select_from(table)) or 0)


# --- UnbindProfile ------------------------------------------------------------------------------


async def test_f4_1_unbind_records_removal_and_returns_the_command(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    sibling = await add_sibling(family)
    result = await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    body = _body(result.envelope)
    assert (body.kind, body.child_id, body.device_id) == ("deprovision", str(family.child_id), str(family.device_id))
    assert result.device_idle is False
    async with db.sessions() as session:
        bound = (await session.scalars(select(DeviceProfile.child_id))).all()
        removal = await session.scalar(select(DeviceRemoval))
        audit = (await session.scalars(select(AuditLog))).all()
    assert bound == [sibling]
    assert removal is not None and str(removal.last_cmd_id) == body.cmd_id
    (row,) = audit
    assert (row.action, row.target, row.ip, row.actor_role) == (
        "device.profile_unbound",
        f"child:{family.child_id}",
        IP,
        "parent",
    )
    assert row.new_value == {"device_id": str(family.device_id), "device_idle": False}


async def _queue(
    db: Database, clock: FixedClock, family: Family, child_id: uuid.UUID, device_id: uuid.UUID
) -> uuid.UUID:
    """A pending "lock" for the child on that PC."""
    now = clock.wall()
    lock = NewCommand(uuid.uuid4(), child_id, "lock", {}, family.parent_id, None, now, now + timedelta(minutes=5))
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        await uow.commands.add(DeviceRecord(device_id, family.parent_id, "active"), lock)
        await uow.commit()
    return lock.id


async def _pending(db: Database, clock: FixedClock, device_id: uuid.UUID) -> list[uuid.UUID]:
    async with SqlUnitOfWork(db.read_sessions, clock, read_only=True) as uow:
        return [c.id for c in await uow.commands.pending_for_device(device_id, clock.wall(), 20)]


async def _rebind(db: Database, clock: FixedClock, device_id: uuid.UUID, child_id: uuid.UUID) -> None:
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        assert await uow.profiles.bind(device_id, child_id, clock.wall())
        await uow.commit()


async def test_f4_1_unbinding_ends_the_queued_commands(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    cmd_id = await _queue(db, clock, family, family.child_id, family.device_id)
    assert await _pending(db, clock, family.device_id) == [cmd_id]
    await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    assert len(await _replay(db, clock, family.device_id)) == 1  # the deprovision is still delivered
    await _rebind(db, clock, family.device_id, family.child_id)
    assert await _pending(db, clock, family.device_id) == []


async def test_f4_1_unbinding_keeps_other_commands(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    sibling = await add_sibling(family)
    other_pc = uuid.uuid4()
    async with db.sessions() as session, session.begin():
        first = await session.get_one(Device, family.device_id)
        columns = {c.key: getattr(first, c.key) for c in Device.__table__.columns}
        session.add(Device(**{**columns, "id": other_pc, "fingerprint_hash": "f" * 64}))
    await _rebind(db, clock, other_pc, family.child_id)
    of_sibling = await _queue(db, clock, family, sibling, family.device_id)
    on_other_pc = await _queue(db, clock, family, family.child_id, other_pc)
    await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    assert await _pending(db, clock, family.device_id) == [of_sibling]
    assert await _pending(db, clock, other_pc) == [on_other_pc]


async def test_f4_1_ended_command_accepts_a_late_ack(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    cmd_id = await _queue(db, clock, family, family.child_id, family.device_id)
    await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    device = DeviceRecord(family.device_id, family.parent_id, "active")
    status = GetCommandStatus(SqlUnitOfWork(db.read_sessions, clock, read_only=True), clock)
    actor = Actor.parent(family.parent_id)
    assert (await status(actor, family.device_id, cmd_id)).command.status == "expired"
    ack = CommandAck(result="done", code="ok")
    await AckCommand(SqlUnitOfWork(db.sessions, clock), clock)(device, cmd_id, ack)
    assert (await status(actor, family.device_id, cmd_id)).command.status == "acked"


async def test_f4_1_last_unbind_makes_device_idle(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    result = await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    assert result.device_idle is True
    assert await _count(db, DeviceProfile) == 0


async def test_f4_1_unbind_foreign_or_unbound_is_not_found(db: Database, clock: FixedClock, seed: Seed) -> None:
    family, other = await seed(), await seed()
    revoked = await seed(device_status="revoked")
    cases = [
        (Actor.parent(other.parent_id), family.device_id, family.child_id),  # another family's PC
        (Actor.parent(family.parent_id), uuid.uuid4(), family.child_id),  # unknown PC
        (Actor.parent(family.parent_id), family.device_id, other.child_id),  # child not bound here
        (Actor.parent(revoked.parent_id), revoked.device_id, revoked.child_id),  # revoked PC
    ]
    for actor, device_id, child_id in cases:
        with pytest.raises(NotFound):
            await _unbind(db, clock)(actor, device_id, child_id, IP)
    unbind = _unbind(db, clock)
    await unbind(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    with pytest.raises(NotFound):  # already unbound
        await unbind(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    assert (await _count(db, DeviceRemoval), await _count(db, AuditLog)) == (1, 1)


# --- RemovalDelivery (D2, D3) -------------------------------------------------------------------


async def test_f4_1_deprovision_resent_identically_until_expiry(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    clock.advance(timedelta(minutes=4, seconds=59))
    for envelopes in (await _deliver(db, clock, family.device_id), await _replay(db, clock, family.device_id)):
        assert [e.model_dump_json() for e in envelopes] == [first.model_dump_json()]


async def test_f4_1_deprovision_reminted_after_expiry(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    clock.advance(timedelta(minutes=5))
    assert await _replay(db, clock, family.device_id) == []  # the replay never mints
    (second,) = await _deliver(db, clock, family.device_id)
    assert second.body["cmd_id"] != first.body["cmd_id"]
    assert _body(second).issued_at == clock.wall().replace(microsecond=0)


async def test_f4_1_unanswered_deprovision_waits_an_hour(db: Database, clock: FixedClock, seed: Seed) -> None:
    """Net review I1: a PC that had the command and never answered (a refusal it does not report) is
    treated like a refusal: no re-mint every 5 minutes, the next try in an hour (D3)."""
    family = await seed()
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    seen = clock.wall() + timedelta(minutes=1)  # a heartbeat inside the command's life delivered it
    clock.advance(timedelta(minutes=6))
    assert await _deliver(db, clock, family.device_id, previous_seen=seen) == []
    async with db.sessions() as session:
        row = await session.scalar(select(DeviceRemoval))
    assert row is not None and (row.last_cmd_id, row.rejected_at) == (None, clock.wall())
    clock.advance(REMOVAL_RETRY - timedelta(seconds=1))
    assert await _deliver(db, clock, family.device_id) == []
    clock.advance(timedelta(seconds=1))
    (second,) = await _deliver(db, clock, family.device_id)
    assert second.body["cmd_id"] != first.body["cmd_id"]


async def test_f4_1_command_missed_while_offline_is_reminted_at_once(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    """The PC's last heartbeat was before the command was minted: it never had it, so no wait."""
    family = await seed()
    seen = clock.wall() - timedelta(minutes=1)
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    clock.advance(timedelta(hours=2))
    (second,) = await _deliver(db, clock, family.device_id, previous_seen=seen)
    assert second.body["cmd_id"] != first.body["cmd_id"]


async def test_f4_1_heartbeat_treats_unanswered_deprovision_as_refused(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    record = _record(db, clock)
    await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    assert len((await record(_device(family), _beat(family))).pending_commands) == 1  # delivered
    clock.advance(timedelta(minutes=5))
    assert (await record(_device(family), _beat(family))).pending_commands == []  # silent: wait an hour
    clock.advance(REMOVAL_RETRY)
    assert len((await record(_device(family), _beat(family))).pending_commands) == 1


async def test_f4_1_rejected_deprovision_waits_an_hour(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    await _close(db, clock, family, first.body["cmd_id"], "rejected", "unknown_kind")
    clock.advance(REMOVAL_RETRY - timedelta(seconds=1))
    assert await _deliver(db, clock, family.device_id) == []
    clock.advance(timedelta(seconds=1))
    (again,) = await _deliver(db, clock, family.device_id)
    assert again.body["cmd_id"] != first.body["cmd_id"]


async def test_f4_1_expired_deprovision_reminted_at_once(db: Database, clock: FixedClock, seed: Seed) -> None:
    """The agent says "expired" although the server thinks it is not: re-mint now, no wait (D3)."""
    family = await seed()
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    await _close(db, clock, family, first.body["cmd_id"], "rejected", "expired")
    (again,) = await _deliver(db, clock, family.device_id)
    assert again.body["cmd_id"] != first.body["cmd_id"]
    await _close(db, clock, family, first.body["cmd_id"], "done", "")  # a late done for the cleared id
    assert await _count(db, DeviceRemoval) == 1
    async with db.sessions() as session:
        assert (await session.scalars(select(DeviceRemoval.done_at))).one() is None


async def test_deleted_child_still_gets_deprovision(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    async with db.sessions() as session, session.begin():
        from ogk_server.infra.models import Child

        await session.delete(await session.get_one(Child, family.child_id))
    clock.advance(timedelta(minutes=10))
    (envelope,) = await _deliver(db, clock, family.device_id)
    assert _body(envelope).child_id == str(family.child_id)


# --- in the heartbeat ---------------------------------------------------------------------------


def _record(db: Database, clock: FixedClock) -> RecordHeartbeat:
    return RecordHeartbeat(SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), SIGNER)


def _beat(family: Family, agent_version: str = "0.3.1") -> Heartbeat:
    return Heartbeat(
        device_id=family.device_id,
        agent_version=agent_version,
        policy_version=0,
        state="IDLE",
        used_today_sec=0,
        outbox_len=0,
        mono_uptime_sec=60,
        wall_clock_skew_sec=0,
    )


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


async def test_f4_1_deprovision_listed_first(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    sibling = await add_sibling(family)
    async with SqlUnitOfWork(db.sessions, clock) as uow:  # a parent's lock for the sibling, sent earlier
        device = await uow.devices.get_owned(family.device_id, Actor.parent(family.parent_id))
        now = clock.wall().replace(microsecond=0)
        await uow.commands.add(
            device,
            NewCommand(uuid.uuid4(), sibling, "lock", {}, family.parent_id, None, now, now + timedelta(minutes=5)),
        )
        await uow.commit()
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    response = await _record(db, clock)(_device(family), _beat(family))
    kinds = [c["body"]["kind"] for c in response.pending_commands]
    assert kinds == ["deprovision", "lock"]
    assert response.pending_commands[0] == first.model_dump(mode="json")
    assert response.latest_policy_versions is None  # Minh still bound: a one-map-less PC gets no map


async def test_f4_1_unbind_stops_the_childs_queued_commands(db: Database, clock: FixedClock, seed: Seed) -> None:
    """Review #140 item 1: the heartbeat no longer delivers a lock queued for the child just unbound."""
    family = await seed()
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        device = await uow.devices.get_owned(family.device_id, Actor.parent(family.parent_id))
        now = clock.wall().replace(microsecond=0)
        await uow.commands.add(
            device,
            NewCommand(
                uuid.uuid4(), family.child_id, "lock", {}, family.parent_id, None, now, now + timedelta(minutes=5)
            ),
        )
        await uow.commit()
    await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    response = await _record(db, clock)(_device(family), _beat(family))
    assert [c["body"]["kind"] for c in response.pending_commands] == ["deprovision"]


async def test_f4_1_last_unbind_heartbeat_answers_empty_map_and_the_command(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    response = await _record(db, clock)(_device(family), _beat(family))
    assert response.latest_policy_versions == {}
    assert [c["body"]["kind"] for c in response.pending_commands] == ["deprovision"]


async def test_f4_1_agent_upgrade_clears_removal_wait(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    record = _record(db, clock)
    await record(_device(family), _beat(family, "0.3.1"))  # a previous heartbeat with the old version
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    await _close(db, clock, family, first.body["cmd_id"], "rejected", "unknown_kind")
    assert (await record(_device(family), _beat(family, "0.3.1"))).pending_commands == []  # waiting
    upgraded = await record(_device(family), _beat(family, "0.4.0"))
    (command,) = upgraded.pending_commands
    assert command["body"]["kind"] == "deprovision" and command["body"]["cmd_id"] != first.body["cmd_id"]


async def test_f4_1_agent_upgrade_retries_a_delivered_expired_deprovision_at_once(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    """Review #140 item 2: a new agent version must not close the old version's unanswered command as a
    refusal and start a fresh hour-long wait right after ``clear_wait`` ended the previous one (D3)."""
    family = await seed()
    record = _record(db, clock)
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    assert len((await record(_device(family), _beat(family, "0.3.1"))).pending_commands) == 1  # delivered
    clock.advance(timedelta(minutes=5))
    (command,) = (await record(_device(family), _beat(family, "0.4.0"))).pending_commands
    assert command["body"]["kind"] == "deprovision" and command["body"]["cmd_id"] != first.body["cmd_id"]


class _TickingClock(FixedClock):
    """Every ``wall()`` read is a millisecond later, like the real clock between two statements."""

    def wall(self) -> datetime:
        now = super().wall()
        self.advance(timedelta(milliseconds=1))
        return now


async def test_f4_1_heartbeat_reads_the_clock_once_for_delivery(db: Database, clock: FixedClock, seed: Seed) -> None:
    """Review #140: ``last_seen`` and the minted ``issued_at`` share one ``now``, else a re-minted command
    looks undelivered by the next heartbeat and an unanswered one is re-minted every 5 minutes."""
    family = await seed()
    ticking = _TickingClock(clock.wall())
    record = RecordHeartbeat(SqlUnitOfWork(db.sessions, ticking), ticking, SqlProfileBindings(db.read_sessions), SIGNER)
    await _unbind(db, ticking)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    ticking.advance(timedelta(minutes=6))  # the first command expired before any heartbeat: re-minted now
    assert len((await record(_device(family), _beat(family))).pending_commands) == 1
    ticking.advance(timedelta(minutes=5))
    assert (await record(_device(family), _beat(family))).pending_commands == []  # had it, silent: wait


# --- the agent's ack ----------------------------------------------------------------------------


async def _ack(
    db: Database, clock: FixedClock, family: Family, cmd_id: str, result: str = "done", code: str = ""
) -> None:
    await AckCommand(SqlUnitOfWork(db.sessions, clock), clock)(
        _device(family), uuid.UUID(cmd_id), CommandAck(result=result, code=code)
    )  # type: ignore[arg-type]


async def _status(db: Database, device_id: uuid.UUID) -> str:
    async with db.sessions() as session:
        return str(await session.scalar(select(Device.status).where(Device.id == device_id)))


async def _add_token(db: Database, device_id: uuid.UUID, clock: FixedClock) -> None:
    async with db.sessions() as session, session.begin():
        session.add(
            RefreshToken(token_hash=uuid.uuid4().hex * 2, device_id=device_id, family_id=uuid.uuid4(),
                         expires_at=clock.wall() + timedelta(days=30))
        )  # fmt: skip


async def test_deprovision_ack_closes_removal(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    await add_sibling(family)  # keeps the PC bound, so only the removal changes
    first = (await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)).envelope
    await _ack(db, clock, family, str(uuid.uuid4()))  # an unknown id: nothing
    assert await _count_open(db, family.device_id) == 1
    await _ack(db, clock, family, first.body["cmd_id"])
    clock.advance(timedelta(minutes=1))
    await _ack(db, clock, family, first.body["cmd_id"])  # a repeat changes nothing
    async with db.sessions() as session:
        removal = await session.scalar(select(DeviceRemoval))
    assert removal is not None and removal.done_at is not None
    assert removal.done_at == clock.wall() - timedelta(minutes=1)


async def test_deprovision_ack_revokes(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    await _add_token(db, family.device_id, clock)
    envelope = (
        await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    ).envelope
    await _ack(db, clock, family, envelope.body["cmd_id"])
    assert await _status(db, family.device_id) == "revoked"
    assert (await _count(db, RefreshToken), await _count(db, DeviceRemoval), await _count(db, DeviceProfile)) == (
        0,
        0,
        0,
    )
    async with db.sessions() as session:
        audit = (await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all()
    last = audit[-1]
    assert (last.action, last.target, last.ip, last.actor_role) == (
        "device.deprovisioned", f"device:{family.device_id}", None, "system",
    )  # fmt: skip


async def test_f4_1_done_with_sibling_left_keeps_device(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    await add_sibling(family)
    envelope = (
        await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    ).envelope
    await _ack(db, clock, family, envelope.body["cmd_id"])
    assert await _status(db, family.device_id) == "active"
    assert await _count(db, DeviceProfile) == 1


async def test_f4_1_done_with_another_removal_open_keeps_device(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    """Idle, but the PC still owes the other child's ``done``: revoke only after the last one."""
    family = await seed()
    sibling = await add_sibling(family)
    unbind, parent = _unbind(db, clock), Actor.parent(family.parent_id)
    first = (await unbind(parent, family.device_id, family.child_id, IP)).envelope
    second = (await unbind(parent, family.device_id, sibling, IP)).envelope
    await _ack(db, clock, family, first.body["cmd_id"])
    assert await _status(db, family.device_id) == "active"
    await _ack(db, clock, family, second.body["cmd_id"])
    assert await _status(db, family.device_id) == "revoked"


async def test_deprovision_ack_from_other_device_ignored(db: Database, clock: FixedClock, seed: Seed) -> None:
    family, other = await seed(), await seed()
    envelope = (
        await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    ).envelope
    await _ack(db, clock, other, envelope.body["cmd_id"])  # another PC presents this cmd_id
    assert (await _status(db, family.device_id), await _status(db, other.device_id)) == ("active", "active")
    assert await _count_open(db, family.device_id) == 1


async def _count_open(db: Database, device_id: uuid.UUID) -> int:
    async with db.sessions() as session:
        stmt = select(func.count()).where(DeviceRemoval.device_id == device_id, DeviceRemoval.done_at.is_(None))
        return int(await session.scalar(stmt) or 0)


# --- idle timeout -------------------------------------------------------------------------------


async def _set_last_seen(db: Database, device_id: uuid.UUID, at: datetime | None) -> None:
    async with db.sessions() as session, session.begin():
        (await session.get_one(Device, device_id)).last_seen = at


async def _expire(db: Database, clock: FixedClock) -> int:
    return await ExpireIdleDevices(SqlUnitOfWork(db.sessions, clock), clock)()


async def test_idle_device_expires(db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling) -> None:
    idle, recent, bound = await seed(), await seed(), await seed()
    for family in (idle, recent):
        await _unbind(db, clock)(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    await _add_token(db, idle.device_id, clock)
    await _set_last_seen(db, idle.device_id, clock.wall() - IDLE_TIMEOUT)  # exactly 30 days: expired
    await _set_last_seen(db, recent.device_id, clock.wall() - IDLE_TIMEOUT + timedelta(hours=1))  # 29 d 23 h
    await _set_last_seen(db, bound.device_id, clock.wall() - timedelta(days=90))  # silent, but still bound
    assert await _expire(db, clock) == 1
    statuses = [await _status(db, f.device_id) for f in (idle, recent, bound)]
    assert statuses == ["revoked", "active", "active"]
    assert await _count(db, RefreshToken) == 0
    async with db.sessions() as session:
        removals = set((await session.scalars(select(DeviceRemoval.device_id))).all())
        last = await session.scalar(select(AuditLog).order_by(AuditLog.seq.desc()).limit(1))
    assert removals == {recent.device_id}
    assert last is not None
    assert (last.action, last.target, last.ip, last.actor_role, last.new_value) == (
        "device.idle_expired", f"device:{idle.device_id}", None, "system", {"idle_since_days": 30},
    )  # fmt: skip
    assert await _expire(db, clock) == 0  # nothing left


async def test_f4_1_never_seen_idle_device_counts_from_its_latest_removal(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    sibling = await add_sibling(family)
    unbind, parent = _unbind(db, clock), Actor.parent(family.parent_id)
    await unbind(parent, family.device_id, family.child_id, IP)
    clock.advance(timedelta(days=10))
    await unbind(parent, family.device_id, sibling, IP)  # the latest removal: 10 days later
    await _set_last_seen(db, family.device_id, None)
    clock.advance(IDLE_TIMEOUT - timedelta(minutes=1))
    assert await _expire(db, clock) == 0
    clock.advance(timedelta(minutes=1))
    assert await _expire(db, clock) == 1


async def test_f4_1_idle_worker_survives_errors() -> None:
    rounds = 0

    async def expire() -> int:
        nonlocal rounds
        rounds += 1
        if rounds == 1:
            raise RuntimeError("database is locked")
        return 0

    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        if rounds == 2:
            raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await IdleDeviceWorker(expire, 3600, sleep).run()
    assert (rounds, slept) == (2, [3600, 3600])


async def test_f4_1_idle_worker_goes_on_after_a_full_batch() -> None:
    counts = [IDLE_BATCH, 3]
    slept: list[float] = []

    async def expire() -> int:
        return counts.pop(0)

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await IdleDeviceWorker(expire, 3600, sleep).run()
    assert (counts, slept) == ([], [3600])
