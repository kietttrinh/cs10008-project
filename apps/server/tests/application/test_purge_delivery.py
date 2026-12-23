"""Delivering the signed ``purge`` of "Delete all my child's data" (F3.4, spec T-046 §3.3, D2).

Same rules as ``deprovision`` (shared ``row_delivery``): the heartbeat lists it after ``deprovision`` and
before the stored commands, re-sends the same bytes until ``not_after``, then re-mints once; a refusal
waits an hour; ``done`` deletes the row.

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import sign
from ogk_core.protocol.messages import CommandAck, Heartbeat, SignedEnvelope
from ogk_server.application.ack_command import AckCommand
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.heartbeat import MAX_PENDING, RecordHeartbeat
from ogk_server.application.history import ClearChildHistory, PurgeDelivery
from ogk_server.application.ports import Actor, DeviceRecord, EncryptedColumn, NewCommand
from ogk_server.application.profiles import UnbindProfile
from ogk_server.application.row_delivery import ROW_RETRY
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import HistoryPurge
from ogk_server.infra.uow import SqlUnitOfWork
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
        raise AssertionError("no actor_display here")

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        raise AssertionError("no actor_display here")


SIGNER = CommandSigner(_Signer(), _NoCipher())


async def _clear(db: Database, clock: FixedClock, family: Family, child_id: uuid.UUID | None = None) -> SignedEnvelope:
    clear = ClearChildHistory(SqlUnitOfWork(db.sessions, clock), SIGNER, clock)
    result = await clear(Actor.parent(family.parent_id), child_id or family.child_id, IP)
    return next(envelope for device, envelope in result.envelopes if device == family.device_id)


async def _deliver(
    db: Database, clock: FixedClock, family: Family, previous_seen: datetime | None = None
) -> list[SignedEnvelope]:
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        envelopes = await PurgeDelivery(SIGNER).for_heartbeat(uow, family.device_id, clock.wall(), previous_seen)
        await uow.commit()
    return envelopes


async def _replay(db: Database, clock: FixedClock, family: Family) -> list[SignedEnvelope]:
    async with SqlUnitOfWork(db.read_sessions, clock, read_only=True) as reader:
        return await PurgeDelivery(SIGNER).for_replay(reader, family.device_id, clock.wall())


async def _ack(db: Database, clock: FixedClock, device_id: uuid.UUID, cmd_id: str, result: str, code: str) -> None:
    ack = CommandAck(result=result, code=code)  # type: ignore[arg-type]
    device = DeviceRecord(id=device_id, parent_id=uuid.uuid4(), status="active")
    await AckCommand(SqlUnitOfWork(db.sessions, clock), clock)(device, uuid.UUID(cmd_id), ack)


async def _purges(db: Database) -> int:
    async with db.sessions() as session:
        return int(await session.scalar(select(func.count()).select_from(HistoryPurge)) or 0)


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


async def _lock(db: Database, clock: FixedClock, family: Family, child_id: uuid.UUID) -> None:
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        device = await uow.devices.get_owned(family.device_id, Actor.parent(family.parent_id))
        now = clock.wall().replace(microsecond=0)
        command = NewCommand(
            uuid.uuid4(), child_id, "lock", {}, family.parent_id, None, now, now + timedelta(minutes=5)
        )
        await uow.commands.add(device, command)
        await uow.commit()


async def test_f3_4_purge_same_bytes_until_not_after(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    first = await _clear(db, clock, family)
    clock.advance(timedelta(minutes=4, seconds=59))
    for envelopes in (await _deliver(db, clock, family), await _replay(db, clock, family)):
        assert [e.model_dump_json() for e in envelopes] == [first.model_dump_json()]


async def test_f3_4_purge_reminted_after_not_after_and_replay_never_mints(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    first = await _clear(db, clock, family)
    clock.advance(timedelta(minutes=5))
    assert await _replay(db, clock, family) == []
    (second,) = await _deliver(db, clock, family)
    assert second.body["cmd_id"] != first.body["cmd_id"] and second.body["kind"] == "purge"
    assert await _deliver(db, clock, family) == [second]  # a second heartbeat does not mint again


async def test_f3_4_purge_listed_after_deprovision_before_stored(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    sibling, third = await add_sibling(family), await add_sibling(family)
    await _lock(db, clock, family, third)
    await _clear(db, clock, family, child_id=sibling)
    unbind = UnbindProfile(SqlUnitOfWork(db.sessions, clock), SIGNER, clock)
    await unbind(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    response = await _record(db, clock)(_device(family), _beat(family))
    assert [c["body"]["kind"] for c in response.pending_commands] == ["deprovision", "purge", "lock"]


async def test_f3_4_purge_counts_against_max_pending(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    for _ in range(MAX_PENDING):
        await _lock(db, clock, family, family.child_id)
    await _clear(db, clock, family)
    response = await _record(db, clock)(_device(family), _beat(family))
    kinds = [c["body"]["kind"] for c in response.pending_commands]
    assert len(kinds) == MAX_PENDING and kinds[0] == "purge"


async def test_f3_4_purge_ack_done_deletes_the_row(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    first = await _clear(db, clock, family)
    await _ack(db, clock, family.device_id, first.body["cmd_id"], "done", "ok")
    assert await _purges(db) == 0
    assert await _deliver(db, clock, family) == []


async def test_f3_4_purge_ack_other_device_ignored(db: Database, clock: FixedClock, seed: Seed) -> None:
    family, other = await seed(), await seed()
    first = await _clear(db, clock, family)
    await _ack(db, clock, other.device_id, first.body["cmd_id"], "done", "ok")
    assert await _purges(db) == 1


async def test_f3_4_purge_refusal_waits_an_hour(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    first = await _clear(db, clock, family)
    await _ack(db, clock, family.device_id, first.body["cmd_id"], "rejected", "execution_failed")
    assert await _purges(db) == 1  # the gate stays closed
    clock.advance(ROW_RETRY - timedelta(seconds=1))
    assert await _deliver(db, clock, family) == []
    clock.advance(timedelta(seconds=1))
    (again,) = await _deliver(db, clock, family)
    assert again.body["cmd_id"] != first.body["cmd_id"]


async def test_f3_4_purge_expired_answer_reminted_at_once(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    first = await _clear(db, clock, family)
    await _ack(db, clock, family.device_id, first.body["cmd_id"], "rejected", "expired")
    (again,) = await _deliver(db, clock, family)
    assert again.body["cmd_id"] != first.body["cmd_id"]


async def test_f3_4_purge_agent_upgrade_ends_the_wait(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    record = _record(db, clock)
    await record(_device(family), _beat(family, "0.3.1"))
    first = await _clear(db, clock, family)
    await _ack(db, clock, family.device_id, first.body["cmd_id"], "rejected", "execution_failed")
    assert (await record(_device(family), _beat(family, "0.3.1"))).pending_commands == []
    (command,) = (await record(_device(family), _beat(family, "0.4.0"))).pending_commands
    assert command["body"]["kind"] == "purge" and command["body"]["cmd_id"] != first.body["cmd_id"]


async def test_f3_4_purge_unbind_deletes_the_row(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    await _clear(db, clock, family)
    unbind = UnbindProfile(SqlUnitOfWork(db.sessions, clock), SIGNER, clock)
    await unbind(Actor.parent(family.parent_id), family.device_id, family.child_id, IP)
    assert await _purges(db) == 0  # the deprovision erases more


async def test_f3_4_purge_revoke_deletes_the_rows(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    await _clear(db, clock, family)
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        assert await uow.devices.revoke(family.device_id, Actor.system())
        await uow.commit()
    assert await _purges(db) == 0


async def test_f3_4_unanswered_purge_is_reminted_at_once(db: Database, clock: FixedClock, seed: Seed) -> None:
    """Net review I2: a lost ``done`` must not hold the upload gate for an hour. Unlike ``deprovision``,
    an unanswered purge is minted again at the next heartbeat (a silent refusal costs ~12 frames/hour)."""
    family = await seed()
    first = await _clear(db, clock, family)
    seen = clock.wall() + timedelta(minutes=1)  # a heartbeat inside the command's life delivered it
    clock.advance(timedelta(minutes=6))
    (second,) = await _deliver(db, clock, family, previous_seen=seen)
    assert second.body["cmd_id"] != first.body["cmd_id"]
    async with db.sessions() as session:
        row = await session.scalar(select(HistoryPurge))
    assert row is not None and row.rejected_at is None
