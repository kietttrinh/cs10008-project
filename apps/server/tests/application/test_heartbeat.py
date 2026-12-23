"""RecordHeartbeat: overwrite the health snapshot, report the latest policy, audit a new clock_tamper.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.protocol.messages import Heartbeat
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.heartbeat import (
    CLOCK_TAMPER_AUDIT_WINDOW,
    DeviceMismatch,
    DeviceNotActive,
    RecordHeartbeat,
)
from ogk_server.application.ports import DeviceRecord
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import AuditLog, Device, DeviceProfile
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import select, update

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Family, Seed

TAMPER = "device.clock_tamper_detected"


def command_signer() -> CommandSigner:
    """A signer with a throwaway key: these tests only look at the response, not at the signatures."""
    key = SigningKey("srv-test", Ed25519PrivateKey.generate())
    return CommandSigner(Ed25519PolicySigner(key), AesGcmFieldCipher(os.urandom(32)))


@pytest.fixture
def record(db: Database, clock: FixedClock) -> RecordHeartbeat:
    return RecordHeartbeat(
        SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), command_signer()
    )


@pytest.fixture
async def family(seed: Seed) -> Family:
    return await seed()


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


def _heartbeat(family: Family, **overrides: Any) -> Heartbeat:
    fields: dict[str, Any] = {
        "device_id": family.device_id,
        "agent_version": "0.3.1",
        "policy_version": 2,
        "state": "ACTIVE",
        "used_today_sec": 3600,
        "budget_used": {"game": 1200},
        "outbox_len": 0,
        "mono_uptime_sec": 7200,
        "wall_clock_skew_sec": 0,
        "flags": [],
    }
    return Heartbeat(**(fields | overrides))


async def _row(db: Database, device_id: uuid.UUID) -> Device:
    async with db.sessions() as session:
        return await session.get_one(Device, device_id)


async def _binding_version(db: Database, family: Family) -> int | None:
    async with db.sessions() as session:
        return await session.scalar(
            select(DeviceProfile.last_policy_version).where(
                DeviceProfile.device_id == family.device_id, DeviceProfile.child_id == family.child_id
            )
        )


async def _tamper_audits(db: Database) -> list[AuditLog]:
    async with db.sessions() as session:
        return list((await session.scalars(select(AuditLog).where(AuditLog.action == TAMPER))).all())


# --- 200 -------------------------------------------------------------------------------------


async def test_f4_6_heartbeat_overwrites_the_snapshot_and_last_seen(
    db: Database, clock: FixedClock, record: RecordHeartbeat, family: Family
) -> None:
    await record(_device(family), _heartbeat(family, flags=["tray_unavailable", "policy_expired"]))
    clock.advance(timedelta(seconds=55))
    await record(_device(family), _heartbeat(family, policy_version=3, agent_version="0.3.2", flags=["policy_invalid"]))
    row = await _row(db, family.device_id)
    assert row.last_seen is not None and row.last_seen.replace(tzinfo=UTC) == clock.wall()
    assert (row.agent_version, row.last_flags) == ("0.3.2", ["policy_invalid"])
    assert await _binding_version(db, family) == 3  # one binding: the scalar is stored on it (T-094)


async def test_f4_6_heartbeat_reports_the_latest_policy_of_the_device_child(
    record: RecordHeartbeat, family: Family, seed: Seed, add_policy: AddPolicy
) -> None:
    other = await seed()
    await add_policy(family.child_id, 4)
    await add_policy(family.child_id, 7)
    await add_policy(other.child_id, 9)  # another family's child: never this device's policy
    response = await record(_device(family), _heartbeat(family))
    assert response.latest_policy_version == 7
    assert response.pending_commands == []


async def test_f4_6_heartbeat_without_policy_reports_version_0(record: RecordHeartbeat, family: Family) -> None:
    assert (await record(_device(family), _heartbeat(family))).latest_policy_version == 0


async def test_f4_6_heartbeat_leaves_the_agent_jitter_alone(record: RecordHeartbeat, family: Family) -> None:
    """Only ``next_heartbeat_sec`` is unset, so ``exclude_unset`` keeps it, and only it, off the wire."""
    response = await record(_device(family), _heartbeat(family))
    assert set(response.model_dump(exclude_unset=True)) == {
        "server_time",
        "latest_policy_version",
        "pending_commands",
        "contract",
    }


async def test_f4_6_server_time_is_taken_after_the_commit(
    db: Database, clock: FixedClock, family: Family, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A commit that waited for the write lock must not hand the agent a time from before the wait."""
    commit = SqlUnitOfWork.commit

    async def slow_commit(self: SqlUnitOfWork) -> None:
        await commit(self)
        clock.advance(timedelta(seconds=2))

    monkeypatch.setattr(SqlUnitOfWork, "commit", slow_commit)
    response = await RecordHeartbeat(
        SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), command_signer()
    )(_device(family), _heartbeat(family))
    row = await _row(db, family.device_id)
    assert response.server_time == clock.wall()
    assert row.last_seen is not None and row.last_seen.replace(tzinfo=UTC) == clock.wall() - timedelta(seconds=2)


# --- Audit -----------------------------------------------------------------------------------


async def test_f1_5_newly_raised_clock_tamper_is_audited_once(
    db: Database, record: RecordHeartbeat, family: Family
) -> None:
    await record(_device(family), _heartbeat(family))
    await record(_device(family), _heartbeat(family, flags=["clock_tamper"]))
    await record(_device(family), _heartbeat(family, flags=["clock_tamper", "tray_unavailable"]))
    (row,) = await _tamper_audits(db)
    assert (row.actor_role, row.actor_id, row.ip) == ("system", None, None)
    assert row.target == f"device:{family.device_id}"
    assert (row.old_value, row.new_value) == (None, None)  # the skew is not stored


async def test_f1_5_clock_tamper_on_the_first_heartbeat_is_audited(
    db: Database, record: RecordHeartbeat, family: Family
) -> None:
    await record(_device(family), _heartbeat(family, flags=["clock_tamper"]))
    assert len(await _tamper_audits(db)) == 1


async def test_f1_5_clock_tamper_raised_again_after_the_window_is_audited_again(
    db: Database, clock: FixedClock, family: Family
) -> None:
    """The previous flags come from the table, so a server restart (new use case) changes nothing."""
    for flags in (["clock_tamper"], ["clock_tamper"], []):
        await RecordHeartbeat(
            SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), command_signer()
        )(_device(family), _heartbeat(family, flags=flags))
    clock.advance(CLOCK_TAMPER_AUDIT_WINDOW + timedelta(seconds=1))  # a row exactly one window old still counts
    await RecordHeartbeat(
        SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), command_signer()
    )(_device(family), _heartbeat(family, flags=["clock_tamper"]))
    assert len(await _tamper_audits(db)) == 2


async def test_f1_5_clock_tamper_flapping_audited_at_most_once_per_window(
    db: Database, clock: FixedClock, record: RecordHeartbeat, family: Family
) -> None:
    """A device toggling the flag every heartbeat must not flood the append-only log (review T-012 sec #3)."""
    for i in range(12):
        await record(_device(family), _heartbeat(family, flags=["clock_tamper"] if i % 2 == 0 else []))
        clock.advance(timedelta(seconds=5))
    assert len(await _tamper_audits(db)) == 1


async def test_f1_5_the_window_is_per_device(db: Database, record: RecordHeartbeat, family: Family, seed: Seed) -> None:
    other = await seed()
    await record(_device(family), _heartbeat(family, flags=["clock_tamper"]))
    await record(_device(other), _heartbeat(other, flags=["clock_tamper"]))
    assert len(await _tamper_audits(db)) == 2


async def test_f1_5_other_flags_are_not_audited(db: Database, record: RecordHeartbeat, family: Family) -> None:
    await record(_device(family), _heartbeat(family, flags=["tray_unavailable", "tls_pin_mismatch"]))
    async with db.sessions() as session:
        assert (await session.scalars(select(AuditLog))).all() == []


# --- Refusals --------------------------------------------------------------------------------


async def test_f4_6_heartbeat_for_another_device_is_refused(
    db: Database, record: RecordHeartbeat, family: Family, seed: Seed
) -> None:
    """The device comes from the token; a body naming another device writes nothing (anti-IDOR)."""
    other = await seed()
    with pytest.raises(DeviceMismatch):
        await record(_device(family), _heartbeat(other, flags=["clock_tamper"]))
    for device_id in (family.device_id, other.device_id):
        row = await _row(db, device_id)
        assert (row.last_seen, row.agent_version) == (None, None)
    assert await _tamper_audits(db) == []


async def test_f4_6_heartbeat_of_a_device_revoked_meanwhile_is_refused(
    db: Database, record: RecordHeartbeat, family: Family
) -> None:
    """Revoked between authentication (maybe from the cache) and the write: 401 and nothing stored."""
    async with db.sessions() as session, session.begin():
        await session.execute(update(Device).where(Device.id == family.device_id).values(status="revoked"))
    with pytest.raises(DeviceNotActive):
        await record(_device(family), _heartbeat(family, flags=["clock_tamper"]))
    row = await _row(db, family.device_id)
    assert (row.last_seen, row.agent_version) == (None, None)
    assert await _tamper_audits(db) == []


def test_f4_6_heartbeat_errors_carry_stable_codes() -> None:
    assert (DeviceMismatch().code, DeviceNotActive().code) == ("device_mismatch", "invalid_token")
