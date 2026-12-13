"""RecordHeartbeat with several profiles and idle devices (spec T-012 revision 2, T-084 §3.2, §3.10).

Until T-094 the real bindings are the single-child shim, so these tests drive the use case with a
fake ``ProfileBindings`` that returns 0, 1 or 3 children.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

import pytest
from ogk_core.protocol.messages import Heartbeat
from ogk_server.application.heartbeat import RecordHeartbeat
from ogk_server.application.ports import DeviceRecord
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Family, Seed

DEPROVISIONED = "device.deprovisioned"


class FakeBindings:
    def __init__(self, *children: uuid.UUID) -> None:
        self.children = children

    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        return self.children


def _use_case(db: Database, clock: FixedClock, *children: uuid.UUID) -> RecordHeartbeat:
    return RecordHeartbeat(SqlUnitOfWork(db.sessions, clock), clock, FakeBindings(*children))


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, child_id=family.child_id, status="active")


def _heartbeat(family: Family, **overrides: Any) -> Heartbeat:
    fields: dict[str, Any] = {
        "device_id": family.device_id,
        "agent_version": "0.3.1",
        "policy_version": 2,
        "state": "ACTIVE",
        "used_today_sec": 3600,
        "outbox_len": 0,
        "mono_uptime_sec": 7200,
        "wall_clock_skew_sec": 0,
    }
    return Heartbeat(**(fields | overrides))


async def _status(db: Database, device_id: uuid.UUID) -> str:
    async with db.sessions() as session:
        return (await session.get_one(Device, device_id)).status


async def _audits(db: Database, action: str) -> list[AuditLog]:
    async with db.sessions() as session:
        return list((await session.scalars(select(AuditLog).where(AuditLog.action == action))).all())


@pytest.fixture
async def trio(seed: Seed, add_policy: AddPolicy) -> tuple[Family, Family, Family, Family]:
    """The device's own family plus three children (versions 5, 7 and none) the fake binds to it."""
    own, a, b, c = await seed(), await seed(), await seed(), await seed()
    await add_policy(a.child_id, 5)
    await add_policy(b.child_id, 7)
    return own, a, b, c


# --- single profile: nothing changes ----------------------------------------------------------


async def test_f4_6_single_profile_heartbeat_unchanged(
    db: Database, clock: FixedClock, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed()
    await add_policy(family.child_id, 4)
    response = await _use_case(db, clock, family.child_id)(_device(family), _heartbeat(family))
    assert response.latest_policy_version == 4
    assert set(response.model_dump(exclude_unset=True)) == {"server_time", "latest_policy_version", "pending_commands"}


# --- the map ------------------------------------------------------------------------------------


async def test_f4_6_heartbeat_map_lists_bound_children(
    db: Database, clock: FixedClock, trio: tuple[Family, Family, Family, Family]
) -> None:
    """Every bound child, version 0 when it has no policy; a child the request names but is not bound is ignored."""
    own, a, b, c = trio
    stranger = uuid.uuid4()
    hb = _heartbeat(own, active_child_id=a.child_id, policy_versions={a.child_id: 5, stranger: 99})
    response = await _use_case(db, clock, a.child_id, b.child_id, c.child_id)(_device(own), hb)
    assert response.latest_policy_versions == {a.child_id: 5, b.child_id: 7, c.child_id: 0}
    assert stranger not in (response.latest_policy_versions or {})


async def test_f4_6_map_present_with_one_bound_child_still_answers_the_map(
    db: Database, clock: FixedClock, trio: tuple[Family, Family, Family, Family]
) -> None:
    """Sticky once a second profile existed: also with one entry left (T-084 §3.2)."""
    own, a, *_ = trio
    response = await _use_case(db, clock, a.child_id)(_device(own), _heartbeat(own, policy_versions={a.child_id: 5}))
    assert response.latest_policy_versions == {a.child_id: 5}


async def test_f4_6_latest_version_follows_active_child(
    db: Database, clock: FixedClock, trio: tuple[Family, Family, Family, Family]
) -> None:
    own, a, b, c = trio
    use_case = _use_case(db, clock, a.child_id, b.child_id)
    versions = {a.child_id: 0, b.child_id: 0}
    assert (
        await use_case(_device(own), _heartbeat(own, active_child_id=b.child_id, policy_versions=versions))
    ).latest_policy_version == 7
    # no mapped child is active, or the named child is not bound: 0, never another child's version
    assert (
        await use_case(_device(own), _heartbeat(own, active_child_id=None, policy_versions=versions))
    ).latest_policy_version == 0
    assert (
        await use_case(_device(own), _heartbeat(own, active_child_id=c.child_id, policy_versions=versions))
    ).latest_policy_version == 0


async def test_f4_6_key_absent_means_the_only_bound_child_else_zero(
    db: Database, clock: FixedClock, trio: tuple[Family, Family, Family, Family]
) -> None:
    """Revision 1 behaviour for an agent that sends no ``active_child_id`` key at all."""
    own, a, b, _ = trio
    assert (await _use_case(db, clock, a.child_id)(_device(own), _heartbeat(own))).latest_policy_version == 5
    assert (
        await _use_case(db, clock, a.child_id, b.child_id)(_device(own), _heartbeat(own))
    ).latest_policy_version == 0


async def test_f4_6_heartbeat_map_not_stored(
    db: Database, clock: FixedClock, trio: tuple[Family, Family, Family, Family]
) -> None:
    """Only the scalar ``policy_version`` (the active child's) reaches the device row (PRIVACY)."""
    own, a, b, _ = trio
    hb = _heartbeat(own, policy_version=5, active_child_id=a.child_id, policy_versions={a.child_id: 5, b.child_id: 7})
    await _use_case(db, clock, a.child_id, b.child_id)(_device(own), hb)
    async with db.sessions() as session:
        row = await session.get_one(Device, own.device_id)
    assert row.last_policy_version == 5
    assert str(b.child_id) not in str(row.last_flags)


# --- idle device and deprovisioning -------------------------------------------------------------


async def test_f4_6_idle_device_gets_empty_map(db: Database, clock: FixedClock, seed: Seed) -> None:
    """Zero bindings: always ``{}``, even for a PC that never sent a map; last_seen is still recorded."""
    own = await seed()
    response = await _use_case(db, clock)(_device(own), _heartbeat(own))
    assert response.latest_policy_version == 0 and response.pending_commands == []
    assert response.latest_policy_versions == {}
    assert "latest_policy_versions" in response.model_fields_set
    async with db.sessions() as session:
        assert (await session.get_one(Device, own.device_id)).last_seen is not None
    assert await _status(db, own.device_id) == "active"  # no acknowledgement yet


async def test_f4_6_deprovision_ack_revokes(db: Database, clock: FixedClock, seed: Seed) -> None:
    own = await seed()
    response = await _use_case(db, clock)(_device(own), _heartbeat(own, policy_versions={}))
    assert response.latest_policy_versions == {}
    assert await _status(db, own.device_id) == "revoked"
    (row,) = await _audits(db, DEPROVISIONED)
    assert (row.actor_role, row.actor_id, row.ip) == ("system", None, None)
    assert row.target == f"device:{own.device_id}" and (row.old_value, row.new_value) == (None, None)


async def test_f4_6_empty_map_from_bound_device_is_not_an_ack(
    db: Database, clock: FixedClock, trio: tuple[Family, Family, Family, Family]
) -> None:
    """A bound device with no policy yet also sends ``{}``: it must not be revoked."""
    own, a, *_ = trio
    await _use_case(db, clock, a.child_id)(_device(own), _heartbeat(own, policy_versions={}))
    assert await _status(db, own.device_id) == "active"
    assert await _audits(db, DEPROVISIONED) == []


async def test_f4_6_idle_device_without_or_with_a_stale_map_is_not_revoked(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    """Only a present, empty map acknowledges the clean-up; an absent one or one still naming a child does not."""
    own = await seed()
    use_case = _use_case(db, clock)
    await use_case(_device(own), _heartbeat(own))
    await use_case(_device(own), _heartbeat(own, policy_versions={uuid.uuid4(): 3}))
    assert await _status(db, own.device_id) == "active"
    assert await _audits(db, DEPROVISIONED) == []


async def test_f4_6_deprovision_ack_audits_once(db: Database, clock: FixedClock, seed: Seed) -> None:
    """A second acknowledgement finds the device already revoked: it is refused, nothing more is audited."""
    from ogk_server.application.heartbeat import DeviceNotActive

    own = await seed()
    use_case = _use_case(db, clock)
    await use_case(_device(own), _heartbeat(own, policy_versions={}))
    with pytest.raises(DeviceNotActive):
        await use_case(_device(own), _heartbeat(own, policy_versions={}))
    assert len(await _audits(db, DEPROVISIONED)) == 1
