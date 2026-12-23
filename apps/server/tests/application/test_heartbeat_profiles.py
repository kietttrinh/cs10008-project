"""RecordHeartbeat with several profiles and idle devices (spec T-012 revision 2, T-084 §3.2, §3.10).

No heartbeat revokes a device: the empty map is only a hint (T-084 §3.10, D10.2 second revision);
the revocation once every signed ``deprovision`` is done comes with ``device_removal`` in T-094.

Most tests drive the use case with a fake ``ProfileBindings`` that returns 0, 1 or 3 children; the
per-binding policy version (T-094) uses the real ``device_profile`` table.

Owner: SV-Server · Task: T-012, T-094
"""

from __future__ import annotations

import os
import uuid
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.protocol.messages import CONTRACT_VERSION, Heartbeat
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.heartbeat import RecordHeartbeat
from ogk_server.application.ports import DeviceRecord
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import AuditLog, Device, DeviceProfile
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, AddSibling, Family, Seed

DEPROVISIONED = "device.deprovisioned"


def command_signer() -> CommandSigner:
    """A signer with a throwaway key: these tests only look at the response, not at the signatures."""
    key = SigningKey("srv-test", Ed25519PrivateKey.generate())
    return CommandSigner(Ed25519PolicySigner(key), AesGcmFieldCipher(os.urandom(32)))


class FakeBindings:
    def __init__(self, *children: uuid.UUID) -> None:
        self.children = children

    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        return self.children


def _use_case(db: Database, clock: FixedClock, *children: uuid.UUID) -> RecordHeartbeat:
    return RecordHeartbeat(SqlUnitOfWork(db.sessions, clock), clock, FakeBindings(*children), command_signer())


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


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
    assert set(response.model_dump(exclude_unset=True)) == {
        "server_time",
        "latest_policy_version",
        "pending_commands",
        "contract",
    }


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


async def _versions(db: Database, device_id: uuid.UUID) -> dict[uuid.UUID, int | None]:
    async with db.sessions() as session:
        rows = await session.execute(
            select(DeviceProfile.child_id, DeviceProfile.last_policy_version).where(
                DeviceProfile.device_id == device_id
            )
        )
        return {cid: version for cid, version in rows}


async def test_f4_1_policy_version_per_binding(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    """T-012 Q7: the map is stored per binding, the scalar only for a one-child PC (else it says who is active)."""
    own = await seed()
    use_case = RecordHeartbeat(
        SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), command_signer()
    )
    await use_case(_device(own), _heartbeat(own, policy_version=4))
    assert await _versions(db, own.device_id) == {own.child_id: 4}  # scalar, one binding
    sibling = await add_sibling(own)
    await use_case(_device(own), _heartbeat(own, policy_version=9))
    assert await _versions(db, own.device_id) == {own.child_id: 4, sibling: None}  # scalar, two bindings: dropped
    stranger = uuid.uuid4()
    hb = _heartbeat(own, active_child_id=sibling, policy_versions={own.child_id: 5, sibling: 7, stranger: 1})
    await use_case(_device(own), hb)
    assert await _versions(db, own.device_id) == {own.child_id: 5, sibling: 7}  # the map; the stranger ignored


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
    assert await _status(db, own.device_id) == "active"


async def test_f4_6_empty_map_from_idle_device_revokes_nothing(db: Database, clock: FixedClock, seed: Seed) -> None:
    """An empty map is only a hint, never an acknowledgement (T-084 §3.10): the device stays active.

    A device leaves the idle state only once every signed ``deprovision`` reports ``done`` (T-094).
    """
    own = await seed()
    use_case = _use_case(db, clock)
    for _ in range(2):
        response = await use_case(_device(own), _heartbeat(own, policy_versions={}))
        assert response.latest_policy_versions == {} and response.pending_commands == []
    assert await _status(db, own.device_id) == "active"
    assert await _audits(db, DEPROVISIONED) == []


async def test_f4_6_bound_or_idle_device_is_never_revoked_by_a_heartbeat(
    db: Database, clock: FixedClock, trio: tuple[Family, Family, Family, Family]
) -> None:
    """With or without a binding, an absent, empty or stale map: no heartbeat revokes a device."""
    own, a, *_ = trio
    for children in ((a.child_id,), ()):
        use_case = _use_case(db, clock, *children)
        for versions in (None, {}, {uuid.uuid4(): 3}):
            await use_case(_device(own), _heartbeat(own, policy_versions=versions))
    assert await _status(db, own.device_id) == "active"
    assert await _audits(db, DEPROVISIONED) == []


async def test_f4_6_every_response_carries_the_contract_marker(
    db: Database, clock: FixedClock, trio: tuple[Family, Family, Family, Family]
) -> None:
    """Single profile, map and idle alike (T-084 §3.2); set explicitly, so ``exclude_unset`` keeps it."""
    own, a, b, _ = trio
    for children, versions in (((a.child_id,), None), ((a.child_id, b.child_id), {}), ((), {})):
        response = await _use_case(db, clock, *children)(_device(own), _heartbeat(own, policy_versions=versions))
        assert response.model_dump(exclude_unset=True)["contract"] == CONTRACT_VERSION
