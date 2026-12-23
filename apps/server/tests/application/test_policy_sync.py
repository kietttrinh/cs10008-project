"""GetLatestPolicy: the newest signed policy of the device's child, read without the write lock.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import asyncio
import uuid
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.policy_sync import ChildIdRequired, GetLatestPolicy, NoPolicy, PolicyNotModified
from ogk_server.application.ports import DeviceRecord, PolicyRecord
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.repositories import SqlPolicyRepo
from ogk_server.infra.uow import SqlUnitOfWork

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Family, HoldWriteLock, Seed


@pytest.fixture
def get_latest(db: Database, clock: FixedClock) -> GetLatestPolicy:
    return GetLatestPolicy(SqlUnitOfWork(db.read_sessions, clock, read_only=True), SqlProfileBindings(db.read_sessions))


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


async def test_f4_6_latest_policy_of_the_device_child(
    get_latest: GetLatestPolicy, seed: Seed, add_policy: AddPolicy
) -> None:
    family, other = await seed(), await seed()
    await add_policy(family.child_id, 1)
    await add_policy(family.child_id, 2, body={"v": 2}, signature=b"s" * 64, kid="srv-2026-12")
    await add_policy(other.child_id, 9)  # another family: never served to this device
    assert await get_latest(_device(family)) == PolicyRecord(2, {"v": 2}, b"s" * 64, "srv-2026-12")


async def test_f4_6_no_policy_yet(get_latest: GetLatestPolicy, seed: Seed, add_policy: AddPolicy) -> None:
    family, other = await seed(), await seed()
    await add_policy(other.child_id, 1)
    with pytest.raises(NoPolicy):
        await get_latest(_device(family))


async def test_f4_6_policy_lookup_does_not_wait_for_the_write_lock(
    get_latest: GetLatestPolicy, seed: Seed, add_policy: AddPolicy, hold_write_lock: HoldWriteLock
) -> None:
    family = await seed()
    await add_policy(family.child_id, 1)
    async with hold_write_lock():
        assert (await asyncio.wait_for(get_latest(_device(family)), 2.0)).version == 1


def test_f4_6_no_policy_has_a_stable_code() -> None:
    assert NoPolicy().code == "no_policy"


async def test_f4_6_up_to_date_agent_gets_the_version_without_the_body(
    get_latest: GetLatestPolicy, seed: Seed, add_policy: AddPolicy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 304 must not load a policy body that can be MBs (review T-012 sec #1): only its version."""
    family = await seed()
    await add_policy(family.child_id, 1)
    await add_policy(family.child_id, 2)

    async def no_body(*_args: object) -> None:
        raise AssertionError("the body was loaded for a 304")

    monkeypatch.setattr(SqlPolicyRepo, "latest", no_body)
    assert await get_latest(_device(family), is_current=lambda version: version == 2) == PolicyNotModified(2)


async def test_f4_6_agent_with_an_older_copy_gets_the_record(
    get_latest: GetLatestPolicy, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed()
    await add_policy(family.child_id, 1)
    await add_policy(family.child_id, 2)
    record = await get_latest(_device(family), is_current=lambda version: version == 1)
    assert isinstance(record, PolicyRecord) and record.version == 2


async def test_f4_6_no_policy_even_if_any_version_counts_as_current(get_latest: GetLatestPolicy, seed: Seed) -> None:
    """``If-None-Match: *`` with no policy is still 404: version 0 is never a policy."""
    family = await seed()
    with pytest.raises(NoPolicy):
        await get_latest(_device(family), is_current=lambda _version: True)


# --- Revision 2: the child is chosen among the device's bindings (spec T-012 §2, T-084 §3.2) ------


class FakeBindings:
    def __init__(self, *children: uuid.UUID) -> None:
        self.children = children

    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        return self.children


def _per_child(db: Database, clock: FixedClock, *children: uuid.UUID) -> GetLatestPolicy:
    return GetLatestPolicy(SqlUnitOfWork(db.read_sessions, clock, read_only=True), FakeBindings(*children))


async def test_f4_6_policy_of_a_named_bound_child(
    db: Database, clock: FixedClock, seed: Seed, add_policy: AddPolicy
) -> None:
    own, a, b = await seed(), await seed(), await seed()
    await add_policy(a.child_id, 3)
    await add_policy(b.child_id, 8)
    use_case = _per_child(db, clock, a.child_id, b.child_id)
    assert (await use_case(_device(own), b.child_id)).version == 8  # type: ignore[union-attr]
    assert (await use_case(_device(own), a.child_id)).version == 3  # type: ignore[union-attr]


async def test_f4_6_policy_unbound_child_is_no_policy(
    db: Database, clock: FixedClock, seed: Seed, add_policy: AddPolicy
) -> None:
    """The answer is the same as for a bound child without a policy: it does not say whether the child exists."""
    own, a, stranger = await seed(), await seed(), await seed()
    await add_policy(stranger.child_id, 1)
    use_case = _per_child(db, clock, a.child_id)
    for child in (stranger.child_id, uuid.uuid4()):
        with pytest.raises(NoPolicy):
            await use_case(_device(own), child)


async def test_f4_6_policy_304_requires_binding(
    db: Database, clock: FixedClock, seed: Seed, add_policy: AddPolicy
) -> None:
    """A matching ``If-None-Match`` is never consulted for an unbound child, so a 304 cannot confirm its version."""
    own, a, stranger = await seed(), await seed(), await seed()
    await add_policy(stranger.child_id, 1)
    asked: list[int] = []

    def always_current(version: int) -> bool:
        asked.append(version)
        return True

    with pytest.raises(NoPolicy):
        await _per_child(db, clock, a.child_id)(_device(own), stranger.child_id, always_current)
    assert asked == []


async def test_f4_6_policy_child_id_required(
    db: Database, clock: FixedClock, seed: Seed, add_policy: AddPolicy
) -> None:
    own, a, b = await seed(), await seed(), await seed()
    await add_policy(a.child_id, 2)
    await add_policy(b.child_id, 2)
    with pytest.raises(ChildIdRequired):
        await _per_child(db, clock, a.child_id, b.child_id)(_device(own))
    with pytest.raises(NoPolicy):  # idle: nothing is bound
        await _per_child(db, clock)(_device(own))
    assert (await _per_child(db, clock, a.child_id)(_device(own))).version == 2  # type: ignore[union-attr]


def test_f4_6_child_id_required_has_a_stable_code() -> None:
    assert ChildIdRequired().code == "child_id_required"
