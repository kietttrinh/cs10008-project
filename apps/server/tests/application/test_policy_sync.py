"""GetLatestPolicy: the newest signed policy of the device's child, read without the write lock.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.policy_sync import GetLatestPolicy, NoPolicy, PolicyNotModified
from ogk_server.application.ports import DeviceRecord, PolicyRecord
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.repositories import SqlPolicyRepo
from ogk_server.infra.uow import SqlUnitOfWork

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Family, HoldWriteLock, Seed


@pytest.fixture
def get_latest(db: Database, clock: FixedClock) -> GetLatestPolicy:
    return GetLatestPolicy(SqlUnitOfWork(db.read_sessions, clock, read_only=True))


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, child_id=family.child_id, status="active")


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
