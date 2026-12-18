"""GetScheduleSettings: the dashboard's read model of the latest quotas and grids (contract B).

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import asyncio
import dataclasses
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from ogk_core.domain.schedule import Schedule
from ogk_server.application.policy_edit import PolicyEdit, default_policy_body, next_body
from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web.schedule_settings import GetScheduleSettings
from ogk_server.web.viewmodels import ScheduleVM, load_schedule

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Family, HoldWriteLock, Seed

NIGHT = Schedule.night_lock()


@pytest.fixture
def settings_of(db: Database, clock: FixedClock) -> GetScheduleSettings:
    return GetScheduleSettings(SqlUnitOfWork(db.read_sessions, clock, read_only=True))


async def _publish(family: Family, add_policy: AddPolicy, version: int, quota: int, budgets: list[dict]) -> None:  # type: ignore[type-arg]
    base = default_policy_body(family.child_id) | {"budgets": budgets, "tz": "Europe/Paris"}
    body = next_body(
        base,
        PolicyEdit(quota, quota + 60, NIGHT, Schedule.all_open()),
        policy_id=uuid.uuid4(),
        version=version,
        issued_at=datetime(2026, 12, 8, 9, 0, tzinfo=UTC),
        display="Mẹ",
    )
    await add_policy(family.child_id, version, body=body)


async def test_f1_2_settings_of_the_latest_policy(
    settings_of: GetScheduleSettings, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed()
    await _publish(family, add_policy, 41, 30, [])
    await _publish(
        family, add_policy, 42, 90, [{"category": "games", "minutes": 45}, {"category": "education", "minutes": None}]
    )
    vm = await settings_of(Actor.parent(family.parent_id), family.child_id)
    assert vm == ScheduleVM(
        child_id=str(family.child_id),
        weekday_b64=NIGHT.to_b64(),
        weekend_b64=Schedule.all_open().to_b64(),
        quota_weekday_min=90,
        quota_weekend_min=150,
        tz="Europe/Paris",
        policy_version=42,
        category_budgets={"games": 45, "education": None},
    )


async def test_f1_2_child_without_a_policy_gets_the_defaults_at_version_0(
    settings_of: GetScheduleSettings, seed: Seed
) -> None:
    family = await seed()
    vm = await settings_of(Actor.parent(family.parent_id), family.child_id)
    open_week = Schedule.all_open().to_b64()
    assert (vm.policy_version, vm.quota_weekday_min, vm.quota_weekend_min) == (0, 1440, 1440)
    assert (vm.weekday_b64, vm.weekend_b64, vm.tz, vm.category_budgets) == (
        open_week,
        open_week,
        "Asia/Ho_Chi_Minh",
        {},
    )
    assert ScheduleVM.__dataclass_fields__["policy_version"].default == 0  # the class default agrees


async def test_f1_2_settings_of_another_parents_child_is_404(
    settings_of: GetScheduleSettings, seed: Seed, add_policy: AddPolicy
) -> None:
    family, stranger = await seed(), await seed()
    await _publish(family, add_policy, 1, 30, [])
    with pytest.raises(NotFound):
        await settings_of(Actor.parent(stranger.parent_id), family.child_id)
    with pytest.raises(NotFound):
        await settings_of(Actor.parent(family.parent_id), uuid.uuid4())


async def test_f1_2_settings_do_not_wait_for_the_write_lock(
    settings_of: GetScheduleSettings, seed: Seed, add_policy: AddPolicy, hold_write_lock: HoldWriteLock
) -> None:
    family = await seed()
    await _publish(family, add_policy, 1, 30, [])
    async with hold_write_lock():
        vm = await asyncio.wait_for(settings_of(Actor.parent(family.parent_id), family.child_id), 2.0)
    assert vm.policy_version == 1


def test_f1_2_read_model_has_the_fields_of_the_contract_b_fixture() -> None:
    """If contract B changes, this fails instead of the page (spec T-020 §3, Contract B)."""
    fixture = dataclasses.asdict(load_schedule())
    assert set(fixture) == {f.name for f in dataclasses.fields(ScheduleVM)}
