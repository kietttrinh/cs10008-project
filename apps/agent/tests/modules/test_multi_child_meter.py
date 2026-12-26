"""One screen-time meter that switches between the children of a shared PC.

Owner: SV-Client · Task: T-084
"""

import asyncio
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    BudgetsChanged,
    CommandReceived,
    ForegroundChanged,
    GraceStarted,
    LockRequested,
    PolicyActivated,
    PolicyRejected,
    QuotaWarning,
    StatusChanged,
    UnlockGranted,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.store.state_store import MAX_EXTRA_MINUTES, InMemoryStateStore
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.policy import Policy
from ogk_core.domain.schedule import Schedule

AN, MINH = "child-an", "child-minh"


class Shared:
    """A meter with one state store per child and a record of what it asked the PC to do."""

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), Path("unused"))
        self.bus = EventBus()
        self.gate = EnforcementGate()
        self.gate.open()
        self.stores: dict[str, InMemoryStateStore] = {}
        self.policies = {AN: self.policy(AN, 30), MINH: self.policy(MINH, 2)}
        self.current = True
        self.events: list[object] = []
        for kind in (QuotaWarning, GraceStarted, LockRequested, UnlockGranted, StatusChanged, BudgetsChanged):
            self.bus.subscribe(kind, self._record)
        self.meter = ScreenTimeMeter(
            self.bus,
            self.ctx,
            gate=self.gate,
            store_for=self.store_for,
            policy_of=self.policies.get,
            identity_current=lambda: self.current,
            standalone=False,
            tick_interval_sec=3600,
        )

    def store_for(self, child_id: str) -> InMemoryStateStore:
        return self.stores.setdefault(child_id, InMemoryStateStore())

    async def _record(self, event: object) -> None:
        self.events.append(event)

    def policy(self, child_id: str, quota: int) -> Policy:
        now = self.clock.wall()
        grid = Schedule.all_open()
        return Policy(
            policy_id=f"pol-{child_id}",
            child_id=child_id,
            version=1,
            issued_at=now,
            expires_at=now + timedelta(days=30),
            tz=ZoneInfo("UTC"),
            quota_min_weekday=quota,
            quota_min_weekend=quota,
            schedule_weekday=grid,
            schedule_weekend=grid,
            budgets={"games": 60},
            app_rules=(),
            domain_rules=(),
            category_verdicts={},
            safesearch="strict",
            set_by_display=f"Parent of {child_id}",
            set_by_at=now,
        )

    async def switch(self, child_id: str | None) -> None:
        await self.bus.publish(ActiveProfileChanged(child_id, True))
        if child_id is not None:
            await self.bus.publish(PolicyActivated(self.policies[child_id]))

    async def use(self, seconds: int) -> None:
        for _ in range(seconds):
            self.clock.advance(1)
            await self.bus.publish(UserInput(0))
            await self.meter.tick_once()

    def used(self) -> int:
        return int(self.meter.snapshot()["used_sec"])  # type: ignore[call-overload]

    def seen(self, kind: type) -> list[object]:
        return [event for event in self.events if isinstance(event, kind)]


@pytest.fixture
async def shared() -> AsyncIterator[Shared]:
    shared = Shared()
    await shared.meter.start()
    yield shared
    await shared.meter.stop()


async def test_each_child_keeps_his_own_counter(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.use(10)
    await shared.switch(MINH)
    assert shared.meter.active_child == MINH
    assert shared.used() == 0
    await shared.use(3)
    await shared.switch(AN)
    assert shared.used() == 10
    assert shared.stores[MINH].load().state.used_today_sec == 3  # type: ignore[union-attr]


async def test_no_child_means_no_counting_no_lock_and_no_tray_alert(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.use(5)
    await shared.switch(None)
    shared.events.clear()
    shared.gate.close()
    await shared.use(120)
    assert shared.meter.active_child is None
    assert shared.used() == 0
    assert shared.seen(LockRequested) == []
    assert all("tray_unavailable" not in e.flags for e in shared.seen(StatusChanged))  # type: ignore[attr-defined]
    await shared.switch(AN)
    assert shared.used() == 5


async def test_grace_of_one_child_never_locks_the_other(shared: Shared) -> None:
    await shared.switch(MINH)
    await shared.use(125)  # quota of 2 minutes spent, grace running
    assert shared.seen(GraceStarted)
    await shared.switch(AN)
    shared.events.clear()
    await shared.use(90)
    assert shared.seen(LockRequested) == []
    assert shared.seen(QuotaWarning) == []
    await shared.switch(MINH)
    await shared.use(1)
    assert [e.reason_code for e in shared.seen(LockRequested)] == ["quota_exhausted"]  # type: ignore[attr-defined]


async def test_parent_lock_belongs_to_the_child_it_was_made_for(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.bus.publish(CommandReceived("c1", "lock", {}))
    await shared.switch(MINH)
    shared.events.clear()
    await shared.use(5)
    assert shared.seen(LockRequested) == []
    await shared.switch(AN)
    await shared.use(1)
    assert shared.seen(LockRequested)[0].reason_code == "parent_lock"  # type: ignore[attr-defined]


async def test_budgets_and_policy_of_another_child_are_ignored(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.bus.publish(ForegroundChanged("game.exe", "games"))
    await shared.use(5)
    await shared.switch(MINH)
    await shared.bus.publish(PolicyActivated(shared.policies[AN]))  # a late, stale announcement
    await shared.bus.publish(PolicyRejected("rollback", 1, child_id=AN))
    snapshot = shared.meter.snapshot()
    assert snapshot["quota_sec"] == 120
    assert snapshot["budgets_left"] == {"games": 3600}
    assert snapshot["last_policy_error"] is None


async def test_unconfirmed_console_counts_and_shows_nothing(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.bus.publish(ForegroundChanged("game.exe", "games"))
    await shared.use(5)
    shared.current = False
    shared.events.clear()
    await shared.use(3600)
    assert shared.events == []
    assert shared.used() == 0
    assert shared.meter.today_rows() == []
    assert shared.meter.budget_usage() == {}
    shared.current = True
    assert shared.used() == 5


async def test_a_tick_interrupted_by_a_switch_changes_nothing_for_the_new_child(shared: Shared) -> None:
    await shared.switch(MINH)
    await shared.use(119)
    release, entered = asyncio.Event(), asyncio.Event()

    async def slow(event: GraceStarted) -> None:
        entered.set()
        await release.wait()

    shared.bus.subscribe(GraceStarted, slow)
    shared.clock.advance(2)
    await shared.bus.publish(UserInput(0))
    tick = asyncio.create_task(shared.meter.tick_once())
    await entered.wait()
    await shared.switch(AN)
    shared.events.clear()
    release.set()
    await tick
    assert shared.seen(LockRequested) == []


async def test_grant_minutes_reaches_the_child_who_is_not_at_the_pc(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.use(5)
    await shared.bus.publish(CommandReceived("c1", "lock", {}))
    await shared.switch(MINH)
    shared.events.clear()
    assert await shared.meter.grant_minutes(AN, "c2", 15) == 15
    assert shared.seen(UnlockGranted) == []  # Minh's screen is not touched
    await shared.switch(AN)
    snapshot = shared.meter.snapshot()
    assert snapshot["quota_sec"] == 45 * 60
    assert snapshot["used_sec"] == 5
    shared.events.clear()
    await shared.use(2)
    assert shared.seen(LockRequested) == []  # extra time lifts the parent lock


async def test_grant_minutes_for_a_child_who_never_used_this_pc(shared: Shared) -> None:
    await shared.switch(AN)
    assert await shared.meter.grant_minutes(MINH, "c1", 10) == 10
    await shared.switch(MINH)
    assert shared.meter.snapshot()["quota_sec"] == 12 * 60


async def test_grant_minutes_respects_the_daily_cap_and_the_bounds(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.switch(MINH)
    state = shared.stores[AN].load().state
    assert state is not None
    shared.stores[AN].save(replace(state, extra_minutes_today=MAX_EXTRA_MINUTES - 5))
    assert await shared.meter.grant_minutes(AN, "c1", 30) == 5
    assert await shared.meter.grant_minutes(AN, "c2", 30) == 0
    assert await shared.meter.grant_minutes(AN, "c3", 9999) == 0


async def test_grant_survives_the_new_day_that_the_child_has_not_seen_yet(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.use(60)
    await shared.switch(MINH)
    shared.clock.advance(30 * 3600)  # more than the 20 hours an offline reset needs
    await shared.meter.tick_once()
    assert await shared.meter.grant_minutes(AN, "c1", 15) == 15
    await shared.switch(AN)
    await shared.use(1)
    snapshot = shared.meter.snapshot()
    assert snapshot["used_sec"] == 1
    assert snapshot["quota_sec"] == 45 * 60


async def test_the_daily_reset_still_happens_for_a_child_who_was_away(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.use(60)
    await shared.switch(MINH)
    shared.clock.advance(30 * 3600)
    await shared.meter.tick_once()
    await shared.switch(AN)
    await shared.use(1)
    assert shared.used() == 1


async def test_clear_usage_of_another_child_keeps_his_counters(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.bus.publish(ForegroundChanged("game.exe", "games"))
    await shared.use(5)
    await shared.switch(MINH)
    shared.meter.clear_usage(AN)
    state = shared.stores[AN].load().state
    assert state is not None
    assert state.usage_by_subject == {}
    assert state.used_today_sec == 5


async def test_forget_child_never_writes_his_state_back(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.use(5)
    store = shared.stores[AN]
    saves = len(store.saves)
    shared.meter.forget_child(AN)
    assert shared.meter.active_child is None
    await shared.switch(MINH)
    await shared.meter.stop()
    assert len(store.saves) == saves


async def test_a_switch_while_stopped_is_remembered(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.use(5)
    await shared.meter.stop()
    await shared.switch(MINH)
    await shared.meter.start()
    assert shared.meter.active_child == MINH
    assert shared.meter.snapshot()["quota_sec"] == 120
