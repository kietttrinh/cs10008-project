"""Observe the meter through the event bus, state files and published status."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from ogk_agent.modules import screen_time
from ogk_agent.modules.base import AgentContext
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service.bus_messages import (
    BudgetExhausted,
    BudgetsChanged,
    ClockTamperDetected,
    CommandReceived,
    ForegroundChanged,
    GraceStarted,
    LockRequested,
    OfflineModeChanged,
    PolicyActivated,
    PolicyRejected,
    PowerEvent,
    QuotaWarning,
    ServerContact,
    SessionChanged,
    StatusChanged,
    TrayConnected,
    TrayLost,
    UnlockGranted,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.status import REQUIRED_KEYS, StatusWriter, read_status
from ogk_agent.store.state_store import AgentState, StateStore
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.offline import NORMAL_RULES, EffectiveRules
from ogk_core.domain.policy import Policy
from ogk_core.domain.schedule import Schedule
from structlog.testing import capture_logs

DEGRADED = EffectiveRules("degraded_safe", True, False, "night_only")
ENFORCEMENT = (QuotaWarning, GraceStarted, LockRequested)


class Runtime:
    """Keep real bus and file ports together so each test can focus on one scenario."""

    def __init__(self, root: Path, *, start: datetime | None = None, standalone: bool = True) -> None:
        self.clock = FakeClock(start)
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), root)
        self.bus = EventBus()
        self.gate = EnforcementGate()
        self.gate.attach(self.bus)
        self.state_path = root / "state.json"
        self.store = StateStore(self.state_path)
        self.status_path = root / "status.json"
        self.session_info = FakeSessionInfo(active=1)
        self.rules = NORMAL_RULES
        self.events: list[tuple[float, object]] = []
        self.modules: list[screen_time.ScreenTimeMeter] = []
        self.standalone = standalone
        observed = (*ENFORCEMENT, BudgetExhausted, BudgetsChanged, ClockTamperDetected, StatusChanged, UnlockGranted)
        for event_type in observed:
            self.bus.subscribe(event_type, self.record)

    async def record(self, event: object) -> None:
        self.events.append((self.clock.monotonic(), event))

    async def boot(self, *, interval: float = 3600) -> screen_time.ScreenTimeMeter:
        module = screen_time.ScreenTimeMeter(
            self.bus,
            self.ctx,
            gate=self.gate,
            store=self.store,
            standalone=self.standalone,
            effective_rules=lambda: self.rules,
            session_info=self.session_info,
            status_writer=StatusWriter(self.status_path),
            tick_interval_sec=interval,
        )
        self.modules.append(module)
        await module.start()
        return module

    async def activate(
        self,
        quota: int = 30,
        *,
        weekend_quota: int | None = None,
        tz: str = "UTC",
        schedule: Schedule | None = None,
        budgets: Mapping[str, int | None] | None = None,
        version: int = 1,
    ) -> None:
        now = self.clock.wall()
        grid = schedule or Schedule.all_open()
        await self.bus.publish(
            PolicyActivated(
                Policy(
                    policy_id="policy",
                    child_id="child",
                    version=version,
                    issued_at=now,
                    expires_at=now + timedelta(days=30),
                    tz=ZoneInfo(tz),
                    quota_min_weekday=quota,
                    quota_min_weekend=quota if weekend_quota is None else weekend_quota,
                    schedule_weekday=grid,
                    schedule_weekend=grid,
                    budgets=budgets or {},
                    app_rules=(),
                    domain_rules=(),
                    category_verdicts={},
                    safesearch="strict",
                    set_by_display="Parent",
                    set_by_at=now,
                )
            )
        )

    async def tick(self, seconds: float = 1, *, idle: int | None = 0) -> None:
        self.clock.advance(seconds)
        if idle is not None:
            await self.bus.publish(UserInput(idle))
        await self.modules[-1].tick_once()

    async def use(self, seconds: int) -> None:
        for _ in range(seconds):
            await self.tick()

    def seen[T](self, event_type: type[T]) -> list[T]:
        return [event for _, event in self.events if isinstance(event, event_type)]


@pytest.fixture
async def runtime(tmp_path: Path) -> AsyncIterator[Runtime]:
    runtime = Runtime(tmp_path)
    yield runtime
    for module in reversed(runtime.modules):
        await module.stop()
    runtime.bus.close()


async def test_f1_1_quota_3_minutes_locks_after_grace(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(3)
    await runtime.bus.publish(TrayConnected(1))
    started = runtime.clock.monotonic()
    await runtime.use(179)
    assert not runtime.seen(GraceStarted)
    await runtime.tick()
    assert module.snapshot()["phase"] == "GRACE"
    assert runtime.seen(GraceStarted) == [GraceStarted(60, "quota_exhausted")]
    assert not runtime.seen(LockRequested)
    await runtime.use(60)
    assert module.snapshot()["phase"] == "LOCKED"
    assert runtime.seen(LockRequested) == [LockRequested("quota_exhausted", "Parent")]
    assert [t - started for t, e in runtime.events if isinstance(e, GraceStarted)] == [180]
    assert [t - started for t, e in runtime.events if isinstance(e, LockRequested)] == [240]
    assert runtime.seen(QuotaWarning) == [QuotaWarning(10), QuotaWarning(5), QuotaWarning(1)]


async def test_f1_1_relock_within_1s(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate(1)
    runtime.gate.open()
    await runtime.use(120)
    await runtime.tick()
    assert len(runtime.seen(LockRequested)) == 1
    await runtime.tick()
    assert len(runtime.seen(LockRequested)) == 2
    await runtime.bus.publish(SessionChanged("lock", 1))
    await runtime.bus.publish(SessionChanged("unlock", 1))
    assert runtime.seen(LockRequested) == [LockRequested("quota_exhausted", "Parent")] * 3


async def test_f1_2_closed_slot_locks_within_5s(runtime: Runtime) -> None:
    runtime.clock.w = datetime(2026, 10, 27, 9, 29, 58, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    module = await runtime.boot()
    await runtime.activate(schedule=Schedule.all_open().with_slot(1, 19, False))
    runtime.gate.open()
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 1
    assert not runtime.seen(LockRequested)
    await runtime.tick()
    assert runtime.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")]
    await runtime.tick()
    assert len(runtime.seen(LockRequested)) == 1
    assert module.snapshot()["used_sec"] == 1


async def test_f1_2_policy_tz_not_system_tz(runtime: Runtime) -> None:
    await runtime.boot()
    # The fake wall clock reads 09:00 UTC, while the policy slot is 16:00 in Vietnam.
    await runtime.activate(tz="Asia/Ho_Chi_Minh", schedule=Schedule.all_open().with_slot(1, 32, False))
    runtime.gate.open()
    await runtime.tick()
    assert runtime.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")]


async def test_f1_3_idle_not_counted(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick(idle=301)
    assert module.snapshot()["used_sec"] == 0
    assert module.snapshot()["phase"] == "IDLE"
    await runtime.tick(idle=299)
    assert module.snapshot()["used_sec"] == 1
    await runtime.tick(idle=None)
    assert module.snapshot()["used_sec"] == 1


async def test_f1_3_locked_and_sleep_not_counted(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick()
    await runtime.bus.publish(SessionChanged("lock", 1))
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 1
    await runtime.bus.publish(SessionChanged("unlock", 1))
    await runtime.bus.publish(PowerEvent("suspend"))
    saved = runtime.store.load().state
    assert saved is not None and saved.used_today_sec == 1
    await runtime.tick(300, idle=None)
    runtime.clock.advance(300)
    await runtime.bus.publish(PowerEvent("resume"))
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 2


async def test_f1_3_resume_reanchors_even_if_suspend_was_missed(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick()
    runtime.clock.advance(300)
    await runtime.bus.publish(PowerEvent("resume"))
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 2


async def test_f1_3_stale_tray_input_is_idle(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick(idle=None)
    assert module.snapshot()["used_sec"] == 0
    await runtime.tick()
    for _ in range(14):
        await runtime.tick(idle=None)
    assert module.snapshot()["used_sec"] == 15
    await runtime.tick(idle=None)
    assert module.snapshot()["used_sec"] == 15
    assert module.snapshot()["phase"] == "IDLE"


async def test_f1_4_warnings_once(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate(11)
    runtime.gate.open()
    await runtime.use(610)
    await runtime.bus.publish(CommandReceived("extra", "add_minutes", {"minutes": 11}))
    await runtime.use(660)
    expected = [QuotaWarning(10), QuotaWarning(5), QuotaWarning(1)]
    assert runtime.seen(QuotaWarning) == expected
    await runtime.bus.publish(ServerContact(runtime.clock.wall() + timedelta(days=1)))
    await runtime.use(610)
    assert runtime.seen(QuotaWarning) == expected * 2


async def test_f1_5_clock_back_3h_no_gain(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    runtime.gate.open()  # a tray that stays hidden would add its own "tray_unavailable" flag
    await runtime.use(120)
    before = module.snapshot()
    runtime.clock.w -= timedelta(hours=3)
    await runtime.use(4)
    assert module.snapshot()["used_sec"] == 124
    assert module.snapshot()["remaining_sec"] <= before["remaining_sec"]
    tamper = frozenset({"clock_tamper"})
    assert runtime.seen(StatusChanged) == [StatusChanged(tamper, None)]
    assert runtime.seen(ClockTamperDetected) == [ClockTamperDetected(-10800)]
    runtime.clock.w += timedelta(hours=3)
    await runtime.tick()
    assert runtime.seen(StatusChanged)[-1] == StatusChanged(frozenset(), None)
    runtime.clock.w -= timedelta(hours=3)
    await runtime.tick()
    assert runtime.seen(ClockTamperDetected) == [ClockTamperDetected(-10800)] * 2


async def test_f1_5_forward_does_not_reset_day(runtime: Runtime) -> None:
    runtime.standalone = False
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use(10)
    runtime.clock.w += timedelta(days=2)
    await module.stop()
    # A new process anchors to the changed wall clock but still knows the old accounting day.
    runtime.ctx = AgentContext(runtime.clock, TrustedTime(runtime.clock), runtime.ctx.data_dir)
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 11
    await runtime.bus.publish(ServerContact(runtime.clock.wall()))
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 1


async def test_f1_5_forward_clock_locks_at_server_bedtime(tmp_path: Path) -> None:
    bedtime = datetime(2026, 10, 27, 16, tzinfo=UTC)
    runtime = Runtime(tmp_path, start=bedtime + timedelta(hours=12), standalone=False)
    module = await runtime.boot()
    try:
        await runtime.activate(tz="Asia/Ho_Chi_Minh", schedule=Schedule.night_lock())
        runtime.gate.open()
        await runtime.tick()
        assert not runtime.seen(LockRequested)

        for seconds in (1, 2, 3):
            await runtime.bus.publish(ServerContact(bedtime + timedelta(seconds=seconds)))
            await runtime.tick()

        assert runtime.seen(LockRequested)[:1] == [LockRequested("schedule_closed", "Parent")]
        assert runtime.seen(ClockTamperDetected) == [ClockTamperDetected(43200)]
    finally:
        await module.stop()


async def test_f1_5_forward_clock_corrects_saved_time_after_restart(tmp_path: Path) -> None:
    bedtime = datetime(2026, 10, 27, 16, tzinfo=UTC)
    inflated = bedtime + timedelta(hours=12)
    original = Runtime(tmp_path, start=inflated, standalone=False)
    original_module = await original.boot()
    await original_module.stop()
    saved = original.store.load().state
    assert saved is not None and saved.last_trusted_time == inflated

    restarted = Runtime(tmp_path, start=bedtime, standalone=False)
    module = await restarted.boot()
    try:
        assert restarted.ctx.trusted_time.now() == inflated
        await restarted.activate(tz="Asia/Ho_Chi_Minh", schedule=Schedule.night_lock())
        restarted.gate.open()
        await restarted.bus.publish(ServerContact(bedtime))
        await restarted.tick()
        assert restarted.ctx.trusted_time.now() == bedtime + timedelta(seconds=1)
        assert restarted.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")]
    finally:
        await module.stop()


@pytest.mark.parametrize("weekend_quota", [2, 20])
async def test_f1_5_forward_clock_correction_across_midnight_preserves_quota(
    tmp_path: Path, weekend_quota: int
) -> None:
    midnight = datetime(2026, 10, 30, 17, tzinfo=UTC)
    server_time = midnight - timedelta(seconds=3)
    inflated = server_time + timedelta(hours=12)
    runtime = Runtime(tmp_path, start=inflated, standalone=False)
    runtime.store.save(AgentState(1, inflated, inflated.date(), 240, {"games": 10}, 120, (10,), 2))
    module = await runtime.boot()
    try:
        await runtime.activate(8, weekend_quota=weekend_quota, tz="Asia/Ho_Chi_Minh", budgets={"games": 1})
        runtime.gate.open()
        await runtime.bus.publish(ServerContact(server_time))
        await runtime.tick()
        assert runtime.ctx.trusted_time.now() == server_time + timedelta(seconds=1)
        assert module.snapshot()["quota_sec"] == (8 + 2) * 60
        assert module.snapshot()["used_sec"] == 241
        assert module.snapshot()["budgets_left"] == {"games": 50}
        assert runtime.seen(QuotaWarning) == []
        assert runtime.seen(BudgetsChanged) == []

        await runtime.bus.publish(ServerContact(midnight - timedelta(seconds=2)))
        await runtime.tick()
        await runtime.bus.publish(ServerContact(midnight))
        await runtime.tick()
        assert module.snapshot()["used_sec"] == 1
        assert module.snapshot()["quota_sec"] == weekend_quota * 60
        assert module.snapshot()["budgets_left"] == {"games": 60}
        await runtime.bus.publish(ServerContact(midnight + timedelta(seconds=1)))
        await runtime.tick()
        assert module.snapshot()["used_sec"] == 2
        assert runtime.seen(BudgetsChanged) == [BudgetsChanged(frozenset())]
    finally:
        await module.stop()


async def test_f1_5_correction_before_the_policy_arrives_keeps_todays_usage(tmp_path: Path) -> None:
    server_time = datetime(2026, 10, 30, 18, tzinfo=UTC)  # 01:00 on the 31st in Vietnam
    local_day = server_time.date() + timedelta(days=1)
    inflated = server_time + timedelta(hours=12)
    runtime = Runtime(tmp_path, start=inflated, standalone=False)
    runtime.store.save(AgentState(1, inflated, local_day, 240, {}, 120, (), 0))
    module = await runtime.boot()
    try:
        await runtime.bus.publish(ServerContact(server_time))  # no policy yet: the time zone is unknown
        await runtime.activate(8, tz="Asia/Ho_Chi_Minh")
        runtime.gate.open()
        await runtime.bus.publish(ServerContact(server_time + timedelta(seconds=1)))
        await runtime.tick()
        assert module.snapshot()["used_sec"] == 241
    finally:
        await module.stop()


async def test_f1_5_deferred_day_correction_is_applied_and_saved_with_the_policy(tmp_path: Path) -> None:
    server_time = datetime(2026, 10, 30, 12, tzinfo=UTC)
    inflated = server_time + timedelta(days=2)
    runtime = Runtime(tmp_path, start=inflated, standalone=False)
    runtime.store.save(AgentState(1, inflated, inflated.date(), 240, {}, 120, (), 0))
    module = await runtime.boot()
    try:
        await runtime.bus.publish(ServerContact(server_time))
        await runtime.activate(8, tz="Asia/Ho_Chi_Minh")
        saved = runtime.store.load().state
        assert saved is not None
        assert (saved.day, saved.used_today_sec) == (server_time.date(), 240)
    finally:
        await module.stop()


async def test_module_restart_reads_corrected_time_before_periodic_save(runtime: Runtime) -> None:
    server_time = runtime.clock.wall()
    inflated = server_time + timedelta(days=1)
    runtime.store.save(AgentState(1, inflated, inflated.date(), 120, {}, 120, (10,), 2))
    module = await runtime.boot()
    await runtime.activate()  # the policy's time zone decides which day it is
    await runtime.bus.publish(ServerContact(server_time))

    # Check the save before a tick or shutdown can write it.
    saved = runtime.store.load().state
    assert saved == AgentState(1, server_time, server_time.date(), 120, {}, 120, (10,), 2)
    await module.stop()
    await module.start()
    assert runtime.ctx.trusted_time.now() == server_time
    assert module.snapshot()["used_sec"] == 120


async def test_small_backward_sync_saves_time_without_changing_the_day(runtime: Runtime) -> None:
    inflated = datetime(2026, 10, 31, tzinfo=UTC)
    server_time = inflated - timedelta(seconds=TrustedTime.TAMPER_THRESHOLD)
    runtime.store.save(AgentState(1, inflated, inflated.date(), 120, {}, 120))
    await runtime.boot()

    await runtime.bus.publish(ServerContact(server_time))

    assert runtime.store.load().state == AgentState(1, server_time, inflated.date(), 120, {}, 120)


async def test_delayed_pre_midnight_contact_cannot_repeat_a_daily_reset(runtime: Runtime) -> None:
    runtime.standalone = False
    midnight = datetime(2026, 10, 31, tzinfo=UTC)
    runtime.clock.w = midnight - timedelta(seconds=5)
    runtime.ctx = AgentContext(runtime.clock, TrustedTime(runtime.clock), runtime.ctx.data_dir)
    module = await runtime.boot()
    await runtime.activate()
    await runtime.bus.publish(ServerContact(runtime.clock.wall()))
    await runtime.use(4)
    delayed = ServerContact(midnight - timedelta(seconds=6))
    runtime.clock.advance(2)
    await runtime.bus.publish(delayed)
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 3
    assert runtime.seen(BudgetsChanged) == [BudgetsChanged(frozenset())]

    await runtime.bus.publish(ServerContact(midnight + timedelta(seconds=2)))
    await runtime.bus.publish(delayed)
    await runtime.use(7)
    assert module.snapshot()["used_sec"] == 10
    assert runtime.seen(BudgetsChanged) == [BudgetsChanged(frozenset())]


async def test_f1_5_standalone_day_resets_at_midnight_in_policy_tz(runtime: Runtime) -> None:
    runtime.clock.w = datetime(2026, 10, 30, 16, 59, 58, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    module = await runtime.boot()
    await runtime.activate(tz="Asia/Ho_Chi_Minh", weekend_quota=40, budgets={"games": 1})
    await runtime.bus.publish(ForegroundChanged("sample.exe", "games"))
    await runtime.tick()
    assert module.snapshot()["quota_sec"] == 1800
    assert module.snapshot()["budgets_left"] == {"games": 59}
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 1
    assert module.snapshot()["quota_sec"] == 2400
    assert module.snapshot()["budgets_left"] == {"games": 59}
    assert runtime.seen(BudgetsChanged)[-1] == BudgetsChanged(frozenset())
    await module.stop()
    saved = runtime.store.load().state
    assert saved is not None and saved.day.isoformat() == "2026-10-31" and saved.mono_since_reset_sec == 0


async def test_f1_5_reboot_resumes_counter(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 1})
    await runtime.bus.publish(ForegroundChanged("sample.exe", "games"))
    await runtime.use(32)
    periodic = runtime.store.load().state
    assert periodic is not None and periodic.used_today_sec == 30 and periodic.mono_since_reset_sec == 30
    await module.stop()
    saved = runtime.store.load().state
    assert saved is not None and saved.used_today_sec == 32 and saved.mono_since_reset_sec == 32
    runtime.clock.w -= timedelta(hours=3)
    runtime.ctx = AgentContext(runtime.clock, TrustedTime(runtime.clock), runtime.ctx.data_dir)
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 1})
    assert module.snapshot()["used_sec"] == 32
    assert module.snapshot()["budgets_left"] == {"games": 28}
    assert runtime.ctx.trusted_time.now() >= saved.last_trusted_time


async def test_f1_5_corrupt_state_is_safe(runtime: Runtime) -> None:
    runtime.state_path.write_text("{", encoding="utf-8")
    module = await runtime.boot()
    await runtime.activate()
    assert runtime.seen(StatusChanged) == [StatusChanged(frozenset({"state_corrupt"}), None)]
    await runtime.tick()
    assert module.snapshot()["remaining_sec"] == 0
    assert module.snapshot()["phase"] == "LOCKED"


async def test_f1_5_tampered_state_flagged_and_clamped(runtime: Runtime) -> None:
    now = runtime.clock.wall()
    runtime.store.save(AgentState(1, now, now.date(), 90000, {"games": -10}, -1))
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 1})
    assert module.snapshot()["used_sec"] == 86400
    assert module.snapshot()["budgets_left"] == {"games": 60}
    assert runtime.seen(StatusChanged) == [StatusChanged(frozenset({"state_tampered"}), None)]


async def test_f1_6_budget_exhaustion_publishes_budgets_changed(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 1, "education": 2})
    await runtime.bus.publish(ForegroundChanged("sample.exe", "games"))
    await runtime.use(59)
    assert not runtime.seen(BudgetExhausted)
    await runtime.use(2)
    assert runtime.seen(BudgetExhausted) == [BudgetExhausted("games")]
    assert runtime.seen(BudgetsChanged) == [BudgetsChanged(frozenset({"games"}))]
    assert module.snapshot()["budgets_left"] == {"games": 0, "education": 120}


async def test_nt1_no_lock_when_gate_closed(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(1)
    await runtime.use(45)
    assert module.snapshot()["used_sec"] == 45
    await runtime.use(75)
    assert module.snapshot()["used_sec"] == 120
    await runtime.bus.publish(CommandReceived("lock", "lock", {}))
    # The parent lock is remembered, but nothing is sent while the tray is not visible.
    assert all(not runtime.seen(event_type) for event_type in ENFORCEMENT)
    await runtime.bus.publish(TrayConnected(1))
    await runtime.tick()
    assert runtime.seen(QuotaWarning) == [QuotaWarning(10), QuotaWarning(5), QuotaWarning(1)]
    assert runtime.seen(LockRequested) == [LockRequested("parent_lock", "Parent")]
    await runtime.bus.publish(TrayLost())
    await runtime.use(3)
    assert len(runtime.seen(LockRequested)) == 1


async def test_nt1_grace_waits_for_the_gate_even_after_warnings_were_sent(runtime: Runtime) -> None:
    """The grace notice needs a visible tray too: with the gate closed it is held back, then released."""
    module = await runtime.boot()
    await runtime.activate(2)
    runtime.gate.open()
    await runtime.use(100)  # all three warnings are out; 20 s of quota remain
    assert runtime.seen(QuotaWarning) == [QuotaWarning(10), QuotaWarning(5), QuotaWarning(1)]
    await runtime.bus.publish(TrayLost())
    await runtime.use(25)  # the quota runs out while nobody can see a notice
    assert module.snapshot()["phase"] == "GRACE"
    assert not runtime.seen(GraceStarted)
    await runtime.bus.publish(TrayConnected(1))
    await runtime.tick()
    assert len(runtime.seen(GraceStarted)) == 1


async def test_f4_7_soft_quota_only_warns(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(1)
    runtime.gate.open()
    runtime.rules = DEGRADED
    await runtime.bus.publish(OfflineModeChanged("degraded_safe"))
    await runtime.use(125)
    assert module.snapshot()["phase"] == "ACTIVE"
    assert module.snapshot()["used_sec"] == 125
    assert runtime.seen(QuotaWarning) == [QuotaWarning(10), QuotaWarning(5), QuotaWarning(1)]
    assert not runtime.seen(GraceStarted)
    assert not runtime.seen(LockRequested)


async def test_f4_7_night_only_locks_at_night(runtime: Runtime) -> None:
    runtime.clock.w = datetime(2026, 10, 27, 21, 59, 58, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    module = await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    runtime.rules = DEGRADED
    runtime.gate.open()
    await runtime.tick()
    assert not runtime.seen(LockRequested)
    await runtime.tick()
    assert runtime.seen(LockRequested) == [LockRequested("degraded_night", "Parent")]
    assert module.snapshot()["used_sec"] == 1


async def test_f4_6_session_codes_drive_counting(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.bus.publish(SessionChanged("lock", 2))
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 1
    for locked, unlocked in (("lock", "unlock"), ("logoff", "logon"), ("console_disconnect", "logon")):
        before = module.snapshot()["used_sec"]
        await runtime.bus.publish(SessionChanged(locked, 1))
        await runtime.tick()
        assert module.snapshot()["used_sec"] == before
        await runtime.bus.publish(SessionChanged(unlocked, 1))
        await runtime.tick()
        assert module.snapshot()["used_sec"] == before + 1


async def test_f1_x_add_time_command_extends_quota(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(1)
    runtime.gate.open()
    await runtime.use(60)
    assert module.snapshot()["phase"] == "GRACE"
    for invalid in (True, 0, 241, "2", None):
        await runtime.bus.publish(CommandReceived("bad", "add_minutes", {"minutes": invalid}))
    assert module.snapshot()["quota_sec"] == 60
    await runtime.bus.publish(CommandReceived("add", "add_minutes", {"minutes": 2}))
    assert module.snapshot()["remaining_sec"] == 120
    assert module.snapshot()["phase"] == "ACTIVE"
    await runtime.bus.publish(CommandReceived("unlock", "unlock", {}))
    assert runtime.seen(UnlockGranted) == [UnlockGranted("unlock")]
    await runtime.activate(2, version=2)
    assert module.snapshot()["remaining_sec"] == 1080
    assert module.snapshot()["used_sec"] == 60
    await runtime.bus.publish(CommandReceived("lock", "lock", {}))
    assert runtime.seen(LockRequested) == [LockRequested("parent_lock", "Parent")]


async def test_restart_does_not_double_subscribe(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(10)
    await module.start()
    await module.stop()
    before = runtime.state_path.read_bytes()
    await module.stop()
    assert runtime.state_path.read_bytes() == before
    await runtime.bus.publish(CommandReceived("ignored", "unlock", {}))
    await module.start()
    await runtime.activate(10)
    await runtime.bus.publish(CommandReceived("once", "unlock", {"minutes": 1}))
    assert runtime.seen(UnlockGranted) == [UnlockGranted("once")]
    assert module.snapshot()["quota_sec"] == 660


async def test_save_failure_does_not_stop_the_module(
    runtime: Runtime,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(_state: AgentState) -> None:
        raise OSError("Cannot write")

    monkeypatch.setattr(runtime.store, "save", fail)
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick(31)
    await runtime.bus.publish(PowerEvent("suspend"))
    await runtime.bus.publish(PowerEvent("resume"))
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 6
    assert (await module.health()).ok


async def test_status_file_written_with_allowed_keys_only(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 1, "education": None}, version=7)
    await runtime.bus.publish(ForegroundChanged("sample.exe", "games"))
    await runtime.use(4)
    assert not runtime.status_path.exists()
    await runtime.tick()
    status = read_status(runtime.status_path)
    assert status.keys() == REQUIRED_KEYS | {"updated_at"}
    assert status["policy_version"] == 7
    assert status["budgets_left"] == {"games": 55}
    assert status["used_sec"] == 5
    assert "sample.exe" not in runtime.status_path.read_text(encoding="utf-8")
    assert set(module.snapshot()) == REQUIRED_KEYS


async def test_no_policy_counts_without_enforcement(runtime: Runtime) -> None:
    runtime.gate.open()
    module = await runtime.boot()
    await runtime.use(3)
    assert module.snapshot()["used_sec"] == 3
    assert not runtime.events
    await runtime.activate(1)
    assert module.snapshot()["remaining_sec"] == 57


async def test_reopening_gate_releases_pending_grace_and_schedule_lock(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate(1)
    await runtime.use(60)
    assert not runtime.seen(GraceStarted)
    await runtime.bus.publish(TrayConnected(1))
    await runtime.tick()
    assert runtime.seen(GraceStarted) == [GraceStarted(60, "quota_exhausted")]
    await runtime.activate(1, schedule=Schedule.all_closed(), version=2)
    await runtime.tick()
    await runtime.bus.publish(TrayLost())
    await runtime.bus.publish(TrayConnected(1))
    await runtime.tick()
    assert runtime.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")] * 2


async def test_connected_offline_day_resets_after_accumulated_monotonic_time(runtime: Runtime) -> None:
    runtime.standalone = False
    runtime.clock.w += timedelta(days=1)
    runtime.ctx = AgentContext(runtime.clock, TrustedTime(runtime.clock), runtime.ctx.data_dir)
    now = runtime.clock.wall()
    runtime.store.save(AgentState(1, now - timedelta(days=1), now.date() - timedelta(days=1), 120, {}, 71998))
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 121
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 1


async def test_stop_after_failed_start_has_no_save(runtime: Runtime, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_load() -> None:
        raise OSError("Store unavailable")

    monkeypatch.setattr(runtime.store, "load", fail_load)
    with pytest.raises(OSError, match="Store unavailable"):
        await runtime.boot()
    module = runtime.modules[-1]
    await module.stop()
    report = await module.health()
    assert not report.ok and report.code == "tick_stopped"
    assert not runtime.state_path.exists()


async def test_restart_waits_for_fresh_input_after_missing_resume(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick()
    await runtime.bus.publish(SessionChanged("lock", 1))
    await runtime.bus.publish(PowerEvent("suspend"))
    await module.stop()
    await runtime.bus.publish(PowerEvent("resume"))
    await runtime.bus.publish(SessionChanged("unlock", 1))
    await module.start()
    await runtime.tick(idle=None)
    assert module.snapshot()["used_sec"] == 1
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 2


async def test_zero_budget_remains_exhausted_after_reset(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate(budgets={"games": 0})
    assert runtime.seen(BudgetsChanged) == [BudgetsChanged(frozenset({"games"}))]
    await runtime.bus.publish(ServerContact(runtime.clock.wall() + timedelta(days=1)))
    await runtime.tick()
    assert runtime.seen(BudgetsChanged)[1:] == [
        BudgetsChanged(frozenset()),
        BudgetsChanged(frozenset({"games"})),
    ]


async def test_ticker_survives_a_tick_exception(runtime: Runtime) -> None:
    first_tick = asyncio.Event()
    next_tick = asyncio.Event()

    def rules() -> EffectiveRules:
        if not first_tick.is_set():
            first_tick.set()
            raise RuntimeError("Private rule details")
        next_tick.set()
        return NORMAL_RULES

    module = screen_time.ScreenTimeMeter(
        runtime.bus,
        runtime.ctx,
        gate=runtime.gate,
        store=runtime.store,
        standalone=True,
        effective_rules=rules,
        tick_interval_sec=0,
    )
    runtime.modules.append(module)
    with capture_logs() as logs:
        await module.start()
        async with asyncio.timeout(1):
            await first_tick.wait()
            assert (await module.health()).ok
            await next_tick.wait()
        assert (await module.health()).ok
    assert logs == [{"event": "screen_time_tick_failed", "log_level": "error"}]


async def test_ticker_continues_after_save_and_bus_handler_failures(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    save_failed = asyncio.Event()

    def fail_save(_state: AgentState) -> None:
        save_failed.set()
        raise OSError("Private file details")

    async def fail_lock_handler(_event: LockRequested) -> None:
        raise RuntimeError("Private handler details")

    observed: asyncio.Queue[LockRequested] = asyncio.Queue()
    runtime.bus.subscribe(LockRequested, fail_lock_handler)
    runtime.bus.subscribe(LockRequested, observed.put)
    monkeypatch.setattr(runtime.store, "save", fail_save)

    with capture_logs() as logs:
        module = await runtime.boot(interval=0)
        await runtime.activate(schedule=Schedule.all_closed())
        runtime.gate.open()
        runtime.clock.advance(30)
        async with asyncio.timeout(1):
            await save_failed.wait()
            assert await observed.get() == LockRequested("schedule_closed", "Parent")
        runtime.clock.advance(2)
        async with asyncio.timeout(1):
            assert await observed.get() == LockRequested("schedule_closed", "Parent")
        assert (await module.health()).ok
    assert [log["event"] for log in logs] == ["bus_handler_failed", "state_save_failed", "bus_handler_failed"]
    assert "Private" not in repr(logs)


async def test_restart_preserves_lock_without_new_grace(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(1)
    runtime.gate.open()
    await runtime.use(120)
    assert runtime.seen(LockRequested) == [LockRequested("quota_exhausted", "Parent")]
    await module.stop()
    await module.start()
    assert module.snapshot()["phase"] == "LOCKED"
    await module.stop()

    runtime.events.clear()
    restarted = await runtime.boot()
    await runtime.activate(1)
    assert restarted.snapshot()["phase"] == "LOCKED"
    await runtime.tick()
    assert runtime.seen(LockRequested) == [LockRequested("quota_exhausted", "Parent")]
    assert not runtime.seen(GraceStarted)
    assert not runtime.seen(QuotaWarning)


async def test_restart_keeps_prior_warnings_while_quota_remains(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(11)
    runtime.gate.open()
    await runtime.use(70)
    assert runtime.seen(QuotaWarning) == [QuotaWarning(10)]
    await module.stop()

    await runtime.boot()
    await runtime.activate(11)
    await runtime.use(300)
    assert runtime.seen(QuotaWarning) == [QuotaWarning(10), QuotaWarning(5)]


async def test_restart_keeps_granted_minutes_until_day_reset(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(1)
    runtime.gate.open()
    await runtime.use(120)
    await runtime.bus.publish(CommandReceived("extra", "add_minutes", {"minutes": 10}))
    await runtime.use(5)
    await module.stop()

    restarted = await runtime.boot()
    await runtime.activate(1)
    assert restarted.snapshot()["remaining_sec"] == 595
    await runtime.bus.publish(ServerContact(runtime.clock.wall() + timedelta(days=1)))
    await runtime.tick()
    assert restarted.snapshot()["quota_sec"] == 60
    assert restarted.snapshot()["used_sec"] == 1


@pytest.mark.parametrize(("minutes_before_midnight", "expected_used"), [(11, 11), (1, 1)])
async def test_only_recent_server_contact_confirms_midnight(
    runtime: Runtime, minutes_before_midnight: int, expected_used: int
) -> None:
    runtime.standalone = False
    midnight = datetime(2026, 10, 31, tzinfo=UTC)
    runtime.clock.w = midnight - timedelta(minutes=minutes_before_midnight, seconds=10)
    runtime.ctx.trusted_time.sync(runtime.clock.wall())
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use(10)
    await runtime.bus.publish(ServerContact(runtime.clock.wall()))
    await runtime.tick(minutes_before_midnight * 60 - 1, idle=None)
    await runtime.tick()
    assert module.snapshot()["used_sec"] == expected_used
    await module.stop()
    saved = runtime.store.load().state
    expected_day = midnight.date() if expected_used == 1 else (midnight - timedelta(days=1)).date()
    assert saved is not None and saved.day == expected_day


async def test_offline_friday_quota_survives_saturday_policy_activation_and_restore(runtime: Runtime) -> None:
    runtime.standalone = False
    runtime.clock.w = datetime(2026, 10, 30, 16, 59, 59, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.wall())
    module = await runtime.boot()
    await runtime.activate(1, weekend_quota=10, tz="Asia/Ho_Chi_Minh")
    await runtime.tick()
    await runtime.activate(
        2,
        weekend_quota=10,
        tz="Asia/Ho_Chi_Minh",
        schedule=Schedule.all_open().with_slot(5, 0, False),
        version=2,
    )
    assert module.snapshot()["quota_sec"] == 120
    runtime.gate.open()
    await runtime.tick()
    assert runtime.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")]
    await module.stop()
    await module.start()
    assert module.snapshot()["quota_sec"] == 120


async def test_policy_rejection_and_activation_update_status(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.bus.publish(PolicyRejected("bad_signature", 2))
    assert module.snapshot()["last_policy_error"] == "bad_signature"
    await runtime.tick(5)
    assert read_status(runtime.status_path)["last_policy_error"] == "bad_signature"
    assert runtime.seen(StatusChanged) == [StatusChanged(frozenset(), "bad_signature")]
    await runtime.activate(version=3)
    assert module.snapshot()["last_policy_error"] is None
    await runtime.tick(5)
    assert read_status(runtime.status_path)["last_policy_error"] is None
    assert runtime.seen(StatusChanged)[-1] == StatusChanged(frozenset(), None)


async def test_suspend_defers_grace_and_due_quota_lock(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate(1)
    await runtime.use(60)
    await runtime.bus.publish(PowerEvent("suspend"))
    runtime.gate.open()
    await runtime.tick(idle=None)
    assert not runtime.seen(GraceStarted)
    await runtime.tick(60, idle=None)
    assert not runtime.seen(LockRequested)
    await runtime.bus.publish(PowerEvent("resume"))
    await runtime.tick(idle=None)
    assert runtime.seen(LockRequested) == [LockRequested("quota_exhausted", "Parent")]


async def test_parent_lock_command_waits_for_resume(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await runtime.bus.publish(PowerEvent("suspend"))
    await runtime.bus.publish(CommandReceived("lock", "lock", {}))
    assert not runtime.seen(LockRequested)
    await runtime.bus.publish(PowerEvent("resume"))
    await runtime.tick(idle=None)
    assert runtime.seen(LockRequested) == [LockRequested("parent_lock", "Parent")]


async def test_console_connect_does_not_unlock_session(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.bus.publish(SessionChanged("lock", 1))
    await runtime.bus.publish(SessionChanged("console_connect", 1))
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 0
    await runtime.bus.publish(SessionChanged("unlock", 1))
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 1


async def test_all_64_configured_budget_counters_survive_restart(runtime: Runtime) -> None:
    module = await runtime.boot()
    budgets = {f"group_{i}": 1 for i in range(64)}
    await runtime.activate(budgets=budgets)
    await runtime.bus.publish(ForegroundChanged("sample.exe", "group_9"))
    await runtime.use(60)
    await runtime.bus.publish(ForegroundChanged("sample.exe", "aaa"))
    await runtime.tick()
    await runtime.bus.publish(ForegroundChanged("sample.exe", "bbb"))
    await runtime.tick()
    await module.stop()

    loaded = runtime.store.load()
    assert loaded.state is not None and not loaded.clamped
    assert loaded.state.budgets_used == {**dict.fromkeys(budgets, 0), "group_9": 60}
    restarted = await runtime.boot()
    await runtime.activate(budgets=budgets)
    assert "group_9" in runtime.seen(BudgetsChanged)[-1].exhausted
    assert restarted.snapshot()["used_sec"] == 62


async def test_implausible_saved_dates_do_not_break_policy_activation(runtime: Runtime) -> None:
    saved = datetime(9999, 12, 31, 23, 59, tzinfo=UTC)
    runtime.store.save(AgentState(1, saved, saved.date(), 0, {}, 0))
    module = await runtime.boot()
    await runtime.activate(tz="Asia/Ho_Chi_Minh")
    assert module.snapshot()["policy_version"] == 1
    assert module.snapshot()["flags"] == ["state_corrupt"]
    assert module.snapshot()["remaining_sec"] == 0
    assert module.snapshot()["phase"] == "LOCKED"


async def test_total_extra_minutes_keep_the_same_limit_before_and_after_restart(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(1)
    for number in range(7):
        await runtime.bus.publish(CommandReceived(str(number), "add_minutes", {"minutes": 240}))
    assert module.snapshot()["quota_sec"] == 60 + 1440 * 60
    await module.stop()

    restarted = await runtime.boot()
    await runtime.activate(1)
    assert restarted.snapshot()["quota_sec"] == 60 + 1440 * 60


async def test_immediate_unlock_tick_does_not_charge_the_locked_interval(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick()
    await runtime.bus.publish(SessionChanged("lock", 1))
    runtime.clock.advance(4)
    await runtime.bus.publish(SessionChanged("unlock", 1))
    assert module.snapshot()["used_sec"] == 1
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 2


async def test_restore_survives_the_built_in_fallback_policy_arriving_first(runtime: Runtime) -> None:
    """After a reboot the engine may announce the safe default (bigger quota) before the real policy.

    The spent quota of the saved state must still end up LOCKED once the real policy arrives:
    no second grace period just because a fallback policy came first.
    """
    module = await runtime.boot()
    await runtime.activate(1)
    runtime.gate.open()
    await runtime.use(120)
    assert module.snapshot()["phase"] == "LOCKED"
    await module.stop()

    runtime.events.clear()
    restarted = await runtime.boot()
    await runtime.activate(120, version=0)  # the safe default: a large quota, version 0
    assert restarted.snapshot()["phase"] == "IDLE"
    await runtime.activate(1, version=1)  # the real policy arrives later
    assert restarted.snapshot()["phase"] == "LOCKED"
    await runtime.tick()
    assert not runtime.seen(GraceStarted)


async def test_a_server_day_older_than_the_wall_clock_does_not_reset_the_counter(runtime: Runtime) -> None:
    """The PC boots with the wall clock moved a day forward, then the server says it is still the old day."""
    runtime.standalone = False
    now = runtime.clock.wall()
    runtime.store.save(AgentState(1, now, now.date(), 120, {}, 100.0))
    runtime.clock.w += timedelta(days=1)  # the child sets the clock to tomorrow before boot
    runtime.ctx = AgentContext(runtime.clock, TrustedTime(runtime.clock), runtime.ctx.data_dir)
    module = await runtime.boot()
    await runtime.activate()
    await runtime.bus.publish(ServerContact(now))  # the server still reports the saved day
    await runtime.tick()
    assert module.snapshot()["used_sec"] >= 120  # not wiped

    await runtime.bus.publish(ServerContact(now + timedelta(days=1)))  # a real new day on the server
    await runtime.tick()
    assert module.snapshot()["used_sec"] < 10


async def lock_now(runtime: Runtime) -> None:
    await runtime.bus.publish(CommandReceived("lock", "lock", {}))


def parent_locks(runtime: Runtime) -> list[LockRequested]:
    return runtime.seen(LockRequested)


async def test_f1_1_parent_lock_relocks_after_child_unlocks(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await lock_now(runtime)
    await runtime.bus.publish(SessionChanged("lock", 1))
    await runtime.tick()
    await runtime.bus.publish(SessionChanged("unlock", 1))
    await runtime.use(5)
    locks = parent_locks(runtime)
    assert len(locks) >= 2
    assert all(lock == LockRequested("parent_lock", "Parent") for lock in locks)


async def test_f1_1_parent_lock_is_repeated_while_the_child_keeps_windows_unlocked(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await lock_now(runtime)
    await runtime.use(10)
    assert len(parent_locks(runtime)) >= 4
    assert module.snapshot()["used_sec"] == 0  # the locked time counts as blocked, not as use


async def test_f1_1_parent_lock_survives_reboot(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await lock_now(runtime)
    saved = runtime.store.load().state
    assert saved is not None and saved.parent_lock_by == "Parent"
    await module.stop()
    runtime.events.clear()

    await runtime.boot()
    await runtime.activate()
    await runtime.bus.publish(SessionChanged("unlock", 1))
    await runtime.use(3)
    locks = parent_locks(runtime)
    assert locks and all(lock == LockRequested("parent_lock", "Parent") for lock in locks)


async def test_f1_1_parent_lock_cancels_a_schedule_override(runtime: Runtime) -> None:
    # unlock 60, then lock_now, then add_minutes: the old unlock must not come back with add_minutes.
    runtime.clock.w = datetime(2026, 10, 27, 9, 30, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("u", "unlock", {"minutes": 60}))
    await lock_now(runtime)
    await runtime.bus.publish(CommandReceived("a", "add_minutes", {"minutes": 5}))
    runtime.events.clear()
    await runtime.use(3)
    assert LockRequested("schedule_closed", "Parent") in runtime.seen(LockRequested)


async def test_f1_1_parent_lock_is_enforced_after_reboot_without_a_policy(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await lock_now(runtime)
    await module.stop()
    runtime.events.clear()

    await runtime.boot()  # the policy is not active yet (cache missing or still loading)
    await runtime.bus.publish(SessionChanged("unlock", 1))
    await runtime.use(3)
    locks = parent_locks(runtime)
    assert locks and all(lock == LockRequested("parent_lock", "Parent") for lock in locks)


async def test_nt1_parent_lock_sent_while_gate_closed_is_queued_until_it_opens(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate()
    await lock_now(runtime)
    await runtime.use(3)
    assert not runtime.seen(LockRequested)
    await runtime.bus.publish(TrayConnected(1))
    await runtime.tick()
    assert runtime.seen(LockRequested) == [LockRequested("parent_lock", "Parent")]


@pytest.mark.parametrize(
    ("kind", "params"), [("unlock", {}), ("unlock", {"minutes": 5}), ("add_minutes", {"minutes": 5})]
)
async def test_f1_1_unlock_and_add_time_clear_the_parent_lock(
    runtime: Runtime, kind: str, params: dict[str, object]
) -> None:
    module = await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await lock_now(runtime)
    runtime.events.clear()
    await runtime.bus.publish(CommandReceived("cmd", kind, params))
    await runtime.use(5)
    assert not runtime.seen(LockRequested)
    assert module.snapshot()["used_sec"] == 5
    saved = runtime.store.load().state
    assert saved is not None and saved.parent_lock_by is None


async def test_f1_1_invalid_add_time_does_not_clear_the_parent_lock(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await lock_now(runtime)
    runtime.events.clear()
    await runtime.bus.publish(CommandReceived("cmd", "add_minutes", {"minutes": 0}))
    await runtime.use(2)
    assert runtime.seen(LockRequested)


async def test_f1_1_add_minutes_that_lifts_a_parent_lock_clears_the_lock_screen(runtime: Runtime) -> None:
    """The lock coordinator (T-079) only clears its screen on UnlockGranted, so the lift must be announced."""
    await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await lock_now(runtime)
    runtime.events.clear()
    await runtime.bus.publish(CommandReceived("more", "add_minutes", {"minutes": 5}))
    assert runtime.seen(UnlockGranted) == [UnlockGranted("more")]


async def test_f1_1_add_minutes_without_a_parent_lock_announces_no_unlock(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("more", "add_minutes", {"minutes": 5}))
    assert runtime.seen(UnlockGranted) == []


async def test_f1_1_daily_reset_clears_the_parent_lock(runtime: Runtime) -> None:
    runtime.clock.w = datetime(2026, 10, 27, 23, 59, 58, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    module = await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    await lock_now(runtime)
    await runtime.tick()
    assert module.snapshot()["used_sec"] == 0
    runtime.events.clear()
    await runtime.tick()  # crosses midnight, so the daily reset runs
    await runtime.tick()
    assert not runtime.seen(LockRequested)
    assert module.snapshot()["used_sec"] == 2
    # The lock screen clears only on UnlockGranted, so the lift must be announced once.
    assert runtime.seen(UnlockGranted) == [UnlockGranted("new_day", source="new_day")]


async def test_f1_2_unlock_during_closed_slot_lets_the_child_in(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "unlock", {"minutes": 30}))
    assert runtime.seen(UnlockGranted) == [UnlockGranted("cmd")]
    await runtime.use(5)
    assert not runtime.seen(LockRequested)
    assert module.snapshot()["used_sec"] == 5


async def test_f1_2_schedule_override_expires(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "unlock", {"minutes": 1}))
    await runtime.use(59)
    assert not runtime.seen(LockRequested)
    await runtime.use(2)
    assert runtime.seen(LockRequested)[0] == LockRequested("schedule_closed", "Parent")


async def test_f1_2_override_survives_reboot(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "unlock", {"minutes": 30}))
    await runtime.use(5)
    await module.stop()
    saved = runtime.store.load().state
    assert saved is not None and saved.schedule_override_sec == 30 * 60 - 5

    await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    await runtime.use(5)
    assert not runtime.seen(LockRequested)


async def test_f1_2_override_cleared_at_next_open_slot_and_new_day(runtime: Runtime) -> None:
    # Tuesday 09:30 is a closed slot, 10:00 is open again and 10:30 is closed again.
    grid = Schedule.all_open().with_slot(1, 19, False).with_slot(1, 21, False)
    runtime.clock.w = datetime(2026, 10, 27, 9, 30, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    await runtime.boot()
    await runtime.activate(schedule=grid)
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "unlock", {"minutes": 240}))
    await runtime.tick(1, idle=None)
    assert not runtime.seen(LockRequested)
    await runtime.tick(1800, idle=None)  # 10:00, an open slot: the override is spent
    assert not runtime.seen(LockRequested)
    await runtime.tick(1800, idle=None)  # 10:30, closed again, although 3 hours were granted
    assert runtime.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")]


async def test_f1_2_unlock_in_an_open_slot_grants_no_override(runtime: Runtime) -> None:
    # Tuesday 09:59:30 is open and 10:00 is closed: an unlock sent before the closing must not skip it.
    grid = Schedule.all_open().with_slot(1, 20, False)
    runtime.clock.w = datetime(2026, 10, 27, 9, 59, 30, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    await runtime.boot()
    await runtime.activate(schedule=grid)
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "unlock", {"minutes": 60}))
    await runtime.tick(31, idle=None)  # 10:00:01: the first tick that sees the closed slot
    assert runtime.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")]


async def test_f1_2_expired_override_is_saved_so_a_crash_cannot_revive_it(runtime: Runtime) -> None:
    runtime.clock.w = datetime(2026, 10, 27, 9, 30, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "unlock", {"minutes": 1}))
    await runtime.tick(31, idle=None)  # a periodic save happens here, with 29 s left
    await runtime.tick(29, idle=None)  # the 60 s are spent: the file must say so now, not 30 s later
    saved = StateStore(runtime.state_path).load()
    assert saved.state is not None and saved.state.schedule_override_sec == 0


async def test_f1_2_override_cleared_at_the_daily_reset(runtime: Runtime) -> None:
    runtime.clock.w = datetime(2026, 10, 27, 23, 59, 58, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "unlock", {"minutes": 240}))
    await runtime.tick()
    assert not runtime.seen(LockRequested)
    await runtime.tick()  # crosses midnight
    assert runtime.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")]


async def test_f1_2_add_time_does_not_override_the_schedule(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate(schedule=Schedule.all_closed())
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "add_minutes", {"minutes": 30}))
    await runtime.tick()
    assert runtime.seen(LockRequested) == [LockRequested("schedule_closed", "Parent")]


async def test_f1_2_override_also_lets_the_child_in_during_degraded_night(runtime: Runtime) -> None:
    runtime.clock.w = datetime(2026, 10, 27, 22, 30, tzinfo=UTC)
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    await runtime.boot()
    await runtime.activate()
    runtime.rules = DEGRADED
    runtime.gate.open()
    await runtime.bus.publish(CommandReceived("cmd", "unlock", {"minutes": 30}))
    await runtime.use(3)
    assert not runtime.seen(LockRequested)


def flag_sets(runtime: Runtime) -> list[frozenset[str]]:
    return [status.flags for status in runtime.seen(StatusChanged)]


async def test_nt1_tray_unavailable_flag_after_30s_closed(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick(29)
    assert "tray_unavailable" not in module.snapshot()["flags"]
    await runtime.tick(2)
    assert "tray_unavailable" in module.snapshot()["flags"]
    assert "tray_unavailable" in flag_sets(runtime)[-1]


async def test_nt1_tray_unavailable_timer_restarts_after_resume(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick(20)
    await runtime.bus.publish(PowerEvent("suspend"))
    await runtime.tick(20)  # the PC sleeps: no tray can be expected to connect
    await runtime.bus.publish(PowerEvent("resume"))
    await runtime.tick(5)
    assert "tray_unavailable" not in module.snapshot()["flags"]


async def test_nt1_tray_unavailable_cleared_when_gate_opens(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.tick(31)
    assert "tray_unavailable" in module.snapshot()["flags"]
    await runtime.bus.publish(TrayConnected(1))
    await runtime.tick()
    assert "tray_unavailable" not in module.snapshot()["flags"]
    assert "tray_unavailable" not in flag_sets(runtime)[-1]


async def test_nt1_short_gate_closure_does_not_raise_the_flag(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    for _ in range(3):
        await runtime.bus.publish(TrayLost())
        await runtime.tick(20)  # closed for 20 s each time, never 30 s in a row
        await runtime.bus.publish(TrayConnected(1))
        await runtime.tick(5)
    assert "tray_unavailable" not in module.snapshot()["flags"]
    assert all("tray_unavailable" not in flags for flags in flag_sets(runtime))


@pytest.mark.parametrize("direct", [False, True], ids=["bus", "apply_lock_command"])
async def test_nt4_lock_names_the_sender(runtime: Runtime, direct: bool) -> None:
    """T-122: "Parent" wrote the policy, but another parent locked the PC; a restart keeps that name."""
    module = await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    event = CommandReceived("lock", "lock", {}, actor_display="Bố")
    if direct:
        assert await module.apply_lock_command(event) == 0
    else:
        await runtime.bus.publish(event)
    assert parent_locks(runtime)[0] == LockRequested("parent_lock", "Bố")
    saved = runtime.store.load().state
    assert saved is not None and saved.parent_lock_by == "Bố"
    await module.stop()
    runtime.events.clear()

    await runtime.boot()
    await runtime.activate()
    await runtime.bus.publish(SessionChanged("unlock", 1))
    await runtime.use(3)
    assert {lock.set_by for lock in parent_locks(runtime)} == {"Bố"}


@pytest.mark.parametrize("name", [None, "", "   ", "Bố\u202e", "Bố\nMẹ", "OGK system", "x" * 65])
async def test_nt4_bad_sender_name_uses_the_policy_author(runtime: Runtime, name: str | None) -> None:
    """The lock always applies; only the name falls back, and the refused text is not logged."""
    await runtime.boot()
    await runtime.activate()
    runtime.gate.open()
    with capture_logs() as logs:
        await runtime.bus.publish(CommandReceived("lock", "lock", {}, actor_display=name))
    assert parent_locks(runtime)[0] == LockRequested("parent_lock", "Parent")
    assert not (name and name.strip()) or name not in str(logs)
