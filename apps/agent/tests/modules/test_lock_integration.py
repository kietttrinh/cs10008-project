"""The real ScreenTimeMeter, EnforcementGate and LockCoordinator on one bus.

Why a separate file: the coordinator and the meter each pass their own tests while disagreeing
about who ends a lock. Only the two real modules together show that disagreement.

Owner: SV-Client · Task: T-079
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.lock_coordinator import LockCoordinator, LockState
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.modules.tray_supervisor import TraySupervisor
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.lock_screen import FakeLockPresenter, FakeTrayLauncher
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.ports import LockScreenRequest
from ogk_agent.service.bus_messages import (
    BudgetExhausted,
    CommandReceived,
    ForegroundChanged,
    GraceStarted,
    LockRequested,
    LockShown,
    PolicyActivated,
    QuotaWarning,
    SessionChanged,
    TrayConnected,
    TrayLost,
    TrayUnavailable,
    UnlockGranted,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.store.state_store import StateStore
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.policy import Policy
from ogk_core.domain.schedule import Schedule

CHILD_SESSION = 1
OTHER_SESSION = 2


class Stack:
    """Wire the three real objects in the service's order and drive them with one fake clock."""

    def __init__(self, root: Path, *, ahead: Callable[[LockRequested], Awaitable[None]] | None = None) -> None:
        self.clock = FakeClock()
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), root)
        self.bus = EventBus()
        self.sessions = FakeSessionInfo(active=CHILD_SESSION)
        self.gate = EnforcementGate(session_info=self.sessions)
        self.gate.attach(self.bus)
        if ahead is not None:  # a LockRequested subscriber that runs before the coordinator
            self.bus.subscribe(LockRequested, ahead)
        self.presenter = FakeLockPresenter(on_show=self._ack)
        self.meter = ScreenTimeMeter(
            self.bus,
            self.ctx,
            gate=self.gate,
            store=StateStore(root / "state.json"),
            standalone=True,
            session_info=self.sessions,
            tick_interval_sec=3600.0,  # tests call tick_once() themselves
        )
        self.supervisor = TraySupervisor(self.bus, self.ctx, launcher=FakeTrayLauncher(), sessions=self.sessions)
        self.coordinator = LockCoordinator(
            self.bus,
            self.ctx,
            presenter=self.presenter,
            request_tray=self.supervisor.request_recovery,
            gate=self.gate,
            session_info=self.sessions,
            tick_interval_sec=3600.0,
        )
        self._record()

    def _record(self) -> None:
        self.requests: list[LockRequested] = []
        self.sent_at: list[float] = []
        self.grants: list[str] = []
        self.graces: list[GraceStarted] = []
        self.warnings: list[int] = []
        self.unavailable: list[TrayUnavailable] = []
        self.bus.subscribe(LockRequested, self._on_request)
        self.bus.subscribe(UnlockGranted, self._on_unlock)
        self.bus.subscribe(GraceStarted, self._on_grace)
        self.bus.subscribe(QuotaWarning, self._on_warning)
        self.bus.subscribe(TrayUnavailable, self._on_unavailable)

    async def _ack(self, request: LockScreenRequest) -> None:
        await self.bus.publish(LockShown(request.generation, CHILD_SESSION))

    async def _on_request(self, event: LockRequested) -> None:
        self.requests.append(event)
        self.sent_at.append(self.clock.monotonic())

    async def _on_unlock(self, event: UnlockGranted) -> None:
        self.grants.append(event.cmd_id)

    async def _on_grace(self, event: GraceStarted) -> None:
        self.graces.append(event)

    async def _on_warning(self, event: QuotaWarning) -> None:
        self.warnings.append(event.minutes_left)

    async def _on_unavailable(self, event: TrayUnavailable) -> None:
        self.unavailable.append(event)

    async def start(self, *, wall: datetime | None = None) -> None:
        if wall is not None:
            self.clock.w = wall
            self.ctx.trusted_time.sync(wall)
        await self.meter.start()
        await self.supervisor.start()
        await self.coordinator.start()

    async def stop(self) -> None:
        await self.coordinator.stop()
        await self.supervisor.stop()
        await self.meter.stop()
        self.bus.close()

    async def activate(
        self,
        *,
        quota: int = 60,
        schedule: Schedule | None = None,
        budgets: Mapping[str, int | None] | None = None,
        set_by: str = "Parent",
        version: int = 1,
    ) -> None:
        now = self.clock.wall()
        grid = schedule or Schedule.all_open()
        policy = Policy(
            policy_id="policy",
            child_id="child",
            version=version,
            issued_at=now,
            expires_at=now + timedelta(days=30),
            tz=ZoneInfo("UTC"),
            quota_min_weekday=quota,
            quota_min_weekend=quota,
            schedule_weekday=grid,
            schedule_weekend=grid,
            budgets=budgets or {},
            app_rules=(),
            domain_rules=(),
            category_verdicts={},
            safesearch="strict",
            set_by_display=set_by,
            set_by_at=now,
        )
        await self.bus.publish(PolicyActivated(policy))

    async def connect(self) -> None:
        await self.bus.publish(TrayConnected(CHILD_SESSION))

    async def command(self, kind: str, **params: int) -> None:
        # The meter ignores an unknown kind, which would let a "nothing happens" test pass.
        assert kind in ("lock", "unlock", "add_minutes")
        await self.bus.publish(CommandReceived(f"cmd-{kind}", kind, params))

    async def run(self, seconds: float, *, step: float = 1.0) -> None:
        for _ in range(round(seconds / step)):
            self.clock.advance(step)
            self.supervisor._changed.set()
            for _ in range(12):
                await asyncio.sleep(0)
            await self.bus.publish(UserInput(0))
            await self.meter.tick_once()
            await self.coordinator.tick()

    def shown(self) -> list[tuple[int, str, str]]:
        return [(r.generation, r.reason_code, r.set_by) for r in self.presenter.shown]


class Pause:
    """A slow subscriber: hold the first matching event until the test releases it."""

    def __init__(self, wanted: Callable[[object], bool] = lambda _event: True) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self._wanted = wanted

    async def __call__(self, event: object) -> None:
        if not self.entered.is_set() and self._wanted(event):
            self.entered.set()
            await self.release.wait()


@pytest.fixture
async def stack(tmp_path: Path) -> AsyncIterator[Stack]:
    built = Stack(tmp_path)
    yield built
    await built.stop()


async def _parent_locked(stack: Stack, *, schedule: Schedule | None = None) -> None:
    """A connected tray showing a parent lock, acknowledged."""
    await stack.start()
    await stack.activate(schedule=schedule)
    await stack.connect()
    await stack.command("lock")
    assert stack.coordinator.state is LockState.SHOWN
    assert stack.shown() == [(1, "parent_lock", "Parent")]


async def _quota_locked(stack: Stack, *, wall: datetime | None = None) -> None:
    """A connected tray showing the lock of a spent one-minute quota."""
    await stack.start(wall=wall)
    await stack.activate(quota=1)
    await stack.connect()
    for _ in range(150):
        if stack.requests:
            break
        await stack.run(1)
    assert stack.coordinator.state is LockState.SHOWN
    assert stack.shown() == [(1, "quota_exhausted", "Parent")]


# ---------------------------------------------------------------- the meter owns the lock's life


@pytest.mark.parametrize("offset", [0.0, 0.05])
async def test_f1_1_held_parent_lock_stays_shown_without_flapping(stack: Stack, offset: float) -> None:
    """The production cadence: meter every 1 s, coordinator every 0.5 s, the command off phase."""
    await stack.start()
    await stack.activate()
    await stack.connect()
    await stack.meter.tick_once()  # sets the phase of the 1 s ticker
    stack.clock.advance(offset)
    await stack.command("lock")
    stack.clock.advance(1.0 - offset)
    for _ in range(20):  # 20 s, well past the 5 s silence rule
        await stack.meter.tick_once()
        for _ in range(2):
            await stack.coordinator.tick()
            assert stack.coordinator.state is LockState.SHOWN
            stack.clock.advance(0.5)
    gaps = [later - earlier for earlier, later in zip(stack.sent_at, stack.sent_at[1:], strict=False)]
    assert max(gaps) <= 2.0 + 1e-6  # never 3 s against the 5 s silence rule
    assert stack.coordinator.generation == 1
    assert stack.presenter.cleared == [0]


async def test_f1_1_add_minutes_lifting_a_parent_lock_clears_the_overlay_at_once(stack: Stack) -> None:
    await _parent_locked(stack)
    await stack.run(6)
    await stack.command("add_minutes", minutes=5)
    assert stack.grants == ["cmd-add_minutes"]
    assert stack.coordinator.state is LockState.UNLOCKED
    assert stack.presenter.current is None
    await stack.run(6)
    assert stack.shown() == [(1, "parent_lock", "Parent")]


@pytest.mark.parametrize("lifted_by", ["add_minutes", "new_day"])
async def test_f1_1_a_quota_lock_lifted_without_a_grant_ends_by_the_silence_deadline(
    stack: Stack, lifted_by: str
) -> None:
    # The quota is spent and the lock is up some seconds before midnight.
    await _quota_locked(stack, wall=datetime(2026, 10, 27, 23, 57, 45, tzinfo=UTC))
    if lifted_by == "add_minutes":
        await stack.command("add_minutes", minutes=5)
    else:  # the lock is repeated until the tick at midnight lifts it
        await stack.run((datetime(2026, 10, 28, tzinfo=UTC) - stack.clock.wall()).total_seconds())
    assert stack.grants == []
    assert stack.coordinator.state is LockState.SHOWN  # nothing announced the lift
    await stack.run(5.5, step=0.5)
    assert stack.coordinator.state is LockState.UNLOCKED
    assert stack.presenter.current is None
    assert stack.shown() == [(1, "quota_exhausted", "Parent")]


async def test_nt4_add_minutes_in_a_closed_slot_shows_schedule_closed(stack: Stack) -> None:
    await _parent_locked(stack, schedule=Schedule.all_closed())
    await stack.command("add_minutes", minutes=5)
    assert stack.coordinator.state is LockState.UNLOCKED
    await stack.run(1)
    assert stack.presenter.current == LockScreenRequest(2, "schedule_closed", "Parent")
    assert stack.coordinator.state is LockState.SHOWN


async def test_f1_1_a_new_day_clears_the_parent_lock_at_once(stack: Stack) -> None:
    await stack.start(wall=datetime(2026, 10, 27, 23, 59, 50, tzinfo=UTC))
    await stack.activate()
    await stack.connect()
    await stack.command("lock")
    await stack.run(8)
    assert stack.coordinator.state is LockState.SHOWN
    await stack.run(2)  # the tick at midnight
    assert stack.grants == ["new_day"]
    assert stack.coordinator.state is LockState.UNLOCKED
    assert stack.presenter.current is None


# ---------------------------------------------------------------- tray and session outages


async def _lose_tray(stack: Stack, how: str) -> None:
    if how in ("fast_reconnect", "give_up"):
        await stack.bus.publish(TrayLost())
    else:  # logoff or console_disconnect: the console moves away
        stack.sessions.set_active(OTHER_SESSION)
        await stack.bus.publish(SessionChanged(how, CHILD_SESSION))
    if how == "give_up":
        await stack.run(40)  # past the fast phase and one 30 s recovery launch
        assert stack.unavailable == [TrayUnavailable("tray_unavailable")]
    else:
        await stack.run(1)


async def _return_tray(stack: Stack, how: str) -> None:
    if how in ("logoff", "console_disconnect"):
        stack.sessions.set_active(CHILD_SESSION)
        kind = "logon" if how == "logoff" else "console_connect"
        await stack.bus.publish(SessionChanged(kind, CHILD_SESSION))
    await stack.connect()


OUTAGES = ["fast_reconnect", "give_up", "logoff", "console_disconnect"]


@pytest.mark.parametrize("held", ["parent_lock", "quota_exhausted"])
@pytest.mark.parametrize("how", OUTAGES)
async def test_nt3_a_lock_lifted_during_an_outage_is_never_replayed(stack: Stack, how: str, held: str) -> None:
    """The quota case sends no UnlockGranted, so only dropping the lock can stop a replay."""
    await (_parent_locked(stack) if held == "parent_lock" else _quota_locked(stack))
    await _lose_tray(stack, how)
    await stack.command("add_minutes", minutes=5)
    assert stack.grants == (["cmd-add_minutes"] if held == "parent_lock" else [])
    await _return_tray(stack, how)
    await stack.run(10)
    assert stack.shown() == [(1, held, "Parent")]
    assert stack.coordinator.state is LockState.UNLOCKED
    assert stack.presenter.current is None


@pytest.mark.parametrize("how", OUTAGES)
async def test_f1_1_a_held_lock_returns_on_the_first_eligible_meter_tick(stack: Stack, how: str) -> None:
    await _parent_locked(stack)
    await _lose_tray(stack, how)
    await _return_tray(stack, how)
    assert stack.shown() == [(1, "parent_lock", "Parent")]  # the coordinator replays nothing itself
    await stack.run(1)
    assert stack.presenter.current == LockScreenRequest(2, "parent_lock", "Parent")
    assert stack.coordinator.state is LockState.SHOWN


@pytest.mark.parametrize("unlocked_while_away", [False, True])
async def test_nt3_only_the_meter_decides_what_returns_after_an_outage(stack: Stack, unlocked_while_away: bool) -> None:
    await _parent_locked(stack)
    await _lose_tray(stack, "give_up")
    if unlocked_while_away:
        await stack.command("unlock")
    await stack.connect()
    await stack.run(10)
    first = (1, "parent_lock", "Parent")
    if unlocked_while_away:
        assert stack.shown() == [first]
        assert stack.coordinator.state is LockState.UNLOCKED
    else:
        assert stack.shown() == [first, (2, "parent_lock", "Parent")]
        assert stack.coordinator.state is LockState.SHOWN


async def test_nt3_a_request_delayed_past_the_tray_loss_is_never_replayed(tmp_path: Path) -> None:
    """A spent quota extended while away sends no UnlockGranted that could hide a cached request."""
    slow = Pause()
    stack = Stack(tmp_path, ahead=slow)
    await stack.start()
    await stack.activate(quota=1)
    await stack.run(150)  # spent and past grace with no tray
    await stack.connect()
    locking = asyncio.create_task(stack.meter.tick_once())
    async with asyncio.timeout(1.0):
        await slow.entered.wait()
    await stack.bus.publish(TrayLost())
    slow.release.set()
    await locking
    assert stack.requests == [LockRequested("quota_exhausted", "Parent")]
    assert stack.coordinator.state is LockState.UNLOCKED

    await stack.command("add_minutes", minutes=5)
    await stack.connect()
    await stack.run(10)
    assert stack.grants == []
    assert stack.shown() == []
    await stack.stop()


# ---------------------------------------------------------------- the meter's repeat memory


async def test_f1_1_lock_unlock_lock_within_a_second_locks_again(stack: Stack) -> None:
    await _parent_locked(stack)
    stack.clock.advance(0.3)
    await stack.command("unlock")
    assert stack.coordinator.state is LockState.UNLOCKED
    stack.clock.advance(0.3)
    await stack.command("lock")
    assert stack.presenter.current == LockScreenRequest(2, "parent_lock", "Parent")
    assert stack.coordinator.state is LockState.SHOWN


async def test_nt4_a_new_owner_of_the_same_reason_is_published_at_once(stack: Stack) -> None:
    await _quota_locked(stack)
    await stack.activate(quota=1, set_by="Mom", version=2)
    await stack.run(0.5, step=0.5)  # well inside the 1.5 s dedup window
    assert stack.requests[-1] == LockRequested("quota_exhausted", "Mom")
    assert stack.presenter.current == LockScreenRequest(2, "quota_exhausted", "Mom")


# ---------------------------------------------------------------- a tick that is overtaken


async def _paused_tick(stack: Stack, *, at_minutes: int | None = None) -> tuple[Pause, asyncio.Task[None]]:
    """Open the gate and stop the next tick while it sends a warning kept back until now."""
    pause = Pause(lambda event: at_minutes is None or event == QuotaWarning(at_minutes))
    stack.bus.subscribe(QuotaWarning, pause)
    await stack.connect()
    tick = asyncio.create_task(stack.meter.tick_once())
    async with asyncio.timeout(1.0):
        await pause.entered.wait()
    return pause, tick


async def test_nt3_an_overtaken_tick_cannot_relock_after_unlock(stack: Stack) -> None:
    await stack.start()
    await stack.activate(quota=11)
    await stack.run(60)  # no tray yet: the 10 minute warning waits
    await stack.command("lock")
    pause, tick = await _paused_tick(stack)  # this tick has decided "parent_lock"

    await stack.command("unlock")
    pause.release.set()
    await tick
    assert stack.requests == []
    assert stack.shown() == []
    assert stack.coordinator.state is LockState.UNLOCKED


async def test_nt4_an_overtaken_tick_cannot_overwrite_a_newer_parent_lock(stack: Stack) -> None:
    await stack.start()
    await stack.activate(quota=1)
    await stack.run(150)  # spent and past grace with no tray: warnings wait
    pause, tick = await _paused_tick(stack)  # this tick has decided "quota_exhausted"

    await stack.command("lock")
    pause.release.set()
    await tick
    assert stack.requests == [LockRequested("parent_lock", "Parent")]
    assert stack.presenter.current == LockScreenRequest(1, "parent_lock", "Parent")


@pytest.mark.parametrize("new_day_still_announcing", [False, True])
async def test_f1_1_a_tick_overtaken_by_a_new_day_cannot_relock(stack: Stack, new_day_still_announcing: bool) -> None:
    await stack.start(wall=datetime(2026, 10, 27, 23, 58, 0, tzinfo=UTC))
    await stack.activate(quota=11)
    await stack.run(60)
    await stack.command("lock")
    pause, tick = await _paused_tick(stack)
    announcing = Pause()
    if new_day_still_announcing:
        stack.bus.subscribe(UnlockGranted, announcing)

    stack.clock.advance(120)
    newer = asyncio.create_task(stack.meter.tick_once())  # the daily reset lifts the lock
    await asyncio.sleep(0)
    assert announcing.entered.is_set() is new_day_still_announcing
    pause.release.set()
    await tick
    announcing.release.set()
    await newer
    assert stack.grants == ["new_day"]
    assert stack.requests == []
    assert stack.coordinator.state is LockState.UNLOCKED


async def test_f1_2_a_tick_overtaken_by_a_newer_tick_with_no_lock_stays_silent(stack: Stack) -> None:
    # Tuesday 09:30-10:00 is a closed slot; no command or policy change happens in between.
    await stack.start(wall=datetime(2026, 10, 27, 9, 28, 30, tzinfo=UTC))
    await stack.activate(quota=11, schedule=Schedule.all_open().with_slot(1, 19, False))
    await stack.run(60)
    stack.clock.advance(60)
    pause, tick = await _paused_tick(stack)  # this tick has decided "schedule_closed"

    stack.clock.advance(1800)
    await stack.meter.tick_once()  # the slot is open again
    pause.release.set()
    await tick
    assert stack.requests == []
    assert stack.coordinator.state is LockState.UNLOCKED


async def test_f1_2_a_tick_overtaken_by_a_new_policy_cannot_lock_with_the_old_rule(stack: Stack) -> None:
    await stack.start()
    await stack.activate(quota=11)
    await stack.run(60)
    await stack.activate(quota=11, schedule=Schedule.all_closed(), version=2)
    pause, tick = await _paused_tick(stack)  # this tick has decided "schedule_closed"

    await stack.activate(quota=11, version=3)  # the schedule is open again
    pause.release.set()
    await tick
    assert stack.requests == []
    assert stack.coordinator.state is LockState.UNLOCKED


@pytest.mark.parametrize("paused_at", [10, 1])
async def test_f1_4_an_overtaken_tick_sends_no_grace_and_loses_no_warning(stack: Stack, paused_at: int) -> None:
    await stack.start()
    await stack.activate(quota=1)
    for _ in range(90):
        if stack.meter.snapshot()["phase"] == "GRACE":
            break
        await stack.run(1)  # no tray: the 10, 5 and 1 minute warnings wait
    assert stack.meter.snapshot()["phase"] == "GRACE"
    pause, tick = await _paused_tick(stack, at_minutes=paused_at)

    await stack.command("add_minutes", minutes=15)
    pause.release.set()
    await tick
    assert stack.graces == []
    assert stack.warnings == [mark for mark in (10, 5, 1) if mark >= paused_at]

    await stack.run(1)
    assert stack.warnings == [10, 5, 1]
    assert stack.graces == []


async def test_f1_1_an_overtaken_tick_keeps_the_newer_repeat_memory(stack: Stack) -> None:
    """A tick that wanted no lock must not wipe the memory of a lock sent after it decided."""
    pause = Pause()
    stack.bus.subscribe(BudgetExhausted, pause)
    await stack.start()
    await stack.activate(budgets={"games": 1})
    await stack.connect()
    await stack.bus.publish(ForegroundChanged("sample.exe", "games"))
    for _ in range(90):
        stack.clock.advance(1.0)
        await stack.bus.publish(UserInput(0))
        tick = asyncio.create_task(stack.meter.tick_once())
        await asyncio.sleep(0)
        if pause.entered.is_set():
            break
        await tick
    assert pause.entered.is_set()

    await stack.command("lock")
    pause.release.set()
    await tick
    stack.clock.advance(0.5)
    await stack.meter.tick_once()
    assert stack.requests == [LockRequested("parent_lock", "Parent")]


async def test_nt3_a_tick_overtaken_while_announcing_grace_cannot_relock(stack: Stack) -> None:
    pause = Pause()
    stack.bus.subscribe(GraceStarted, pause)
    await stack.start()
    await stack.activate(quota=1)
    for _ in range(90):
        if stack.meter.snapshot()["phase"] == "GRACE":
            break
        await stack.run(1)
    await stack.command("lock")
    await stack.connect()
    tick = asyncio.create_task(stack.meter.tick_once())  # decided "parent_lock", still in grace
    async with asyncio.timeout(1.0):
        await pause.entered.wait()

    await stack.command("unlock")
    pause.release.set()
    await tick
    assert stack.requests == []
    assert stack.coordinator.state is LockState.UNLOCKED


async def test_nt4_a_new_policy_with_the_same_decision_adds_no_extra_request(stack: Stack) -> None:
    await _parent_locked(stack)
    await stack.activate(version=2)
    stack.clock.advance(0.5)
    await stack.meter.tick_once()
    assert stack.requests == [LockRequested("parent_lock", "Parent")]
