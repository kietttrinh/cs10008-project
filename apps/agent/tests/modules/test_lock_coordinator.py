"""Tests for LockCoordinator state machine, race handling, relaunch and give-up rules.

Each test name includes the requirement ID (nt1, nt3, nt4, nt6, f1_1) that it verifies.

Owner: SV-Client · Task: T-079
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest
from ogk_agent.modules import lock_coordinator
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.lock_coordinator import LockCoordinator, LockState
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.lock_screen import FakeLockPresenter, FakeTrayLauncher
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.ports import LockScreenRequest
from ogk_agent.service.bus_messages import (
    LockRequested,
    LockShown,
    SessionChanged,
    TrayConnected,
    TrayLost,
    TrayUnavailable,
    UnlockGranted,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.supervisor import SupervisorConfig
from ogk_core.domain.clock import TrustedTime

CHILD_SESSION = 1
OTHER_SESSION = 2


class Harness:
    """Bundle bus, fake clock, presenter, launcher and coordinator for fast unit tests.

    Owner: SV-Client · Task: T-079
    """

    def __init__(
        self,
        tmp_path: Path,
        *,
        session_info: FakeSessionInfo | None = None,
        call_timeout_sec: float = 0.8,
        ahead: Callable[[LockRequested], Awaitable[None]] | None = None,
    ) -> None:
        self.bus = EventBus()
        # Attach the gate BEFORE building the coordinator: handlers run in subscription order.
        self.gate = EnforcementGate(session_info=session_info)
        self.gate.attach(self.bus)
        if ahead is not None:  # a LockRequested subscriber that runs before the coordinator
            self.bus.subscribe(LockRequested, ahead)
        self.clock = FakeClock()
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), tmp_path)
        self.presenter = FakeLockPresenter()
        self.launcher = FakeTrayLauncher()
        self.unavailable: list[TrayUnavailable] = []
        self.bus.subscribe(TrayUnavailable, self._on_unavailable)
        self.coordinator = LockCoordinator(
            self.bus,
            self.ctx,
            presenter=self.presenter,
            launcher=self.launcher,
            gate=self.gate,
            session_info=session_info,
            call_timeout_sec=call_timeout_sec,
            tick_interval_sec=3600.0,  # tests call tick() themselves
        )

    async def _on_unavailable(self, event: TrayUnavailable) -> None:
        self.unavailable.append(event)

    async def lock(self, reason: str = "quota_exhausted") -> None:
        """Connect the child tray, forget the connection calls, and request a lock."""
        await self.bus.publish(TrayConnected(CHILD_SESSION))
        self.presenter.calls.clear()
        await self.bus.publish(LockRequested(reason, "Parent"))

    def shown_generations(self) -> list[int]:
        """Generations of every show call that reached the presenter."""
        return [arg.generation for _, arg in self.presenter.calls if isinstance(arg, LockScreenRequest)]


class Pause:
    """Hold the first presenter call that reaches it until the test releases it."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def __call__(self, _argument: object) -> None:
        if not self.entered.is_set():
            self.entered.set()
            await self.release.wait()


async def hang(_argument: object) -> None:
    """A presenter or launcher call that never returns."""
    await asyncio.Event().wait()


@pytest.fixture
async def h(tmp_path: Path) -> AsyncIterator[Harness]:
    """A started harness that is stopped after the test."""
    harness = Harness(tmp_path)
    await harness.coordinator.start()
    yield harness
    await harness.coordinator.stop()


def test_nt4_lock_screen_request_refuses_empty_reason_or_set_by() -> None:
    """NT4 requires every lock screen request to state why and who set the rule."""
    req = LockScreenRequest(generation=1, reason_code="quota_exhausted", set_by="Parent")
    assert req.generation == 1
    with pytest.raises(ValueError, match="reason_code"):
        LockScreenRequest(generation=1, reason_code="", set_by="Parent")
    with pytest.raises(ValueError, match="reason_code"):
        LockScreenRequest(generation=1, reason_code="   ", set_by="Parent")
    with pytest.raises(ValueError, match="set_by"):
        LockScreenRequest(generation=1, reason_code="quota_exhausted", set_by="")
    with pytest.raises(ValueError, match="set_by"):
        LockScreenRequest(generation=1, reason_code="quota_exhausted", set_by="  ")
    with pytest.raises(ValueError, match="generation"):
        LockScreenRequest(generation=0, reason_code="quota_exhausted", set_by="Parent")


async def test_f1_1_nt4_lock_requested_shows_and_acks_to_shown(h: Harness) -> None:
    """A LockRequested while unlocked increments generation, enters LOCK_PENDING, and moves to SHOWN on ack."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))

    assert h.coordinator.state is LockState.LOCK_PENDING
    assert h.coordinator.generation == 1
    assert h.presenter.shown == [LockScreenRequest(1, "quota_exhausted", "Parent")]

    # Repeated LockRequested with same reason and set_by only refreshes timestamp.
    h.clock.advance(2.0)
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.generation == 1
    assert len(h.presenter.shown) == 1

    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.SHOWN

    # Repeated LockRequested while SHOWN also does not re-show if unchanged.
    h.clock.advance(2.0)
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.generation == 1
    assert len(h.presenter.shown) == 1


async def test_nt4_lock_requested_new_generation_when_reason_or_set_by_changes(h: Harness) -> None:
    """Changing reason_code or set_by during an active lock bumps generation and shows again."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.SHOWN

    h.clock.advance(1.0)
    await h.bus.publish(LockRequested("schedule_closed", "Parent"))
    assert h.coordinator.state is LockState.LOCK_PENDING
    assert h.coordinator.generation == 2
    assert h.presenter.shown[-1] == LockScreenRequest(2, "schedule_closed", "Parent")


async def test_f1_1_ack_timeout_retries_same_generation(h: Harness) -> None:
    """If LockShown does not arrive within 3 s in LOCK_PENDING, tick() shows the same generation again."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert len(h.presenter.shown) == 1

    h.clock.advance(2.0)
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.coordinator.tick()
    assert len(h.presenter.shown) == 1

    h.clock.advance(1.1)
    await h.coordinator.tick()
    assert len(h.presenter.shown) == 2
    assert h.presenter.shown[-1] == LockScreenRequest(1, "quota_exhausted", "Parent")


async def test_nt3_grant_before_ack_unlocks_and_ignores_queued_repeat(h: Harness) -> None:
    """UnlockGranted while LOCK_PENDING clears the overlay and ignores a lingering old LockRequested within 5 s."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.state is LockState.LOCK_PENDING

    h.clock.advance(0.5)
    await h.bus.publish(UnlockGranted("cmd-1"))
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.cleared == [0, 1]

    # One already-queued LockRequested of the old lock arriving within 5 s must not relock.
    h.clock.advance(1.0)
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.state is LockState.UNLOCKED
    assert len(h.presenter.shown) == 1

    # After 5 s from the grant, a LockRequested is treated as a new lock.
    h.clock.advance(4.5)
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.state is LockState.LOCK_PENDING
    assert h.coordinator.generation == 2
    assert len(h.presenter.shown) == 2


async def test_nt3_late_ack_after_grant_clears_and_never_relocks(h: Harness) -> None:
    """A LockShown arriving after UnlockGranted (while UNLOCKED) triggers presenter.clear(that generation)."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(UnlockGranted("cmd-2"))
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.cleared == [0, 1]

    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.cleared == [0, 1, 1]


async def test_nt1_ack_from_wrong_session_or_stale_generation_ignored(h: Harness) -> None:
    """LockShown is accepted only when generation matches current and session_id matches last TrayConnected."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(LockRequested("schedule_closed", "Parent"))
    assert h.coordinator.generation == 2

    # Stale generation
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.LOCK_PENDING

    # Foreign session
    await h.bus.publish(LockShown(generation=2, session_id=OTHER_SESSION))
    assert h.coordinator.state is LockState.LOCK_PENDING

    # Matching generation and session
    await h.bus.publish(LockShown(generation=2, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.SHOWN


async def test_nt3_lost_clear_retried_on_next_tick(h: Harness) -> None:
    """If presenter.clear raises once on UnlockGranted, the module catches it and retries on the next tick."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    h.presenter.fail_clear_times = 1
    await h.bus.publish(UnlockGranted("cmd-3"))
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.cleared == [0]

    await h.coordinator.tick()
    assert h.presenter.cleared == [0, 1]


async def test_f1_1_stale_lock_cleared_after_five_seconds_without_request(h: Harness) -> None:
    """If no LockRequested arrives for 5 s while the tray is connected, the lock clears and goes UNLOCKED."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    h.clock.advance(4.9)
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.SHOWN

    h.clock.advance(0.2)
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.cleared == [0, 1]


async def test_nt1_tray_killed_and_back_relaunches_and_waits_for_the_meter(h: Harness) -> None:
    """TrayLost drops the lock and relaunches; the new tray gets a clear and then the meter's repeat."""
    await h.lock()
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.SHOWN

    h.presenter.calls.clear()
    await h.bus.publish(TrayLost())
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.launcher.launched_sessions == [CHILD_SESSION]
    await h.coordinator.tick()
    assert h.presenter.calls == []  # nothing is sent to a tray that is gone

    h.clock.advance(1.0)
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.presenter.calls == [("clear", 1)]  # dismisses a leftover, replays nothing

    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.presenter.shown[-1] == LockScreenRequest(2, "quota_exhausted", "Parent")
    await h.bus.publish(LockShown(generation=2, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.SHOWN


async def test_nt1_three_relaunch_failures_then_give_up_no_fallback(h: Harness) -> None:
    """After 3 failed relaunches and 2 more seconds, publish TrayUnavailable once, clear, and ignore locks."""
    h.launcher.results = [False, RuntimeError("launch_err"), True]
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    # Attempt 1 happens on TrayLost (returns False).
    await h.bus.publish(TrayLost())
    assert len(h.launcher.launched_sessions) == 1
    assert h.unavailable == []

    # Attempt 2 within 2 s (raises RuntimeError).
    h.clock.advance(2.0)
    await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 2
    assert h.unavailable == []

    # Attempt 3 after another 2 s (returns True, but tray still does not connect).
    h.clock.advance(2.0)
    await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 3
    assert h.unavailable == []

    # Still not back 2 s after the 3rd attempt -> give up!
    h.clock.advance(2.0)
    await h.coordinator.tick()
    assert h.unavailable == [TrayUnavailable("tray_unavailable")]
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.cleared == [0]  # the lock was dropped with the tray: no clear for a gone tray
    assert (await h.coordinator.health()).ok is True
    assert (await h.coordinator.health()).code == "tray_unavailable"

    # Further ticks do not publish TrayUnavailable again.
    h.clock.advance(2.0)
    await h.coordinator.tick()
    assert len(h.unavailable) == 1

    # LockRequested is ignored until the next TrayConnected.
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.state is LockState.UNLOCKED
    assert len(h.presenter.shown) == 1

    # Once TrayConnected arrives, locking works again, and the dropped lock is NOT restored from memory.
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert (await h.coordinator.health()).code == "ok"
    assert h.coordinator.state is LockState.UNLOCKED
    assert len(h.presenter.shown) == 1

    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.state is LockState.LOCK_PENDING
    assert len(h.presenter.shown) == 2


async def test_nt1_tray_lost_while_unlocked_relaunches_gives_up_and_recovers(h: Harness) -> None:
    """When unlocked, TrayLost still triggers the fast phase, publishes TrayUnavailable, and enters 30 s recovery."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.coordinator.state is LockState.UNLOCKED

    # Fast phase: 3 launches at t=0, 2, 4.
    await h.bus.publish(TrayLost())
    assert h.launcher.launched_sessions == [CHILD_SESSION]
    for _ in range(2):
        h.clock.advance(2.0)
        await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 3
    assert h.unavailable == []

    # 2 s after the 3rd launch (t=6.0): publish TrayUnavailable once; no overlay was active.
    h.clock.advance(2.0)
    await h.coordinator.tick()
    assert h.unavailable == [TrayUnavailable("tray_unavailable")]
    assert (await h.coordinator.health()).code == "tray_unavailable"

    # Recovery phase: one launch every 30 s after the 3rd launch (at t=34.0 and t=64.0), no second TrayUnavailable.
    h.clock.advance(27.9)  # t=33.9 -> not yet 30 s since 3rd launch at t=4.0
    await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 3

    h.clock.advance(0.1)  # t=34.0 -> 4th launch
    await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 4
    assert len(h.unavailable) == 1

    h.clock.advance(29.9)  # t=63.9
    await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 4

    h.clock.advance(0.1)  # t=64.0 -> 5th launch
    await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 5
    assert len(h.unavailable) == 1


async def test_nt1_recovery_phase_stops_when_session_is_forgotten(h: Harness) -> None:
    """During the 30 s recovery phase, if the child session ends, no further launches happen."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(TrayLost())
    for _ in range(3):
        h.clock.advance(2.0)
        await h.coordinator.tick()
    assert len(h.unavailable) == 1
    assert len(h.launcher.launched_sessions) == 3

    await h.bus.publish(SessionChanged("logoff", CHILD_SESSION))
    h.clock.advance(30.0)
    await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 3


async def test_nt1_reconnect_after_outage_resets_for_later_fast_phase(h: Harness) -> None:
    """After a tray connects during recovery, a later loss starts a fresh fast phase with its own TrayUnavailable."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(TrayLost())
    for _ in range(3):
        h.clock.advance(2.0)
        await h.coordinator.tick()
    assert len(h.unavailable) == 1
    assert len(h.launcher.launched_sessions) == 3

    # Reconnect right away (still within 30 s of the 3 previous launches) resets the outage and history.
    h.clock.advance(1.0)
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert (await h.coordinator.health()).code == "ok"

    # A second loss immediately after starts a fresh fast phase of 3 launches and publishes a second TrayUnavailable.
    await h.bus.publish(TrayLost())
    assert len(h.launcher.launched_sessions) == 4
    for _ in range(2):
        h.clock.advance(2.0)
        await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 6
    assert len(h.unavailable) == 1

    h.clock.advance(2.0)
    await h.coordinator.tick()
    assert len(h.unavailable) == 2


async def test_nt1_parent_lock_is_not_replayed_after_an_outage(h: Harness) -> None:
    """After give-up and recovery only the meter can bring a parent lock back, with its next request."""
    await h.lock("parent_lock")
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    await h.bus.publish(TrayLost())
    for _ in range(3):
        h.clock.advance(2.0)
        await h.coordinator.tick()
    assert len(h.unavailable) == 1
    assert h.coordinator.state is LockState.UNLOCKED

    h.clock.advance(30.0)
    await h.coordinator.tick()
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.shown_generations() == [1]

    await h.bus.publish(LockRequested("parent_lock", "Parent"))
    assert h.presenter.shown[-1] == LockScreenRequest(2, "parent_lock", "Parent")


async def test_nt1_sliding_window_allows_fourth_launch_after_thirty_seconds(h: Harness) -> None:
    """3 launches in 30 s is the cap, but once the oldest launch is >30 s old a 4th launch is allowed."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    # 3 launches at t=0, t=10, t=20 where tray reconnects briefly each time.
    for _ in range(3):
        await h.bus.publish(TrayLost())
        h.clock.advance(1.0)
        await h.bus.publish(TrayConnected(CHILD_SESSION))
        await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
        await h.bus.publish(LockShown(generation=h.coordinator.generation, session_id=CHILD_SESSION))
        h.clock.advance(9.0)

    assert len(h.launcher.launched_sessions) == 3
    # Now at t=30.0; advance 0.5 s so the first launch at t=0.0 is 30.5 s old (outside the 30 s window).
    h.clock.advance(0.5)
    await h.bus.publish(TrayLost())
    assert len(h.launcher.launched_sessions) == 4
    assert h.unavailable == []


async def test_nt6_reentrant_publish_during_show_does_not_deadlock(h: Harness) -> None:
    """When presenter.show publishes LockShown synchronously back on the bus, LockCoordinator does not deadlock."""

    async def immediate_ack(request: LockScreenRequest) -> None:
        await h.bus.publish(LockShown(generation=request.generation, session_id=CHILD_SESSION))

    h.presenter.on_show = immediate_ack
    await h.bus.publish(TrayConnected(CHILD_SESSION))

    async with asyncio.timeout(1.0):
        await h.bus.publish(LockRequested("quota_exhausted", "Parent"))

    assert h.coordinator.state is LockState.SHOWN
    assert h.coordinator.generation == 1


async def test_nt1_stop_clears_active_overlay_and_cancels_loop(h: Harness) -> None:
    """Calling stop() while locked clears the active overlay and stops the background loop."""
    await h.coordinator.start()
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    await h.coordinator.stop()
    assert h.presenter.cleared == [0, 1]
    assert h.coordinator.state is LockState.UNLOCKED


async def test_nt1_integration_with_enforcement_gate_closed_on_tray_lost(h: Harness) -> None:
    """With the real EnforcementGate: it closes on TrayLost and stays closed after the coordinator gives up."""
    gate = h.gate
    h.launcher.result = False

    assert not gate.is_open
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert gate.is_open

    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.SHOWN

    await h.bus.publish(TrayLost())
    assert not gate.is_open
    assert h.coordinator.state is LockState.UNLOCKED

    for _ in range(3):
        h.clock.advance(2.0)
        await h.coordinator.tick()

    assert not gate.is_open
    assert h.unavailable == [TrayUnavailable("tray_unavailable")]
    assert h.coordinator.state is LockState.UNLOCKED


# ---------------------------------------------------------------- delivery order


async def test_nt3_clear_is_not_overtaken_by_a_slow_older_show(h: Harness) -> None:
    """A grant during a slow show is delivered after it, so the overlay ends up dismissed."""
    pause = Pause()
    h.presenter.before_show = pause
    showing = asyncio.create_task(h.lock())
    await pause.entered.wait()
    await h.bus.publish(UnlockGranted("cmd-order"))
    assert [name for name, _ in h.presenter.calls] == ["show"]

    pause.release.set()
    await showing
    assert [name for name, _ in h.presenter.calls] == ["show", "clear"]
    assert h.presenter.current is None


async def test_nt3_superseded_show_is_never_dispatched(h: Harness) -> None:
    """A show that is queued behind a slow one and then revoked never reaches the presenter."""
    pause = Pause()
    h.presenter.before_show = pause
    showing = asyncio.create_task(h.lock())
    await pause.entered.wait()
    await h.bus.publish(LockRequested("schedule_closed", "Parent"))
    await h.bus.publish(UnlockGranted("cmd-superseded"))

    pause.release.set()
    await showing
    assert h.shown_generations() == [1]
    assert h.presenter.current is None


async def test_nt3_reentrant_grant_inside_show_does_not_deadlock(h: Harness) -> None:
    """A presenter that publishes UnlockGranted while drawing is not blocked by the delivery path."""

    async def grant_while_drawing(_request: LockScreenRequest) -> None:
        await h.bus.publish(UnlockGranted("cmd-reentrant"))

    h.presenter.on_show = grant_while_drawing
    async with asyncio.timeout(1.0):
        await h.lock()
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.current is None


# ---------------------------------------------------------------- NT1 gate and sessions


async def test_nt1_no_show_while_gate_never_opened(h: Harness) -> None:
    """Without a connected tray the gate is closed and nothing is shown."""
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.shown_generations() == []


async def test_nt1_no_show_after_console_moves_to_another_session(tmp_path: Path) -> None:
    """The gate closes by itself when the console changes; the coordinator must respect that."""
    sessions = FakeSessionInfo(active=CHILD_SESSION)
    h = Harness(tmp_path, session_info=sessions)
    await h.coordinator.start()
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    sessions.set_active(OTHER_SESSION)
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.shown_generations() == []
    await h.coordinator.stop()


async def test_nt1_tray_refused_by_gate_is_never_a_launch_target(tmp_path: Path) -> None:
    """A tray from a non-console session is ignored by the gate and by the coordinator."""
    h = Harness(tmp_path, session_info=FakeSessionInfo(active=CHILD_SESSION))
    await h.coordinator.start()
    await h.bus.publish(TrayConnected(OTHER_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(TrayLost())
    await h.coordinator.tick()
    assert h.launcher.launched_sessions == []
    await h.coordinator.stop()


async def test_nt1_tray_refused_by_an_open_gate_does_not_replace_the_child(tmp_path: Path) -> None:
    """A second tray outside the console cannot take over while the child's tray keeps the gate open."""
    h = Harness(tmp_path, session_info=FakeSessionInfo(active=CHILD_SESSION))
    await h.coordinator.start()
    await h.lock()
    await h.bus.publish(TrayConnected(OTHER_SESSION))
    assert h.shown_generations() == [1]
    await h.bus.publish(LockShown(h.coordinator.generation, OTHER_SESSION))
    assert h.coordinator.state is LockState.LOCK_PENDING

    await h.bus.publish(TrayLost())
    assert h.launcher.launched_sessions == [CHILD_SESSION]
    await h.coordinator.stop()


@pytest.mark.parametrize("kind", ["logoff", "console_disconnect"])
async def test_nt1_ended_session_is_forgotten_and_never_launched_again(h: Harness, kind: str) -> None:
    """After the session ends there is no further launch, no give-up, no cached lock and no accepted ack."""
    await h.lock()
    await h.bus.publish(TrayLost())
    await h.bus.publish(SessionChanged(kind, CHILD_SESSION))
    for _ in range(4):
        h.clock.advance(2.0)
        await h.coordinator.tick()
    await h.bus.publish(LockShown(h.coordinator.generation, CHILD_SESSION))

    assert h.launcher.launched_sessions == [CHILD_SESSION]
    assert h.unavailable == []
    assert h.coordinator.state is LockState.UNLOCKED


@pytest.mark.parametrize("kind", ["logoff", "console_disconnect"])
async def test_nt1_ended_session_drops_the_lock_without_calling_the_gone_tray(h: Harness, kind: str) -> None:
    """The session end alone drops the lock; the next tray gets a defensive clear and no replay."""
    await h.lock("parent_lock")
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    h.presenter.calls.clear()

    await h.bus.publish(SessionChanged(kind, CHILD_SESSION))
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.calls == []

    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.presenter.calls == [("clear", 1)]


async def test_nt1_another_session_ending_keeps_the_child_session(h: Harness) -> None:
    """A logoff of a different account does not stop the relaunch for the child."""
    await h.lock()
    await h.bus.publish(SessionChanged("logoff", OTHER_SESSION))
    await h.bus.publish(TrayLost())
    assert h.launcher.launched_sessions == [CHILD_SESSION]


# ---------------------------------------------------------------- requests with no tray


@pytest.mark.parametrize("departure", [TrayLost(), SessionChanged("logoff", CHILD_SESSION)])
async def test_nt1_request_overtaken_by_the_departure_is_not_cached(tmp_path: Path, departure: object) -> None:
    """A slow subscriber lets the departure run first; the late request must not be kept for later."""
    slow = Pause()
    h = Harness(tmp_path, ahead=slow)
    await h.coordinator.start()
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    asking = asyncio.create_task(h.bus.publish(LockRequested("parent_lock", "Parent")))
    await slow.entered.wait()
    await h.bus.publish(departure)

    slow.release.set()
    await asking
    assert h.coordinator.state is LockState.UNLOCKED

    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.shown_generations() == []
    await h.coordinator.stop()


async def test_nt1_request_before_the_first_connect_is_not_replayed(h: Harness) -> None:
    """With no tray yet there is nothing to cache: the meter sends the lock again once one connects."""
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.state is LockState.UNLOCKED

    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.shown_generations() == []


# ---------------------------------------------------------------- grant filter


async def test_nt3_every_queued_repeat_is_ignored_after_grant(h: Harness) -> None:
    """All repeats of the granted lock are dropped for 5 s, not only the first one."""
    await h.lock()
    await h.bus.publish(UnlockGranted("cmd-repeats"))
    for _ in range(2):
        h.clock.advance(1.0)
        await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
        assert h.coordinator.state is LockState.UNLOCKED
    assert h.shown_generations() == [1]


async def test_nt3_fresh_parent_lock_right_after_grant_is_shown(h: Harness) -> None:
    """A new parent lock right after an unlock shows at once: the grant filter never drops it."""
    await h.lock("parent_lock")
    await h.bus.publish(UnlockGranted("cmd-parent"))
    await h.bus.publish(LockRequested("parent_lock", "Parent"))
    assert h.coordinator.state is LockState.LOCK_PENDING
    assert h.shown_generations() == [1, 2]


async def test_nt3_grant_while_unlocked_arms_no_filter(h: Harness) -> None:
    """A grant with no active lock must not swallow the next lock request."""
    await h.lock()
    h.clock.advance(5.5)
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.UNLOCKED
    await h.bus.publish(UnlockGranted("cmd-idle"))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.state is LockState.LOCK_PENDING


# ---------------------------------------------------------------- reconnect


async def test_nt1_reshow_after_reconnect_ignores_the_old_tray_ack(h: Harness) -> None:
    """The replacement overlay has its own generation, so a late ack of the old one cannot confirm it."""
    await h.lock()
    await h.bus.publish(TrayLost())
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.shown_generations() == [1, 2]

    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.LOCK_PENDING
    await h.bus.publish(LockShown(generation=2, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.SHOWN


async def test_f1_1_repeated_connect_reshows_but_does_not_renew_the_silence_window(h: Harness) -> None:
    """Only a LockRequested renews the 5 s window; a tray saying Hello again does not."""
    await h.lock()
    h.clock.advance(3.0)
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.shown_generations() == [1, 2]

    h.clock.advance(1.9)
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.LOCK_PENDING

    h.clock.advance(0.2)  # 5.1 s after the only request
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.UNLOCKED


async def test_nt3_connect_while_unlocked_sends_clear(h: Harness) -> None:
    """The first connection (and every later one) dismisses a leftover overlay."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.presenter.calls == [("clear", 0)]


async def test_nt3_failed_connect_clear_is_retried(h: Harness) -> None:
    """Generation 0 is a real pending clear, not "nothing to clear"."""
    h.presenter.fail_clear_times = 1
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.coordinator.tick()
    assert h.presenter.cleared == [0]


# ---------------------------------------------------------------- give-up timing


async def _three_launches_with_short_reconnects(h: Harness) -> None:
    """Launch at 0 s, 2 s and 4 s; each time the tray returns for 1 s. Ends connected at 6 s."""
    await h.lock()
    for _ in range(3):
        await h.bus.publish(TrayLost())
        h.clock.advance(1.0)
        await h.bus.publish(TrayConnected(CHILD_SESSION))
        h.clock.advance(1.0)
    assert len(h.launcher.launched_sessions) == 3


@pytest.mark.parametrize("lost_at", [6.0, 29.5])
async def test_nt1_gives_up_after_brief_reconnects_inside_window(h: Harness, lost_at: float) -> None:
    """A brief reconnect does not erase the launch history used to give up."""
    await _three_launches_with_short_reconnects(h)
    h.clock.advance(lost_at - 6.0)
    await h.bus.publish(TrayLost())
    await h.coordinator.tick()
    assert h.unavailable == [TrayUnavailable("tray_unavailable")]
    assert len(h.launcher.launched_sessions) == 3


async def test_nt1_relaunches_again_when_oldest_launch_leaves_window(h: Harness) -> None:
    """Exactly 30 s after the first launch it no longer counts, so a fourth launch is allowed."""
    await _three_launches_with_short_reconnects(h)
    h.clock.advance(24.0)
    await h.bus.publish(TrayLost())
    await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 4
    assert h.unavailable == []


# ---------------------------------------------------------------- start and stop


async def test_nt1_nothing_is_shown_or_launched_before_start(tmp_path: Path) -> None:
    """Handlers stay passive until start(); the connection itself is still remembered."""
    h = Harness(tmp_path)
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(TrayLost())
    await h.coordinator.tick()
    assert h.shown_generations() == []
    assert h.launcher.launched_sessions == []


async def test_nt1_nothing_is_shown_or_launched_after_stop_then_restart_works(h: Harness) -> None:
    """After stop() the module is passive; a Supervisor restart makes it work again."""
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.coordinator.stop()
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    await h.bus.publish(TrayLost())
    await h.coordinator.tick()
    assert h.shown_generations() == []
    assert h.launcher.launched_sessions == []

    await h.coordinator.start()
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.shown_generations() == [1]


async def test_nt1_stop_drains_in_flight_show_then_clears(h: Harness) -> None:
    """stop() waits for the show already under way and clears after it."""
    pause = Pause()
    h.presenter.before_show = pause
    showing = asyncio.create_task(h.lock())
    await pause.entered.wait()
    stopping = asyncio.create_task(h.coordinator.stop())
    await asyncio.sleep(0.01)
    await h.bus.publish(LockRequested("schedule_closed", "Parent"))
    assert not stopping.done()

    pause.release.set()
    await asyncio.gather(showing, stopping)
    assert [name for name, _ in h.presenter.calls] == ["show", "clear"]
    assert h.presenter.current is None


# ---------------------------------------------------------------- hung calls


def test_nt1_default_call_timeout_is_below_health_timeout() -> None:
    """A hung call must end before the Supervisor would call the module hung."""
    assert lock_coordinator._CALL_TIMEOUT_SEC < SupervisorConfig().health_timeout


async def test_f1_1_hung_show_times_out_and_is_retried(tmp_path: Path) -> None:
    """A show that never returns counts as a failure and is retried on the next tick."""
    h = Harness(tmp_path, call_timeout_sec=0.05)
    await h.coordinator.start()
    h.presenter.before_show = hang
    async with asyncio.timeout(1.0):
        await h.lock()
    h.presenter.before_show = None
    await h.coordinator.tick()
    assert h.shown_generations() == [1, 1]
    assert h.presenter.current == LockScreenRequest(1, "quota_exhausted", "Parent")
    await h.coordinator.stop()


async def test_nt3_hung_clear_times_out_and_is_retried(tmp_path: Path) -> None:
    """A clear that never returns stays pending and is retried."""
    h = Harness(tmp_path, call_timeout_sec=0.05)
    await h.coordinator.start()
    await h.lock()
    h.presenter.before_clear = hang
    async with asyncio.timeout(1.0):
        await h.bus.publish(UnlockGranted("cmd-hung"))
    h.presenter.before_clear = None
    await h.coordinator.tick()
    assert h.presenter.current is None
    await h.coordinator.stop()


async def test_nt1_hung_launch_times_out(tmp_path: Path) -> None:
    """A launcher that never returns does not block the bus or later retries."""
    h = Harness(tmp_path, call_timeout_sec=0.05)
    await h.coordinator.start()
    await h.lock()
    h.launcher.on_launch = hang
    async with asyncio.timeout(1.0):
        await h.bus.publish(TrayLost())
        h.clock.advance(2.0)
        await h.coordinator.tick()
    assert len(h.launcher.launched_sessions) == 2
    await h.coordinator.stop()


# ---------------------------------------------------------------- parent lock follows the meter


async def test_f1_1_parent_lock_stays_while_repeated_and_ends_after_silence(h: Harness) -> None:
    """The meter repeats a held parent lock; when it stops, the 5 s silence rule clears the overlay."""
    await h.lock("parent_lock")
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    for _ in range(15):
        h.clock.advance(2.0)
        await h.bus.publish(LockRequested("parent_lock", "Parent"))
        await h.coordinator.tick()
    assert h.coordinator.state is LockState.SHOWN
    assert h.shown_generations() == [1]

    h.clock.advance(5.0)
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.current is None


async def test_f1_1_parent_lock_lifted_by_add_time_does_not_stay(h: Harness) -> None:
    """Review repro: `add_time` lifts the lock in the meter without any UnlockGranted."""
    await h.lock("parent_lock")
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    h.clock.advance(4.9)  # meter silence, still inside the 5 s deadline
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.SHOWN

    h.clock.advance(0.2)
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.presenter.cleared == [0, 1]
    assert h.presenter.current is None


async def test_nt4_add_time_in_closed_slot_shows_the_real_reason(h: Harness) -> None:
    """Review repro: the screen must name the rule that holds now and who set it."""
    await h.lock("parent_lock")
    for _ in range(20):
        h.clock.advance(2.0)
        await h.bus.publish(LockRequested("schedule_closed", "Mom"))
        await h.coordinator.tick()
    assert h.presenter.current is not None
    assert h.presenter.current.reason_code == "schedule_closed"
    assert h.presenter.current.set_by == "Mom"


@pytest.mark.parametrize("periodic_reason", ["quota_exhausted", "schedule_closed", "degraded_night"])
async def test_nt4_periodic_lock_replaces_a_parent_lock(h: Harness, periodic_reason: str) -> None:
    """The meter ranks the reasons itself, so whatever it sends now is the reason on screen."""
    await h.lock("parent_lock")
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    h.clock.advance(2.0)
    await h.bus.publish(LockRequested(periodic_reason, "Mom"))
    assert h.coordinator.state is LockState.LOCK_PENDING
    assert h.presenter.shown[-1] == LockScreenRequest(2, periodic_reason, "Mom")


async def test_nt4_parent_lock_takes_over_active_periodic_lock(h: Harness) -> None:
    """A parent lock arriving while another lock is active takes over with a new generation."""
    await h.lock("quota_exhausted")
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    h.clock.advance(1.0)
    await h.bus.publish(LockRequested("parent_lock", "Mom"))
    assert h.coordinator.state is LockState.LOCK_PENDING
    assert h.coordinator.generation == 2
    assert h.presenter.shown[-1] == LockScreenRequest(2, "parent_lock", "Mom")

    h.clock.advance(10.0)  # no repeat any more: even a parent lock ends
    await h.coordinator.tick()
    assert h.coordinator.state is LockState.UNLOCKED


async def test_nt3_after_parent_lock_grant_periodic_requests_lock_again(h: Harness) -> None:
    """After a parent lock ends by a grant, periodic requests lock again under the existing rules."""
    await h.lock("parent_lock")
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))

    await h.bus.publish(UnlockGranted("cmd-unlock-parent"))
    assert h.coordinator.state is LockState.UNLOCKED

    # A periodic request right after a parent_lock grant is not blocked by the grant filter
    # (the filter only remembers the old reason, which was parent_lock).
    h.clock.advance(0.5)
    await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
    assert h.coordinator.state is LockState.LOCK_PENDING
    assert h.coordinator.generation == 2
    assert h.presenter.shown[-1] == LockScreenRequest(2, "quota_exhausted", "Parent")


async def test_nt1_long_held_parent_lock_returns_after_relaunch_only_on_request(h: Harness) -> None:
    """A long-held parent lock comes back after a tray relaunch because the meter asks again."""
    await h.lock("parent_lock")
    await h.bus.publish(LockShown(generation=1, session_id=CHILD_SESSION))
    for _ in range(30):
        h.clock.advance(2.0)
        await h.bus.publish(LockRequested("parent_lock", "Parent"))
        await h.coordinator.tick()
    assert h.coordinator.state is LockState.SHOWN

    await h.bus.publish(TrayLost())
    assert h.coordinator.state is LockState.UNLOCKED
    assert h.launcher.launched_sessions == [CHILD_SESSION]

    h.clock.advance(1.0)
    await h.bus.publish(TrayConnected(CHILD_SESSION))
    assert h.shown_generations() == [1]

    await h.bus.publish(LockRequested("parent_lock", "Parent"))
    await h.bus.publish(LockShown(generation=2, session_id=CHILD_SESSION))
    assert h.coordinator.state is LockState.SHOWN
    assert h.presenter.current == LockScreenRequest(2, "parent_lock", "Parent")
