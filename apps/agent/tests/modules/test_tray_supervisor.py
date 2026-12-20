"""Exercise tray recovery using monotonic time and scripted processes.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.tray_supervisor import TraySupervisor
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.lock_screen import FakeTrayLauncher
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.ports import LaunchResult
from ogk_agent.service.bus_messages import SessionChanged, TrayConnected, TrayLost, TrayUnavailable
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.clock import TrustedTime

CHILD = 7


class Harness:
    def __init__(self, path: Path) -> None:
        self.bus = EventBus()
        self.clock = FakeClock()
        self.sessions = FakeSessionInfo(CHILD)
        self.launcher = FakeTrayLauncher()
        self.outages: list[TrayUnavailable] = []
        self.bus.subscribe(TrayUnavailable, self.note_outage)
        self.supervisor = TraySupervisor(
            self.bus,
            AgentContext(self.clock, TrustedTime(self.clock), path),
            launcher=self.launcher,
            sessions=self.sessions,
        )

    async def note_outage(self, event: TrayUnavailable) -> None:
        self.outages.append(event)

    async def advance(self, seconds: float) -> None:
        self.clock.advance(seconds)
        self.supervisor._changed.set()
        await settle()

    async def event(self, event: object) -> None:
        await self.bus.publish(event)
        await settle()


async def settle() -> None:
    for _ in range(30):
        await asyncio.sleep(0)


@pytest.fixture
async def h(tmp_path: Path) -> AsyncIterator[Harness]:
    state = Harness(tmp_path)
    try:
        yield state
    finally:
        await state.supervisor.stop()


@pytest.mark.parametrize("trigger", ["start", "logon", "console_connect"])
async def test_t101_launches_in_console(h: Harness, trigger: str) -> None:
    h.sessions.logged_on = trigger == "start"
    await h.supervisor.start()
    if trigger != "start":
        if trigger == "console_connect":
            h.sessions.logged_on = True
        await h.event(SessionChanged(trigger, CHILD))
    await settle()
    assert h.launcher.launched_sessions == [CHILD]


async def test_t101_logon_screen_never_counts_failure(h: Harness) -> None:
    h.sessions.logged_on = False
    await h.supervisor.start()
    await h.advance(60)
    assert h.launcher.launched_sessions == []
    assert h.outages == []


async def test_t101_retries_not_ready_on_monotonic_backoff(h: Harness) -> None:
    h.launcher.results = [LaunchResult("not_ready", "no_token")] * 3
    await h.supervisor.start()
    await settle()
    for count, delay in enumerate((1, 2, 4), start=1):
        await h.advance(delay - 0.125)
        assert len(h.launcher.launched_sessions) == count
        await h.advance(0.125)
        assert len(h.launcher.launched_sessions) == count + 1
    assert h.outages == []


async def test_t101_gives_up_without_hello_then_recovers_and_can_give_up_again(h: Harness) -> None:
    await h.supervisor.start()
    await settle()
    for count in range(3):
        assert len(h.launcher.launched_sessions) == count + 1
        await h.advance(10)
    assert h.outages == [TrayUnavailable("tray_unavailable")]
    health = await h.supervisor.health()
    assert (health.ok, health.code) == (True, "tray_unavailable")
    await h.advance(29)
    assert len(h.launcher.launched_sessions) == 3
    await h.advance(1)
    await h.advance(10)
    assert len(h.outages) == 1
    await h.advance(20)
    await h.event(TrayConnected(CHILD, h.launcher.last_pid, h.launcher.last_creation_time))
    await h.advance(10)
    await h.event(TrayLost(CHILD))
    for _ in range(3):
        await h.advance(10)
    assert len(h.outages) == 2


async def test_t101_silent_instance_is_terminated_and_late_hello_refused(h: Harness) -> None:
    h.launcher.results = [LaunchResult("launched", "ok", 41)]
    await h.supervisor.start()
    await settle()
    assert await h.supervisor.accepts_hello(CHILD, 41, 1)
    await h.advance(10)
    assert h.launcher.terminated_pids == [41]
    assert not await h.supervisor.accepts_hello(CHILD, 41, 1)
    assert await h.supervisor.accepts_hello(CHILD, h.launcher.last_pid, h.launcher.last_creation_time)


async def test_t101_early_exit_waits_two_seconds_and_lost_tray_is_replaced(h: Harness) -> None:
    await h.supervisor.start()
    await settle()
    h.launcher.live_pids.clear()
    await h.advance(1)
    await h.advance(1.75)
    assert h.launcher.launched_sessions == [CHILD]
    await h.advance(0.25)
    assert h.launcher.launched_sessions == [CHILD, CHILD]
    new_pid = h.launcher.last_pid
    await h.event(TrayConnected(CHILD, new_pid, h.launcher.creation_times[new_pid]))
    await h.advance(10)
    await h.event(TrayLost(CHILD))
    assert h.launcher.terminated_pids == [new_pid]
    assert len(h.launcher.launched_sessions) == 3


@pytest.mark.parametrize("action", ["logoff", "console_disconnect", "stop"])
async def test_t101_cancels_backoff(h: Harness, action: str) -> None:
    h.launcher.results = [LaunchResult("not_ready", "no_token")]
    await h.supervisor.start()
    await settle()
    if action == "stop":
        await h.supervisor.stop()
    else:
        await h.event(SessionChanged(action, CHILD))
    await h.event(TrayLost(CHILD))
    await h.advance(60)
    assert h.launcher.launched_sessions == [CHILD]
    assert h.outages == []


async def test_t101_single_flight_survives_departure_while_worker_is_busy(h: Harness) -> None:
    release = asyncio.Event()

    async def slow_launch(_session: int) -> None:
        if len(h.launcher.launched_sessions) == 2:
            assert h.launcher.terminated_pids == [1]
        await release.wait()

    h.launcher.on_launch = slow_launch
    await h.supervisor.start()
    await settle()
    await h.event(SessionChanged("logoff", CHILD))
    await h.event(SessionChanged("logon", CHILD))
    await h.event(SessionChanged("console_connect", CHILD))
    assert h.launcher.launched_sessions == [CHILD]
    release.set()
    await settle()
    assert h.launcher.terminated_pids == [1]
    assert h.launcher.launched_sessions == [CHILD, CHILD]


async def test_t101_faults_and_launcher_exceptions_count_without_fast_retries(h: Harness) -> None:
    h.launcher.results = [LaunchResult("fault", "access_denied"), RuntimeError("failed")]
    await h.supervisor.start()
    await settle()
    assert len(h.launcher.launched_sessions) == 3
    assert h.outages == []
    await h.advance(10)
    assert h.outages == [TrayUnavailable("tray_unavailable")]
    await h.event(SessionChanged("logon", CHILD))
    assert len(h.launcher.launched_sessions) == 4
    assert (await h.supervisor.health()).code == "ok"


async def test_t101_stable_success_resets_failures_and_foreign_events_leave_console_alone(h: Harness) -> None:
    await h.supervisor.start()
    await settle()
    for _ in range(4):
        pid = h.launcher.last_pid
        await h.event(TrayConnected(CHILD, pid, h.launcher.creation_times[pid]))
        await h.advance(10)
        await h.event(SessionChanged("logoff", CHILD + 1))
        await h.event(TrayLost(CHILD + 1))
        assert h.launcher.last_pid == pid
        await h.event(TrayLost(CHILD))
        assert h.launcher.last_pid != pid
    assert h.outages == []


async def test_t101_stop_during_worker_then_restart_does_not_overlap_launches(h: Harness) -> None:
    release = asyncio.Event()

    async def slow_launch(_session: int) -> None:
        await release.wait()

    h.launcher.on_launch = slow_launch
    await h.event(TrayConnected(CHILD))
    await h.event(TrayLost(CHILD))
    assert h.launcher.launched_sessions == []
    await h.supervisor.start()
    await settle()
    await h.supervisor.stop()
    await h.event(TrayLost(CHILD))
    await h.supervisor.start()
    await settle()
    assert h.launcher.launched_sessions == [CHILD]
    release.set()
    await settle()
    assert h.launcher.launched_sessions == [CHILD, CHILD]


async def test_t101_logoff_cancels_recovery_and_foreign_hello_cannot_reset_it(h: Harness) -> None:
    h.launcher.results = [LaunchResult("fault", "missing_image")] * 3
    await h.supervisor.start()
    await settle()
    await h.event(TrayConnected(CHILD + 1, 41))
    assert (await h.supervisor.health()).code == "tray_unavailable"
    await h.event(SessionChanged("logoff", CHILD))
    await h.advance(31)
    assert len(h.launcher.launched_sessions) == 3


async def test_t101_waits_for_asynchronous_termination_before_relaunch(h: Harness) -> None:
    async def request_termination(pid: int) -> None:
        # Windows can return before the process finishes exiting.
        h.launcher.terminated_pids.append(pid)

    h.launcher.terminate = request_termination
    await h.supervisor.start()
    await settle()
    pid = h.launcher.last_pid
    await h.event(TrayConnected(CHILD, pid, h.launcher.creation_times[pid]))
    await h.advance(10)
    await h.event(TrayLost(CHILD))
    assert h.launcher.terminated_pids == [pid]
    assert h.launcher.launched_sessions == [CHILD]
    h.launcher.live_pids.discard(pid)
    await h.advance(0.25)
    assert h.launcher.launched_sessions == [CHILD, CHILD]


async def test_t101_console_connect_ignores_logon_screen_but_logon_retries(h: Harness) -> None:
    h.sessions.logged_on = False
    h.launcher.results = [LaunchResult("not_ready", "no_token")]
    await h.supervisor.start()
    await h.event(SessionChanged("console_connect", CHILD))
    await h.advance(60)
    assert not h.launcher.launched_sessions and not h.outages
    await h.event(SessionChanged("logon", CHILD))
    assert h.launcher.launched_sessions == [CHILD]
    await h.advance(1)
    assert h.launcher.launched_sessions == [CHILD, CHILD]


async def test_t101_terminate_exception_does_not_poison_new_logon(h: Harness) -> None:
    async def fail_terminate(pid: int) -> None:
        raise OSError("private OS error")

    h.launcher.terminate = fail_terminate
    await h.supervisor.start()
    await settle()
    await h.advance(10)
    await h.event(SessionChanged("logon", CHILD))
    assert h.launcher.launched_sessions == [CHILD, CHILD]
    assert h.supervisor._operation is None


async def test_t101_is_running_exception_does_not_stop_supervision(h: Harness) -> None:
    async def fail_once(pid: int) -> bool:
        h.launcher.is_running = original_is_running
        raise OSError("private OS error")

    original_is_running = h.launcher.is_running
    h.launcher.is_running = fail_once
    await h.supervisor.start()
    await settle()
    await h.advance(2)
    assert h.launcher.launched_sessions == [CHILD, CHILD]
    assert (await h.supervisor.health()).ok


async def test_t101_silent_console_round_trip_restarts_hello_deadline(h: Harness) -> None:
    await h.supervisor.start()
    await settle()
    await h.event(TrayConnected(CHILD, h.launcher.last_pid, h.launcher.last_creation_time))
    h.sessions.set_active(CHILD + 1)
    h.supervisor._changed.set()
    await settle()
    h.sessions.set_active(CHILD)
    await h.event(SessionChanged("console_connect", CHILD))
    second = h.launcher.last_pid
    assert second == 2
    await h.advance(10)
    assert h.launcher.terminated_pids == [second]


async def test_t101_hung_launch_counts_once_and_stop_leaves_worker_pending(h: Harness) -> None:
    from ogk_agent.service.supervisor import SupervisorConfig

    release = asyncio.Event()

    async def hang(_session: int) -> None:
        await release.wait()

    h.launcher.on_launch = hang
    try:
        await h.supervisor.start()
        await settle()
        await h.advance(14)
        assert h.supervisor._failures == 0
        await h.advance(1)
        assert h.supervisor._failures == 1
        await h.advance(60)
        assert h.supervisor._failures == 1
        assert h.launcher.launched_sessions == [CHILD]
        await asyncio.wait_for(h.supervisor.stop(), SupervisorConfig().stop_timeout)
        assert not release.is_set()
    finally:
        release.set()
        await settle()


async def test_t101_reused_pid_cannot_greet(h: Harness) -> None:
    await h.supervisor.start()
    await settle()
    pid = h.launcher.last_pid
    assert not await h.supervisor.admit_hello(CHILD, pid, 999)
    assert not h.supervisor._connected


async def test_t101_rapid_disconnects_after_hello_backoff_and_report_outage(h: Harness) -> None:
    """Three quick losses within 10 s of Hello wait 2 s each and end in TrayUnavailable."""
    await h.supervisor.start()
    await settle()
    for expected in (1, 2):
        pid = h.launcher.last_pid
        await h.event(TrayConnected(CHILD, pid, h.launcher.creation_times[pid]))
        await h.event(TrayLost(CHILD))
        assert len(h.launcher.launched_sessions) == expected
        await h.advance(1.75)
        assert len(h.launcher.launched_sessions) == expected
        await h.advance(0.25)
        assert len(h.launcher.launched_sessions) == expected + 1
    pid = h.launcher.last_pid
    await h.event(TrayConnected(CHILD, pid, h.launcher.creation_times[pid]))
    await h.event(TrayLost(CHILD))
    assert h.outages == [TrayUnavailable("tray_unavailable")]
    assert (await h.supervisor.health()).code == "tray_unavailable"
    await h.advance(29)
    assert len(h.launcher.launched_sessions) == 3


async def test_t101_stalled_is_running_bounds_attempt_reports_outage_and_stops_within_budget(h: Harness) -> None:
    from ogk_agent.service.supervisor import SupervisorConfig

    release = asyncio.Event()

    async def hang_is_running(_pid: int) -> bool:
        await release.wait()
        return True

    h.launcher.is_running = hang_is_running
    try:
        await h.supervisor.start()
        await settle()
        for attempt in range(1, 4):
            await h.advance(4.5)
            assert h.supervisor._failures == attempt - 1
            await h.advance(0.5)
            assert h.supervisor._failures == attempt
            assert len(h.launcher.launched_sessions) == attempt
            if attempt < 3:
                previous, release = release, asyncio.Event()
                previous.set()
                await settle()
        assert h.outages == [TrayUnavailable("tray_unavailable")]
        await asyncio.wait_for(h.supervisor.stop(), SupervisorConfig().stop_timeout)
        assert not release.is_set()
    finally:
        release.set()
        await settle()


async def test_t101_stalled_terminate_counts_as_failure_blocks_relaunch_and_stops_within_budget(h: Harness) -> None:
    from ogk_agent.service.supervisor import SupervisorConfig

    release = asyncio.Event()

    async def hang_terminate(pid: int) -> None:
        h.launcher.terminated_pids.append(pid)
        await release.wait()
        h.launcher.live_pids.discard(pid)

    h.launcher.terminate = hang_terminate
    try:
        await h.supervisor.start()
        await settle()
        for attempt in range(1, 4):
            pid = h.launcher.last_pid
            await h.event(TrayConnected(CHILD, pid, h.launcher.creation_times[pid]))
            await h.event(TrayLost(CHILD))
            await h.advance(4.5)
            assert h.supervisor._failures == attempt - 1
            await h.advance(0.5)
            assert h.supervisor._failures == attempt
            assert len(h.launcher.launched_sessions) == attempt
            if attempt < 3:
                previous, release = release, asyncio.Event()
                previous.set()
                await settle()
        assert h.outages == [TrayUnavailable("tray_unavailable")]
        await asyncio.wait_for(h.supervisor.stop(), SupervisorConfig().stop_timeout)
        assert not release.is_set()
    finally:
        release.set()
        await settle()


async def test_t101_abandoned_launch_waits_for_exit_and_retires_pid(h: Harness) -> None:
    """An unclaimed late process is terminated, waited on up to 2 s, and retired before relaunch."""
    release = asyncio.Event()

    async def slow_first_launch(_session: int) -> None:
        if len(h.launcher.launched_sessions) == 1:
            await release.wait()

    async def async_terminate(pid: int) -> None:
        h.launcher.terminated_pids.append(pid)

    h.launcher.on_launch = slow_first_launch
    h.launcher.terminate = async_terminate
    await h.supervisor.start()
    await settle()
    await h.advance(15)
    assert h.supervisor._failures == 1
    release.set()
    await settle()
    assert h.launcher.terminated_pids == [1]
    assert h.supervisor._retired == (CHILD, 1, 1)
    assert h.launcher.launched_sessions == [CHILD]
    await h.advance(1.75)
    assert h.launcher.launched_sessions == [CHILD]
    h.launcher.live_pids.discard(1)
    await h.advance(0.25)
    assert h.launcher.launched_sessions == [CHILD, CHILD]
