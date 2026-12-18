"""Start and recover the tray for the current console session.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from threading import Event
from typing import Any, Literal

import structlog

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.ports import LaunchResult, TrayLauncher
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import SessionChanged, TrayConnected, TrayLost, TrayUnavailable
from ogk_agent.service.event_bus import EventBus

log = structlog.get_logger()
_BACKOFF = (1, 2, 4)
_HELLO_SEC = 10.0
_STABLE_SEC = 10.0
_LAUNCH_SEC = 15.0
_CALL_TIMEOUT_SEC = 5.0
_RECOVERY_SEC = 30.0
_PROCESS_POLL_SEC = 0.25
_TERMINATION_SEC = 2.0


@dataclass(frozen=True, slots=True)
class _LaunchAttempt:
    """Share cancellation and the handoff of a new process between two tasks."""

    cancelled: Event
    ready: asyncio.Future[LaunchResult]
    claimed: asyncio.Future[bool]


class TraySupervisor(Module):
    """Own the single launch worker and the console session's recovery schedule.

    Owner: SV-Client · Task: T-101
    """

    name = "tray_supervisor"

    def __init__(self, bus: EventBus, ctx: AgentContext, *, launcher: TrayLauncher, sessions: SessionInfo) -> None:
        super().__init__(bus, ctx)
        self._launcher = launcher
        self._sessions = sessions
        self._lifecycle = asyncio.Lock()
        self._running = False
        self._session: int | None = None
        self._task: asyncio.Task[None] | None = None
        self._operation: asyncio.Task[Any] | None = None
        self._changed = asyncio.Event()
        self._started = asyncio.Event()
        self._pid: int | None = None
        self._creation_time: int | None = None
        self._retired: tuple[int, int, int | None] | None = None
        self._deadline: float | None = None
        self._connected_at: float | None = None
        self._launching = False
        self._connected = self._greeted = False
        self._failures = 0
        bus.subscribe(SessionChanged, self._on_session_changed)
        bus.subscribe(TrayConnected, self._on_connected)
        bus.subscribe(TrayLost, self._on_lost)

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        session = self._sessions.logged_on_console_session()
        if session is not None:
            self._begin(session)
        self._started.set()

    async def stop(self) -> None:
        async with self._lifecycle:
            self._running = False
            self._started.set()
            # Abandon a hung native thread on shutdown. The attempt still owns any late result.
            await self._leave()

    async def health(self) -> HealthReport:
        task = self._task
        if task is not None and task.done() and not task.cancelled() and task.exception() is not None:
            return HealthReport(ok=False, code="tray_supervision_failed")
        return HealthReport(ok=True, code="tray_unavailable" if self._failures >= 3 else "ok")

    def request_recovery(self, session_id: int | None) -> None:
        """Wake the existing supervision loop after the overlay drops its lock.

        Owner: SV-Client · Task: T-101
        """
        if self._connected and (session_id is None or session_id == self._session):
            self._connected = False
            self._changed.set()

    def _begin(self, session: int) -> None:
        self._session = session
        self._pid = self._deadline = self._creation_time = self._connected_at = None
        self._connected = self._greeted = False
        self._launching = True
        self._task = asyncio.create_task(self._run(session), name="tray-supervisor")

    async def _leave(self) -> None:
        task, self._task = self._task, None
        self._session = self._pid = self._deadline = self._creation_time = self._connected_at = None
        self._connected = self._greeted = self._launching = False
        self._failures = 0
        self._changed.set()
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _on_session_changed(self, event: SessionChanged) -> None:
        async with self._lifecycle:
            if not self._running:
                return
            if event.kind in ("logoff", "console_disconnect") and event.session_id == self._session:
                await self._leave()
            elif event.kind in ("logon", "console_connect"):
                await self._arrive(event)

    async def _arrive(self, event: SessionChanged) -> None:
        session = event.session_id
        if not self._arrival_is_current(event):
            return
        if self._session != session:
            await self._leave()
        if not self._arrival_is_current(event):
            return
        self._failures = 0
        self._changed.set()
        if self._task is None or self._task.done():
            self._begin(session)

    def _arrival_is_current(self, event: SessionChanged) -> bool:
        if event.kind == "console_connect":
            return event.session_id == self._sessions.logged_on_console_session()
        return event.session_id == self._sessions.active_console_session()

    def commit_hello(self, session: int, pid: int, creation_time: int) -> bool:
        """Re-check the active launch under the presence lock and mark it connected atomically."""
        if not self._matches_hello(session, pid, creation_time):
            return False
        self._mark_connected()
        return True

    async def _on_connected(self, event: TrayConnected) -> None:
        if event.pid is None:
            accepted = self._active(event.session_id)
        else:
            accepted = self._matches_hello(event.session_id, event.pid, event.creation_time)
        if accepted:
            self._mark_connected()

    def _mark_connected(self) -> None:
        self._connected = self._greeted = True
        if self._connected_at is None:
            self._connected_at = self.ctx.clock.monotonic()
        self._changed.set()

    async def _on_lost(self, event: TrayLost) -> None:
        self.request_recovery(event.session_id)

    async def admit_hello(self, session: int, pid: int, creation_time: int) -> bool:
        """Check a verified peer before the bridge commits its connection."""
        # The pipe listens first, so discovery may still be about to start.
        await self._started.wait()
        return await self.accepts_hello(session, pid, creation_time)

    async def accepts_hello(self, session: int, pid: int, creation_time: int) -> bool:
        """Check the greeting window and reopen the exact instance recorded at launch."""
        while self._active(session) and self._launching:
            self._changed.clear()
            await self._changed.wait()
        if not self._matches_hello(session, pid, creation_time) or not await self._check_alive(pid):
            return False
        return self._matches_hello(session, pid, creation_time)

    async def _check_alive(self, pid: int) -> bool:
        check = asyncio.create_task(self._is_running(pid))
        check.add_done_callback(lambda _task: self._changed.set())
        deadline = self.ctx.clock.monotonic() + _CALL_TIMEOUT_SEC
        await self._wait_until(deadline, lambda: not check.done())
        if not check.done():
            log.warning("tray_process_check_failed", code="call_timeout")
            return False
        return check.result()

    def _matches_hello(self, session: int, pid: int, creation_time: int | None) -> bool:
        return (
            self._active(session)
            and pid == self._pid
            and creation_time is not None
            and creation_time == self._creation_time
            and self._deadline is not None
            and self.ctx.clock.monotonic() < self._deadline
        )

    def _active(self, session: int) -> bool:
        return self._running and session == self._session == self._sessions.active_console_session()

    async def _run(self, session: int) -> None:
        while self._active(session):
            started = self.ctx.clock.monotonic()
            recovering = self._failures >= 3
            outcome = await self._attempt(session)
            if not self._active(session):
                return
            if outcome == "lost":
                continue
            if self._failures < 3:
                self._failures += 1
                if self._failures == 3:
                    log.warning("tray_unavailable", count=self._failures)
                    await self.bus.publish(TrayUnavailable("tray_unavailable"))
            if self._failures >= 3:
                base = started if recovering else self.ctx.clock.monotonic()
                await self._wait_until(base + _RECOVERY_SEC, lambda: self._failures >= 3 and self._active(session))
            elif outcome in ("exited", "quick_lost"):
                await self._delay(2, session)

    async def _attempt(self, session: int) -> Literal["failed", "exited", "lost", "quick_lost"]:
        """Try once, with short retries only while the user token is becoming ready."""
        self._greeted = self._connected
        if not self._connected:
            self._connected_at = None
        result = await self._launch(session)
        for delay in _BACKOFF:
            if result.status != "not_ready" or not self._active(session):
                break
            await self._delay(delay, session)
            if not self._active(session):
                return "failed"
            result = await self._launch(session)
        if self._pid is None or not self._active(session):
            return "failed"
        return await self._watch(session, self._pid)

    async def _launch(self, session: int) -> LaunchResult:
        self._launching = True
        try:
            await self._await_operation()
            if not self._active(session):
                return LaunchResult("fault", "console_changed")
            result = await self._wait_for_launch(session)
            self._pid = self._creation_time = self._deadline = None
            if (
                result.status == "launched"
                and result.pid is not None
                and result.creation_time is not None
                and self._retired != (session, result.pid, result.creation_time)
            ):
                self._retired = None
                self._pid, self._creation_time = result.pid, result.creation_time
                self._deadline = self.ctx.clock.monotonic() + _HELLO_SEC
            return result
        finally:
            self._launching = False
            self._changed.set()

    async def _wait_for_launch(self, session: int) -> LaunchResult:
        loop = asyncio.get_running_loop()
        attempt = _LaunchAttempt(Event(), loop.create_future(), loop.create_future())
        self._track_operation(self._complete_launch(session, attempt))
        try:
            deadline = self.ctx.clock.monotonic() + _LAUNCH_SEC
            await self._wait_until(deadline, lambda: not attempt.ready.done())
            if not attempt.ready.done():
                log.warning("tray_launch_failed", code="launch_timeout")
                return LaunchResult("fault", "launch_timeout")
            if not self._active(session):
                return LaunchResult("fault", "console_changed")
            attempt.claimed.set_result(True)
            return attempt.ready.result()
        finally:
            if not attempt.claimed.done():
                attempt.cancelled.set()
                attempt.claimed.set_result(False)

    async def _complete_launch(self, session: int, attempt: _LaunchAttempt) -> None:
        result = await self._call_launcher(session, attempt.cancelled)
        attempt.ready.set_result(result)
        self._changed.set()
        if not await attempt.claimed and result.status == "launched" and result.pid is not None:
            await self._cleanup_abandoned(session, result.pid, result.creation_time)

    async def _cleanup_abandoned(self, session: int, pid: int, creation_time: int | None) -> None:
        self._retired = (session, pid, creation_time)
        if not await self._end_process(pid):
            return
        deadline = self.ctx.clock.monotonic() + _TERMINATION_SEC
        while self.ctx.clock.monotonic() < deadline:
            if not await self._check_alive(pid):
                return
            await self._wait_change(min(deadline - self.ctx.clock.monotonic(), _PROCESS_POLL_SEC))
            if not self._running:
                return

    async def _await_operation(self) -> None:
        if self._operation is not None:
            # The previous worker still owns its attempt until it returns and cleans up.
            await asyncio.shield(asyncio.gather(self._operation, return_exceptions=True))

    async def _bounded_operation[T](
        self, work: Coroutine[Any, Any, T], *, default: T, log_event: str
    ) -> tuple[bool, T]:
        await self._await_operation()
        operation = self._track_operation(work)
        deadline = self.ctx.clock.monotonic() + _CALL_TIMEOUT_SEC
        await self._wait_until(deadline, lambda: not operation.done())
        if not operation.done():
            log.warning(log_event, code="call_timeout")
            return False, default
        return True, operation.result()

    def _track_operation[T](self, work: Coroutine[Any, Any, T]) -> asyncio.Task[T]:
        task = self._operation = asyncio.create_task(work)
        task.add_done_callback(self._clear_operation)
        return task

    def _clear_operation(self, task: asyncio.Task[Any]) -> None:
        if self._operation is task:
            self._operation = None
            self._changed.set()

    async def _call_launcher(self, session: int, cancelled: Event) -> LaunchResult:
        try:
            return await self._launcher.launch_in_session(session, cancelled=cancelled)
        except Exception as error:
            log.warning("tray_launch_failed", error_type=type(error).__name__)
            return LaunchResult("fault", "launcher_failed")

    async def _is_running(self, pid: int) -> bool:
        try:
            return await self._launcher.is_running(pid)
        except Exception as error:
            log.warning("tray_process_check_failed", error_type=type(error).__name__)
            return False

    async def _end_process(self, pid: int) -> bool:
        try:
            await self._launcher.terminate(pid)
        except Exception as error:
            log.warning("tray_terminate_failed", error_type=type(error).__name__)
            return False
        return True

    async def _watch(self, session: int, pid: int) -> Literal["failed", "exited", "lost", "quick_lost"]:
        while self._active(session) and self._deadline is not None and not self._greeted:
            if self.ctx.clock.monotonic() >= self._deadline:
                break
            checked, alive = await self._bounded_operation(
                self._is_running(pid), default=True, log_event="tray_process_check_failed"
            )
            if self._greeted:
                break
            if not checked:
                self._retire(session, pid)
                return "failed"
            if not alive:
                self._retire(session, pid)
                return "exited"
            await self._wait_change(min(self._deadline - self.ctx.clock.monotonic(), _PROCESS_POLL_SEC))
        greeted = self._greeted
        self._deadline = None
        while self._active(session) and self._connected:
            self._check_stable()
            await self._wait_change(_PROCESS_POLL_SEC)
        stable = greeted and self._check_stable()
        terminated = True
        if self._active(session):
            self._retire(session, pid)
            terminated = await self._terminate(session, pid)
        if not greeted or not terminated:
            return "failed"
        return "lost" if stable else "quick_lost"

    def _check_stable(self) -> bool:
        if self._connected_at is None or self.ctx.clock.monotonic() - self._connected_at < _STABLE_SEC:
            return False
        self._failures = 0
        return True

    async def _terminate(self, session: int, pid: int) -> bool:
        completed, terminated = await self._bounded_operation(
            self._end_process(pid), default=False, log_event="tray_terminate_failed"
        )
        if not completed:
            return False
        if not terminated:
            return True
        # TerminateProcess can return before Windows has finished closing the process.
        deadline = self.ctx.clock.monotonic() + _TERMINATION_SEC
        while self._active(session) and self.ctx.clock.monotonic() < deadline:
            checked, alive = await self._bounded_operation(
                self._is_running(pid), default=True, log_event="tray_process_check_failed"
            )
            if not checked:
                return False
            if not alive:
                return True
            await self._delay(_PROCESS_POLL_SEC, session)
        return True

    def _retire(self, session: int, pid: int) -> None:
        self._retired = (session, pid, self._creation_time)
        self._pid = self._deadline = self._creation_time = self._connected_at = None

    async def _delay(self, seconds: float, session: int) -> None:
        await self._wait_until(self.ctx.clock.monotonic() + seconds, lambda: self._active(session))

    async def _wait_until(self, deadline: float, keep_waiting: Callable[[], bool]) -> None:
        while keep_waiting():
            remaining = deadline - self.ctx.clock.monotonic()
            if remaining <= 0:
                return
            await self._wait_change(remaining)

    async def _wait_change(self, seconds: float) -> None:
        self._changed.clear()
        try:
            async with asyncio.timeout(seconds):
                await self._changed.wait()
        except TimeoutError:
            pass
