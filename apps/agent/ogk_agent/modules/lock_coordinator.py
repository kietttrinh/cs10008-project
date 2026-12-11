"""Coordinate the full-screen lock overlay with the user-session tray.

Why this module exists: when screen time is exhausted or the schedule closes, the service
must ask the user-session tray to display a transparent lock overlay (showing why and who
set the rule, NT4, plus the ask-for-time button, NT3, and emergency help, NT6). Whenever the
tray is lost in a known child session, the coordinator tries up to 3 times in a sliding 30 s
window to relaunch it (fast phase). If the tray still cannot be shown 2 s after the third
try, the coordinator clears any active lock, publishes `TrayUnavailable("tray_unavailable")`
once, and keeps trying one launch every 30 s (recovery phase) until a tray connects or the
session ends (NT1: no hidden mode, never fall back to an opaque lock).

The meter owns the life of a lock: it ranks the reasons and repeats the winning one about every
2 s. This module therefore keeps no lock of its own. A request that is not repeated for 5 s is
cleared, and a lock is dropped when its tray or session goes away; the meter sends a lock that
still holds again on its first tick after the gate reopens.

Two rules keep the screen consistent with the state machine. Decisions are made under the
state lock and only queued there; one delivery path then talks to the presenter in that
order, outside the lock. Every call to the outside world has a time limit.

Owner: SV-Client · Task: T-079
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable
from enum import StrEnum

import structlog

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.ports import LockPresenter, LockScreenRequest, TrayLauncher
from ogk_agent.platform.session_signals import SessionInfo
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

log = structlog.get_logger()

_TICK_INTERVAL_SEC = 0.5
_ACK_TIMEOUT_SEC = 3.0
_STALE_LOCK_SEC = 5.0
_GRANT_COOLDOWN_SEC = 5.0
_RELAUNCH_INTERVAL_SEC = 2.0
_RELAUNCH_WINDOW_SEC = 30.0
_MAX_RELAUNCHES = 3
_CALL_TIMEOUT_SEC = 0.8


class LockState(StrEnum):
    """States of the lock overlay state machine.

    Owner: SV-Client · Task: T-079
    """

    UNLOCKED = "UNLOCKED"
    LOCK_PENDING = "LOCK_PENDING"
    SHOWN = "SHOWN"


class _PresenterQueue:
    """Send show and clear commands to the presenter one at a time, in decision order.

    A command is a `LockScreenRequest` (show) or an `int` (clear up to that generation).
    Whoever calls `drain()` first delivers everything queued. Later callers return at once
    instead of waiting, so a presenter that publishes an event while it is being called
    cannot deadlock: its command is simply delivered next.

    Owner: SV-Client · Task: T-079
    """

    def __init__(
        self,
        presenter: LockPresenter,
        *,
        timeout_sec: float,
        may_show: Callable[[LockScreenRequest], bool],
        show_failed: Callable[[LockScreenRequest], Awaitable[None]],
        clear_finished: Callable[[int, bool], Awaitable[None]],
    ) -> None:
        self._presenter = presenter
        self._timeout = timeout_sec
        self._may_show = may_show
        self._show_failed = show_failed
        self._clear_finished = clear_finished
        self._commands: deque[LockScreenRequest | int] = deque()
        self._idle = asyncio.Event()
        self._idle.set()

    def put(self, command: LockScreenRequest | int) -> None:
        """Queue a command; an identical command already at the end is not repeated."""
        if not self._commands or self._commands[-1] != command:
            self._commands.append(command)

    async def drain(self) -> None:
        """Deliver the queued commands unless another caller is already doing so."""
        if not self._idle.is_set():
            return
        self._idle.clear()
        try:
            while self._commands:
                await self._send(self._commands.popleft())
        finally:
            self._idle.set()

    async def finish(self, generation: int) -> None:
        """Drop what is queued, wait for the call in flight, then send a last clear."""
        self._commands.clear()
        while not self._idle.is_set():
            await self._idle.wait()
        self.put(generation)
        await self.drain()

    async def _send(self, command: LockScreenRequest | int) -> None:
        if isinstance(command, int):
            await self._send_clear(command)
        elif self._may_show(command):  # checked now, not when queued: it may be superseded
            await self._send_show(command)

    async def _send_show(self, request: LockScreenRequest) -> None:
        try:
            await asyncio.wait_for(self._presenter.show(request), self._timeout)
        except Exception:  # includes TimeoutError
            log.warning("lock_presenter_show_failed", generation=request.generation)
            await self._show_failed(request)

    async def _send_clear(self, generation: int) -> None:
        try:
            await asyncio.wait_for(self._presenter.clear(generation), self._timeout)
        except Exception:  # includes TimeoutError
            log.warning("lock_presenter_clear_failed", generation=generation)
            await self._clear_finished(generation, False)
            return
        await self._clear_finished(generation, True)


class LockCoordinator(Module):
    """Drive the lock screen lifecycle (`UNLOCKED -> LOCK_PENDING -> SHOWN -> UNLOCKED`).

    All time measurements use `ctx.clock.monotonic()` so clock changes never affect timeouts.
    Attach `gate` to the bus BEFORE building this module (handlers run in subscription order)
    and pass the SAME `session_info` the gate got: a `TrayConnected` is accepted only if the
    gate is open and the tray is in the console session, which is the gate's own rule.
    Between `stop()` and the next `start()` nothing is shown or launched.

    Owner: SV-Client · Task: T-079
    """

    name = "lock_coordinator"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        presenter: LockPresenter,
        launcher: TrayLauncher,
        gate: EnforcementGate,
        session_info: SessionInfo | None = None,
        call_timeout_sec: float = _CALL_TIMEOUT_SEC,
        tick_interval_sec: float = _TICK_INTERVAL_SEC,
    ) -> None:
        super().__init__(bus, ctx)
        self._queue = _PresenterQueue(
            presenter,
            timeout_sec=call_timeout_sec,
            may_show=self._may_show,
            show_failed=self._on_show_failed,
            clear_finished=self._on_clear_finished,
        )
        self._launcher = launcher
        self._gate = gate
        self._session_info = session_info
        self._call_timeout = call_timeout_sec
        self._tick_interval = tick_interval_sec
        self._init_state()
        self._subscribe()

    def _init_state(self) -> None:
        self._lock = asyncio.Lock()
        self._running = False
        self._state = LockState.UNLOCKED
        self._generation = 0
        self._current_request: LockScreenRequest | None = None
        self._last_requested_mono: float | None = None
        self._last_shown_attempt_mono: float | None = None
        # (expiry, reason_code, set_by) of the lock that was just granted away.
        self._grant_filter: tuple[float, str, str] | None = None
        self._session_id: int | None = None
        self._tray_connected = False
        self._tray_unavailable = False
        self._pending_clear_gen: int | None = None
        self._launch_times: deque[float] = deque()
        self._last_recovery_launch_mono: float | None = None
        self._task: asyncio.Task[None] | None = None

    @property
    def state(self) -> LockState:
        """Current state of the lock overlay."""
        return self._state

    @property
    def generation(self) -> int:
        """Current lock generation counter (increments on each distinct lock)."""
        return self._generation

    def _subscribe(self) -> None:
        self.bus.subscribe(LockRequested, self._on_lock_requested)
        self.bus.subscribe(LockShown, self._on_lock_shown)
        self.bus.subscribe(UnlockGranted, self._on_unlock_granted)
        self.bus.subscribe(TrayConnected, self._on_tray_connected)
        self.bus.subscribe(TrayLost, self._on_tray_lost)
        self.bus.subscribe(SessionChanged, self._on_session_changed)

    async def start(self) -> None:
        """Start accepting lock requests and start the 0.5 s background tick loop."""
        if self._task is not None:
            return
        self._running = True
        self._task = asyncio.create_task(self._run_loop(), name="lock-coordinator")

    async def stop(self) -> None:
        """Go passive, let the presenter call in flight end, clear the overlay, end the loop."""
        async with self._lock:
            self._running = False
            clear_gen = max(self._generation, self._pending_clear_gen or 0)
            self._pending_clear_gen = clear_gen  # kept for a retry if this clear fails
            self._reset_to_unlocked()
        try:
            # Before cancelling the loop: it may be the one delivering right now.
            await self._queue.finish(clear_gen)
        finally:
            await self._cancel_loop()

    async def _cancel_loop(self) -> None:
        task = self._task
        self._task = None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def health(self) -> HealthReport:
        """Report unhealthy if the background loop crashed or tray gave up."""
        if self._task is not None and self._task.done() and not self._task.cancelled():
            return HealthReport(ok=False, code="tick_stopped")
        if self._tray_unavailable:
            return HealthReport(ok=True, code="tray_unavailable")
        return HealthReport(ok=True)

    async def _run_loop(self) -> None:
        while True:
            await asyncio.sleep(self._tick_interval)
            try:
                await self.tick()
            except Exception:
                log.warning("lock_coordinator_tick_failed")

    async def _on_lock_requested(self, event: LockRequested) -> None:
        """Renew the 5 s window; a new reason or owner also starts a new generation.

        The meter ranks the reasons itself, so the latest request is the one that holds now.
        With no accepted tray the request is not kept: the meter sends it again once one connects.
        """
        async with self._lock:
            if not self._running or not self._tray_connected:
                return
            now = self.ctx.clock.monotonic()
            if self._is_stale_repeat(event, now):
                return
            cur = self._current_request
            self._last_requested_mono = now
            if cur is None or (cur.reason_code, cur.set_by) != (event.reason_code, event.set_by):
                self._announce(event.reason_code, event.set_by, now)
        await self._queue.drain()

    def _is_stale_repeat(self, event: LockRequested, now: float) -> bool:
        """True for a repeat of the granted lock that was already on its way when the grant came.

        A parent lock is never filtered: a new `lock_now` right after an unlock must show at once.
        The meter itself drops a parent lock that it decided before the grant.
        """
        if self._grant_filter is None or event.reason_code == "parent_lock":
            return False
        until, reason_code, set_by = self._grant_filter
        return now < until and (event.reason_code, event.set_by) == (reason_code, set_by)

    def _announce(self, reason_code: str, set_by: str, now: float) -> None:
        """Start a new generation of the lock and queue its show."""
        self._generation += 1
        self._state = LockState.LOCK_PENDING
        self._pending_clear_gen = None
        self._current_request = LockScreenRequest(self._generation, reason_code, set_by)
        self._last_shown_attempt_mono = now
        self._queue.put(self._current_request)

    def _clear_and_unlock(self) -> None:
        """Queue a clear for the current generation, remember it until delivered, and unlock."""
        self._pending_clear_gen = self._generation
        self._queue.put(self._generation)
        self._reset_to_unlocked()

    async def _on_lock_shown(self, event: LockShown) -> None:
        async with self._lock:
            if self._state is LockState.UNLOCKED:
                # A late ack arriving after an unlock is answered with clear and never relocks.
                self._queue.put(event.generation)
            elif (
                event.generation == self._generation
                and self._session_id is not None
                and event.session_id == self._session_id
            ):
                self._state = LockState.SHOWN
        await self._queue.drain()

    async def _on_unlock_granted(self, _event: UnlockGranted) -> None:
        async with self._lock:
            cur = self._current_request
            if cur is not None:  # LOCK_PENDING or SHOWN
                until = self.ctx.clock.monotonic() + _GRANT_COOLDOWN_SEC
                self._grant_filter = (until, cur.reason_code, cur.set_by)
                self._clear_and_unlock()
        await self._queue.drain()

    async def _on_tray_connected(self, event: TrayConnected) -> None:
        async with self._lock:
            accepted = self._accepts_tray(event.session_id)
            if accepted:
                self._mark_tray_connected(event.session_id)
            self._sync_overlay_on_connect(accepted)
        await self._queue.drain()

    def _mark_tray_connected(self, session_id: int) -> None:
        """Record the connected child session and reset any tray outage state."""
        self._session_id = session_id
        self._tray_connected = True
        if self._tray_unavailable:
            self._tray_unavailable = False
            self._launch_times.clear()
            self._last_recovery_launch_mono = None

    def _sync_overlay_on_connect(self, accepted: bool) -> None:
        """Show the active lock again, or send a defensive clear when there is none."""
        cur = self._current_request
        if cur is None:
            # Dismisses an overlay left by a lost clear or by a previous service process.
            self._queue.put(self._generation)
        elif accepted:
            # The new generation stops an old tray's ack confirming the replacement. The 5 s
            # window is NOT renewed: only the meter can say that the lock still holds.
            self._announce(cur.reason_code, cur.set_by, self.ctx.clock.monotonic())

    def _accepts_tray(self, session_id: int) -> bool:
        """The gate's rule; its handler has already run. An open gate alone is not enough:
        it stays open for the child while a tray in another session is refused.
        """
        if not self._gate.is_open:
            return False
        return self._session_info is None or session_id == self._session_info.active_console_session()

    async def _on_tray_lost(self, _event: TrayLost) -> None:
        """Drop the lock with its tray (no clear: nobody is there) and start the relaunch."""
        launch_session: int | None = None
        async with self._lock:
            self._tray_connected = False
            self._reset_to_unlocked()
            if self._running and not self._tray_unavailable:
                launch_session = self._schedule_relaunch(self.ctx.clock.monotonic())
        if launch_session is not None:
            await self._try_launch(launch_session)

    async def _on_session_changed(self, event: SessionChanged) -> None:
        """Forget a session that ended, and its lock, on the same signals that close the gate."""
        if event.kind not in ("logoff", "console_disconnect"):
            return
        async with self._lock:
            if event.session_id != self._session_id:
                return
            self._session_id = None
            self._tray_connected = False
            self._reset_to_unlocked()

    async def tick(self) -> None:
        """Perform all time-based checks: pending clear retry, stale lock, ack timeout, and tray relaunch."""
        async with self._lock:
            if not self._running:
                return
            launch_session, give_up = self._evaluate_tick(self.ctx.clock.monotonic())
        if give_up:
            await self.bus.publish(TrayUnavailable("tray_unavailable"))
        if launch_session is not None:
            await self._try_launch(launch_session)
        await self._queue.drain()

    def _evaluate_tick(self, now: float) -> tuple[int | None, bool]:
        """Queue due commands; return (session to launch the tray in, whether we just gave up)."""
        if self._pending_clear_gen is not None:
            self._queue.put(self._pending_clear_gen)
        if self._tray_connected:
            if self._state is not LockState.UNLOCKED:
                self._tick_connected(now)
            return None, False
        return self._tick_disconnected(now)

    def _tick_connected(self, now: float) -> None:
        """Clear a lock the meter stopped repeating, or show an unacknowledged one again."""
        cur = self._current_request
        # Every reason is repeated while it holds, a parent lock included, so silence means lifted.
        is_stale = (
            cur is not None
            and self._last_requested_mono is not None
            and now - self._last_requested_mono >= _STALE_LOCK_SEC
        )
        if is_stale:
            self._clear_and_unlock()
        elif (
            self._state is LockState.LOCK_PENDING
            and cur is not None
            and (self._last_shown_attempt_mono is None or now - self._last_shown_attempt_mono >= _ACK_TIMEOUT_SEC)
        ):
            self._last_shown_attempt_mono = now
            self._queue.put(cur)

    def _tick_disconnected(self, now: float) -> tuple[int | None, bool]:
        if self._session_id is None:  # no child session to launch in, so nothing has failed
            return None, False
        if self._tray_unavailable:
            if (
                self._last_recovery_launch_mono is not None
                and now - self._last_recovery_launch_mono >= _RELAUNCH_WINDOW_SEC
            ):
                self._last_recovery_launch_mono = now
                return self._session_id, False
            return None, False
        self._prune_launch_window(now)
        if self._launch_times and now - self._launch_times[-1] < _RELAUNCH_INTERVAL_SEC:
            return None, False
        if len(self._launch_times) < _MAX_RELAUNCHES:
            return self._schedule_relaunch(now), False
        self._give_up_fast_phase()
        return None, True

    def _give_up_fast_phase(self) -> None:
        """Enter the 30 s recovery phase and clear any lock; nothing is kept for later.

        The meter sends a lock that still holds again once a tray reconnects.
        """
        self._tray_unavailable = True
        self._last_recovery_launch_mono = self._launch_times[-1]
        if self._current_request is not None:
            self._clear_and_unlock()
        log.warning("lock_tray_unavailable")

    def _prune_launch_window(self, now: float) -> None:
        while self._launch_times and now - self._launch_times[0] >= _RELAUNCH_WINDOW_SEC:
            self._launch_times.popleft()

    def _schedule_relaunch(self, now: float) -> int | None:
        self._prune_launch_window(now)
        if self._session_id is None or len(self._launch_times) >= _MAX_RELAUNCHES:
            return None
        self._launch_times.append(now)
        return self._session_id

    def _reset_to_unlocked(self) -> None:
        self._state = LockState.UNLOCKED
        self._current_request = None
        self._last_requested_mono = None
        self._last_shown_attempt_mono = None

    def _may_show(self, request: LockScreenRequest) -> bool:
        """Last check before a show leaves: still current, still running, gate open (NT1)."""
        return self._running and request == self._current_request and self._gate.is_open

    async def _on_show_failed(self, request: LockScreenRequest) -> None:
        async with self._lock:
            if self._current_request == request:
                # Force retry on the very next tick when show fails.
                self._last_shown_attempt_mono = None

    async def _on_clear_finished(self, generation: int, delivered: bool) -> None:
        async with self._lock:
            pending = self._pending_clear_gen
            if delivered:
                if pending is not None and pending <= generation:
                    self._pending_clear_gen = None
            elif pending is None or generation > pending:
                self._pending_clear_gen = generation

    async def _try_launch(self, session_id: int) -> None:
        if not self._running or session_id != self._session_id:
            return
        try:
            ok = await asyncio.wait_for(self._launcher.launch_in_session(session_id), self._call_timeout)
        except Exception:  # includes TimeoutError
            log.warning("lock_tray_relaunch_failed")
            return
        if ok:
            log.info("lock_tray_relaunched")
        else:
            log.warning("lock_tray_relaunch_refused")
