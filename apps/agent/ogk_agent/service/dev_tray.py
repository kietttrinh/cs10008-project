"""Visible console stand-in for testing enforcement in the user's session.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Callable
from typing import Protocol

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import (
    AppBlocked,
    GraceStarted,
    LockRequested,
    OfflineModeChanged,
    PolicyRejected,
    PowerEvent,
    QuotaWarning,
    SessionChanged,
    TrayConnected,
    TrayLost,
    UnlockGranted,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus

BANNER = "DEV TRAY STAND-IN: this console window is the visible tray (NT1); developer use only"
Activity = Callable[[], tuple[int | None, int | None]]
Notice = AppBlocked | GraceStarted | LockRequested | OfflineModeChanged | PolicyRejected | QuotaWarning | UnlockGranted


class Locker(Protocol):
    """The console can request a lock through Windows or a test double."""

    def lock(self) -> None: ...


_MAX_LOCKS_ENV = "OGK_DEV_MAX_LOCKS"


def max_locks_from_environment() -> int | None:
    """Read the demo's lock limit (1 to 100) from the environment; anything else means "no limit".

    A tester who runs a short quota would otherwise be locked out again and again with no way
    to press Ctrl+C. The demo script sets this to 2: one lock, one relock, then the PC is left
    alone so the tester can unlock and stop the agent.
    """
    import os

    raw = os.environ.get(_MAX_LOCKS_ENV, "")
    if raw.isdigit() and 1 <= int(raw) <= 100:
        return int(raw)
    return None


class ConsoleLines:
    """Print lines from a helper thread so a paused console can never freeze the agent.

    On Windows a console pauses every program that writes to it while the user has clicked into
    the window (QuickEdit selection). The agent used to print from its event loop, so one click
    stopped the quota clock and the lock until Enter was pressed. `write` only puts the line on a
    queue; a daemon thread does the (possibly blocking) printing. If the queue is full the
    newest line is dropped, because losing a demo message is better than stopping enforcement.
    """

    def __init__(self, sink: Callable[[str], None], capacity: int = 1000) -> None:
        import queue
        import threading

        self._queue: queue.Queue[str | threading.Event] = queue.Queue(maxsize=capacity)
        self._sink = sink
        self._thread = threading.Thread(target=self._run, name="ogk-console-lines", daemon=True)
        self._thread.start()

    def write(self, line: str) -> None:
        import queue

        try:
            self._queue.put_nowait(line)
        except queue.Full:
            pass

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until everything written so far was printed (tests and a clean exit)."""
        import threading

        marker = threading.Event()
        self._queue.put(marker)
        return marker.wait(timeout)

    def _run(self) -> None:
        import threading

        while True:
            item = self._queue.get()
            if isinstance(item, threading.Event):
                item.set()
            else:
                self._sink(item)


_CONSOLE = ConsoleLines(lambda line: print(line, flush=True))


def stamp(line: str) -> str:
    """Put the local time (HH:MM:SS.mmm) before a line when the demo asks for it (OGK_DEV_TIMESTAMPS=1).

    The tester compares these times with `status` (its `updated_at` is UTC) to see whether a delay
    comes from the agent or from the console.
    """
    import os
    import time

    if os.environ.get("OGK_DEV_TIMESTAMPS") != "1":
        return line
    now = time.time()
    return f"{time.strftime('%H:%M:%S', time.localtime(now))}.{int(now * 1000) % 1000:03d} {line}"


def flush_console_lines(timeout: float = 5.0) -> bool:
    """Wait for the dev tray's pending console lines (tests read the captured output after this)."""
    return _CONSOLE.flush(timeout)


class CurrentSessionAsConsole:
    """DEMO ONLY: pretend the session that runs this process is the console session.

    The agent only enforces for the person at the machine's console: the gate, AppGuard and the
    meter all compare session ids with `active_console_session()`. Over Remote Desktop (or a
    Hyper-V "enhanced session") the person sits in a different session from the physical
    console, so nothing would ever be enforced and the demo would show nothing. This wrapper
    answers "the console is where I run" and passes every other question to Windows. It is only
    built when the demo switch `OGK_DEV_ANY_SESSION=1` is set together with `--dev-tray`; the
    real service never builds it.
    """

    def __init__(self, real: SessionInfo) -> None:
        self._real = real

    def active_console_session(self) -> int | None:
        import os

        return self._real.session_of_pid(os.getpid())

    def logged_on_console_session(self) -> int | None:
        return self.active_console_session()

    def session_of_pid(self, pid: int) -> int | None:
        return self._real.session_of_pid(pid)

    def active_console_sid(self) -> str | None:
        """The real answer names the physical console's user, so use it only when that is us."""
        if self._real.active_console_session() != self.active_console_session():
            return None
        return self._real.active_console_sid()

    def user_session_count(self) -> int:
        return self._real.user_session_count()


class DevTrayStandIn:
    """Open the gate from a visible console and print operational codes for the tester."""

    def __init__(
        self,
        bus: EventBus,
        session_info: SessionInfo,
        locker: Locker,
        *,
        activity: Activity | None = None,
        max_locks: int | None = None,
    ) -> None:
        self._bus = bus
        self._session_info = session_info
        self._locker = locker
        self._activity = activity
        self._max_locks = max_locks
        self._locks = 0
        self._poller: asyncio.Task[None] | None = None
        self._desktop_ready = True
        self._sleep_sec: int | None = None
        self._started = False
        self._session_id: int | None = None
        # Subscribe once so repeated starts cannot handle a single request twice.
        for event_type in (
            AppBlocked,
            LockRequested,
            GraceStarted,
            QuotaWarning,
            UnlockGranted,
            PolicyRejected,
            OfflineModeChanged,
        ):
            bus.subscribe(event_type, self._on_notice)

    async def start(self) -> None:
        if self._started:
            return
        print(BANNER, flush=True)
        self._started = True
        active = self._session_info.active_console_session()
        if active is None:
            return
        # Polling Windows input and locking are safe only from the console user's process.
        if self._activity is not None and self._session_info.session_of_pid(os.getpid()) != active:
            self._print("console_session_required")
            return
        self._session_id = active
        await self._bus.publish(TrayConnected(active))
        if self._activity is not None:
            self._desktop_ready = True
            _, self._sleep_sec = self._activity()
            self._poller = asyncio.create_task(self._poll_activity())

    async def stop(self) -> None:
        self._started = False
        if self._poller is not None:
            self._poller.cancel()
            await asyncio.gather(self._poller, return_exceptions=True)
            self._poller = None
        if self._session_id is not None:
            self._session_id = None
            await self._bus.publish(TrayLost())

    async def _poll_activity(self) -> None:
        """Keep the meter supplied with fresh input while the Windows console runs."""
        last = time.monotonic()
        while self._session_id is not None:
            await asyncio.sleep(1)
            now = time.monotonic()
            self.note_loop_gap(now - last)
            last = now
            await self.sample_activity()

    def note_loop_gap(self, gap_sec: float) -> None:
        """Report when a one-second poll came back much later: the agent's event loop was blocked."""
        if gap_sec > 2.5:
            self._print(f"event_loop_stall seconds={gap_sec - 1:.1f}")

    async def sample_activity(self) -> None:
        """Report desktop changes and forward only an idle duration to the meter."""
        session_id = self._session_id
        if self._activity is None or session_id is None:
            return
        if session_id != self._session_info.active_console_session():
            self._session_id = None
            await self._bus.publish(TrayLost())
            await self._bus.publish(SessionChanged("console_disconnect", session_id))
            return
        idle_sec, sleep_sec = self._activity()
        if sleep_sec is not None:
            # A change of two seconds is longer than the rounding between the two clocks.
            if self._sleep_sec is not None and sleep_sec - self._sleep_sec >= 2:
                await self._bus.publish(PowerEvent("resume"))
            self._sleep_sec = sleep_sec
        desktop_ready = idle_sec is not None
        if desktop_ready != self._desktop_ready:
            self._desktop_ready = desktop_ready
            await self._bus.publish(SessionChanged("unlock" if desktop_ready else "lock", session_id))
        if idle_sec is not None:
            await self._bus.publish(UserInput(idle_sec))

    def health(self) -> HealthReport:
        """Let the supervisor restart the tray if its input polling task crashes."""
        if self._poller is not None and self._poller.done() and self._session_id is not None:
            return HealthReport(ok=False, code="dev_tray_poll_failed")
        return HealthReport(ok=True)

    async def _on_notice(self, event: Notice) -> None:
        if not self._started:
            return
        match event:
            case LockRequested(reason_code=reason):
                if self._session_id is not None and self._session_id == self._session_info.active_console_session():
                    if not self._desktop_ready:
                        return  # already locked: keep the demo's second lock for after the unlock
                    if self._max_locks is not None and self._locks >= self._max_locks:
                        self._print("lock_skipped reason=demo_limit")
                        return
                    self._locks += 1
                    line = f"lock reason={reason}"
                    try:
                        self._locker.lock()
                    except OSError:
                        line += " code=lock_workstation_failed"
                    self._print(line)
            case GraceStarted(seconds=seconds, reason_code=reason):
                self._print(f"grace seconds={seconds} reason={reason}")
            case QuotaWarning(minutes_left=minutes):
                self._print(f"quota_warning minutes_left={minutes}")
            case UnlockGranted():
                self._print("unlock_granted")
            case PolicyRejected(code=code):
                self._print(f"policy_rejected code={code}")
            case OfflineModeChanged(mode=mode):
                self._print(f"offline_mode_changed mode={mode}")
            case AppBlocked(exe_name=name, reason_code=reason, category=category):
                # What the real tray would explain to the child (NT4): which app, why, which group.
                self._print(f"app_blocked name={name} reason={reason} category={category}")

    @staticmethod
    def _print(line: str) -> None:
        _CONSOLE.write(stamp(f"dev_tray: {line}"))


class DevTrayModule(Module):
    """Give the stand-in the same start and stop lifecycle as the other modules."""

    name = "dev_tray"

    def __init__(self, bus: EventBus, ctx: AgentContext, tray: DevTrayStandIn) -> None:
        super().__init__(bus, ctx)
        self._tray = tray

    async def start(self) -> None:
        await self._tray.start()

    async def stop(self) -> None:
        await self._tray.stop()

    async def health(self) -> HealthReport:
        return self._tray.health()
