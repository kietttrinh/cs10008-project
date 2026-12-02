"""Platform-neutral service host: runs the agent's event loop in its own thread.

Windows talks to a service through two threads that are NOT ours to block:
- the service main thread (`SvcDoRun`), which must keep the SCM informed while starting
  (silence for about 30 s and the SCM kills the service);
- the control-handler thread (`SvcStop`), which must return at once.

So the agent gets a third thread with a fresh asyncio loop, and this class is the
glue: `start()` launches that thread and reports progress, `request_stop()` only
signals (safe for the control handler), `wait()` sleeps until there is something to
do, and `stop()` does the slow part (stop the agent, join the thread, report).

Nothing here imports pywin32. The Windows adapter
(`platform/windows/service_framework.py`) implements `ServiceControl` with the real
calls; tests use `platform/fake/service_control.py`.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import asyncio
import enum
import threading
import time
from collections.abc import Callable, Sequence
from typing import Protocol


class ServiceState(enum.Enum):
    """The four states this service reports to Windows.

    Owner: SV-Client · Task: T-013
    """

    START_PENDING = "start_pending"
    RUNNING = "running"
    STOP_PENDING = "stop_pending"
    STOPPED = "stopped"


class ServiceControl(Protocol):
    """Port to the service manager. Log calls carry short CODES only, never text with
    data in it (a domain, a path, an exception message).

    Owner: SV-Client · Task: T-013
    """

    def report(self, state: ServiceState, checkpoint: int = 0, wait_hint_ms: int = 0, exit_code: int = 0) -> None: ...
    def log_info(self, code: str) -> None: ...
    def log_error(self, code: str) -> None: ...


class AgentLike(Protocol):
    """What the host needs from an agent (`service.agent.Agent` in production).

    Owner: SV-Client · Task: T-013
    """

    @property
    def launched(self) -> threading.Event: ...
    async def run(self) -> None: ...
    def request_stop(self) -> None: ...
    def shutdown_budget(self) -> float: ...
    def publish_threadsafe(self, event: object) -> bool: ...


class ServiceEntry(Protocol):
    """Port for the process entry point (`python -m ogk_agent.service`).

    The real one wraps pywin32 (`platform/windows/service_framework.py`); the fake is
    `platform/fake/service_entry.py`.

    Owner: SV-Client · Task: T-013
    """

    def run_under_scm(self) -> None:
        """The SCM started this process: connect to it and run the service."""

    def handle_command_line(self, argv: Sequence[str]) -> int:
        """Run install/remove/start/stop/debug; `argv[0]` is the program name."""
        ...


# The SCM gives up on a service that stays in START_PENDING for about 30 s; give up
# a little earlier ourselves so the failure is ours, recorded and restartable.
START_DEADLINE_S = 25.0


class ServiceHost:
    """Owns the agent's loop thread and the order of the reported states.

    Reporting rules, so the SCM never sees an impossible order such as RUNNING after
    STOP_PENDING:
    - A report is sent OUTSIDE the lock (a slow call must never hold up the control
      handler), but it is counted "in flight" under the lock.
    - Once a stop is requested, `start()` begins no new report.
    - `request_stop()` reports STOP_PENDING itself. If another report is in flight at
      that moment, it leaves a note instead, and that report's sender sends
      STOP_PENDING right after its own. `stop()` waits for in-flight reports before
      it reports STOPPED.

    Owner: SV-Client · Task: T-013
    """

    def __init__(
        self,
        agent_factory: Callable[[], AgentLike],
        control: ServiceControl,
        *,
        tick: float = 0.5,
        start_wait_hint_ms: int = 5000,
        stop_wait_hint_ms: int = 30000,
        start_deadline_s: float = START_DEADLINE_S,
    ) -> None:
        self._factory = agent_factory
        self._control = control
        self._tick = tick  # how often START_PENDING is repeated while waiting
        self._start_hint_ms = start_wait_hint_ms  # must stay above `tick`
        self._stop_hint_ms = stop_wait_hint_ms
        self._start_deadline_s = start_deadline_s
        self.finished = threading.Event()  # set when the loop thread has ended
        self._stop_requested = threading.Event()
        self._wake = threading.Event()  # "stop requested OR finished": what wait() sleeps on
        # "the agent object exists now, or start() has nothing left to wait for":
        # wakes start() at once when the loop thread has built the agent.
        self._progress = threading.Event()
        self._lock = threading.Lock()  # held only to read or change the fields below
        self._idle = threading.Condition(self._lock)  # "no report in flight"
        self._in_flight = 0
        self._stop_report_owed = False
        self._agent: AgentLike | None = None
        self._thread: threading.Thread | None = None
        self._exit_code = 0
        self._stop_lock = threading.Lock()  # makes stop() run once
        self._stop_result: bool | None = None

    @property
    def exit_code(self) -> int:
        """0 after a normal life, 1 after the agent failed, ended by itself or was too slow to start."""
        return self._exit_code

    def start(self) -> bool:
        """Start the loop thread; return True once the agent launched and RUNNING was
        reported. Return False (no RUNNING) if it failed, timed out or a stop came first."""
        with self._lock:
            if self._thread is not None or self._stop_requested.is_set():
                return False
            # daemon: if the agent ever hangs past stop(), the process can still exit.
            self._thread = threading.Thread(target=self._work, name="ogk-agent-loop", daemon=True)
            self._thread.start()
        self._control.log_info("service_starting")
        if not self._report_unless_stopping(ServiceState.START_PENDING, checkpoint=1):
            return False
        if not self._wait_for_launch() or not self._report_unless_stopping(ServiceState.RUNNING):
            return False
        self._control.log_info("service_running")
        return True

    def request_stop(self) -> None:
        """Signal a stop and report STOP_PENDING; return at once. Never joins: the SCM
        control handler calls it. Later calls only signal again."""
        with self._lock:
            first = not self._stop_requested.is_set()
            self._stop_requested.set()
            report_now = first and self._in_flight == 0
            if first and not report_now:
                self._stop_report_owed = True  # the report in flight sends it after itself
            if report_now:
                self._in_flight += 1
            agent = self._agent
        self._wake.set()
        self._progress.set()
        if agent is not None:
            agent.request_stop()  # thread-safe and non-blocking by contract
        if report_now:
            self._send(ServiceState.STOP_PENDING, 1, self._stop_hint_ms)

    def wait(self, timeout: float | None = None) -> bool:
        """Sleep until a stop was requested or the loop thread ended; False on timeout."""
        return self._wake.wait(timeout)

    def publish(self, event: object) -> bool:
        """Hand a Windows session/power event to the agent's bus. Safe from any thread.

        Called on the SCM control-handler thread, so it never blocks and never raises:
        the lock is held only to read the agent field, and the agent does the
        thread-hop itself (`loop.call_soon_threadsafe`). Returns False and drops the
        event when no agent is running (not built yet, stopping, or already gone); the
        log line is the fixed code `event_dropped`, never the event's content.
        """
        with self._lock:
            agent = self._agent
        accepted = agent is not None and not self._stop_requested.is_set() and agent.publish_threadsafe(event)
        if not accepted:
            self._control.log_info("event_dropped")
        return accepted

    def stop_budget(self, default: float) -> float:
        """How long `stop()` should wait: `default`, or more if the agent needs it."""
        with self._lock:
            agent = self._agent
        return default if agent is None else max(default, agent.shutdown_budget())

    def stop(self, timeout: float = 10.0) -> bool:
        """Stop the agent, join its thread, report STOPPED. Return False if the thread
        did not end within `timeout`. Runs once; later calls return the first result."""
        with self._stop_lock:
            if self._stop_result is None:
                self._stop_result = self._stop_once(timeout)
            return self._stop_result

    def _stop_once(self, timeout: float) -> bool:
        self._control.log_info("service_stopping")
        self.request_stop()  # reports STOP_PENDING unless that already happened
        with self._lock:
            thread = self._thread
        if thread is not None:
            thread.join(timeout)
        in_time = thread is None or not thread.is_alive()
        if not in_time:
            self._control.log_error("agent_stop_timeout")
        with self._lock:
            # A late START_PENDING/RUNNING and the STOP_PENDING owed after it must land
            # first. No new report can begin now: a stop was requested.
            self._idle.wait_for(lambda: self._in_flight == 0, timeout=timeout)
            exit_code = self._exit_code
        self._control.report(ServiceState.STOPPED, exit_code=exit_code)
        self._control.log_info("service_stopped")
        return in_time

    def _wait_for_launch(self) -> bool:
        """Block until the agent launched (True) or failed / was stopped / missed the
        start deadline (False), repeating START_PENDING with a growing checkpoint."""
        deadline = time.monotonic() + self._start_deadline_s
        checkpoint = 1
        while (outcome := self._launch_outcome()) is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._record_failure("start_timeout")
                self.request_stop()  # wakes SvcDoRun, which then runs the normal stop
                return False
            agent = self._agent
            signal = agent.launched if agent is not None else self._progress
            if signal.wait(min(self._tick, remaining)):
                continue  # something happened: look again before reporting
            checkpoint += 1
            if not self._report_unless_stopping(ServiceState.START_PENDING, checkpoint):
                return False
        return outcome

    def _launch_outcome(self) -> bool | None:
        """True once the agent launched, False if it never will, None while still unknown.

        An agent may launch and end before this thread looks. It still did launch, so
        RUNNING is reported first and the failure follows.

        `finished` is read FIRST. The loop thread sets `launched` before `finished`, so
        "ended" read first and "not launched" read after it really means never launched.
        Read the other way round, the whole run could fit between the two reads.
        """
        if self._stop_requested.is_set():
            return False
        ended = self.finished.is_set()
        agent = self._agent
        if agent is not None and agent.launched.is_set():
            return True
        return False if ended else None

    def _report_unless_stopping(self, state: ServiceState, checkpoint: int = 0) -> bool:
        """Send a start-side report, unless a stop was requested (then send nothing)."""
        with self._lock:
            if self._stop_requested.is_set():
                return False
            self._in_flight += 1
        hint = self._start_hint_ms if state is ServiceState.START_PENDING else 0
        self._send(state, checkpoint, hint)
        return True

    def _send(self, state: ServiceState, checkpoint: int, wait_hint_ms: int) -> None:
        """Send one report outside the lock (the caller counted it in flight), then
        send the STOP_PENDING that a stop request left for us, if any."""
        owed = False
        try:
            self._control.report(state, checkpoint=checkpoint, wait_hint_ms=wait_hint_ms)
        finally:
            with self._lock:
                owed, self._stop_report_owed = self._stop_report_owed, False
                if not owed:
                    self._in_flight -= 1
                    self._idle.notify_all()
        if owed:  # still counted in flight, so stop() keeps waiting for it
            self._send(ServiceState.STOP_PENDING, 1, self._stop_hint_ms)

    def _work(self) -> None:
        """Body of the loop thread: build the agent, run it, record how it ended."""
        try:
            agent = self._factory()
            if self._adopt(agent):
                asyncio.run(agent.run())  # a fresh loop, closed (and cleaned) on return
            if not self._stop_requested.is_set():
                self._record_failure("agent_ended")  # it must only end when asked to
        # This is the top of a thread: nothing above it could handle an error, so
        # everything is caught, recorded as a TYPE NAME only, and turned into exit 1.
        except BaseException as exc:
            self._record_failure(type(exc).__name__)
        finally:
            self.finished.set()
            self._wake.set()
            self._progress.set()

    def _adopt(self, agent: AgentLike) -> bool:
        """Publish the agent to other threads; False if a stop already came."""
        with self._lock:
            self._agent = agent
            self._progress.set()
            return not self._stop_requested.is_set()

    def _record_failure(self, error_type: str) -> None:
        with self._lock:
            self._exit_code = 1
        self._control.log_error(f"agent_failed:{error_type}")
