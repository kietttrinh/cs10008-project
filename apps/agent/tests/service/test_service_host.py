"""Owner: SV-Client — F4.6 (platform-neutral service host, T-013).

`ServiceHost` is everything the Windows service does EXCEPT the pywin32 calls: it runs
the agent's event loop in its own thread and reports the service states through the
`ServiceControl` port. Here the port is `FakeServiceControl`, which records every
call, so the exact state sequence the SCM would see is asserted on any OS.

These tests use real threads. They never use sleeps to force an order: they wait on
events, and every wait has a timeout so a bug fails the test instead of freezing it.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.service_control import FakeServiceControl
from ogk_agent.service.agent import Agent, build_agent
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.host import ServiceHost, ServiceState
from ogk_agent.service.supervisor import SupervisorConfig
from ogk_core.domain.clock import TrustedTime

TICK = 0.01  # the host's checkpoint interval in these tests (production: 0.5 s)
LIMIT = 5.0  # generous upper bound for any wait; only reached when something is broken

S = ServiceState


@pytest.fixture(autouse=True)
def no_leaked_threads() -> Iterator[None]:
    """Every test must leave exactly the threads it found."""
    before = set(threading.enumerate())
    yield
    for thread in set(threading.enumerate()) - before:
        thread.join(LIMIT)  # a worker may be in its last line right now
    assert set(threading.enumerate()) <= before


async def poll(condition: Callable[[], bool]) -> None:
    """Wait on the loop until `condition()` holds (at most LIMIT seconds).

    The stop signal is a `threading.Event` set from another thread, which a coroutine
    cannot await directly, so the fake checks it every TICK.
    """
    for _ in range(int(LIMIT / TICK)):
        if condition():
            return
        await asyncio.sleep(TICK)


class FakeAgent:
    """An agent whose behaviour each test scripts with threading events.

    - `launch_gate`: run() announces `launched` only once this is set.
    - `busy_gate`: after launching, run() BLOCKS the loop thread (a synchronous wait,
      like a module stuck in a blocking call) until this is set, ignoring stops.
    - `fail_with`: run() raises this exception type.
    """

    def __init__(
        self,
        *,
        launch_gate: threading.Event | None = None,
        busy_gate: threading.Event | None = None,
        fail_with: type[Exception] | None = None,
    ) -> None:
        self.launched = threading.Event()
        self.running = threading.Event()  # set when run() has begun on the loop thread
        self.stop_requests = 0
        self._stop = threading.Event()
        self._launch_gate = launch_gate
        self._busy_gate = busy_gate
        self._fail_with = fail_with

    async def run(self) -> None:
        self.running.set()
        if self._fail_with is not None:
            raise self._fail_with("secret.example C:\\Users\\child")  # text must never be logged
        gate = self._launch_gate
        if gate is not None:
            await poll(lambda: gate.is_set() or self._stop.is_set())
            if not gate.is_set():
                return  # stopped before it could launch
        self.launched.set()
        if self._busy_gate is not None:
            self._busy_gate.wait(LIMIT)  # blocks the whole loop thread on purpose
        await poll(self._stop.is_set)

    def request_stop(self) -> None:
        self.stop_requests += 1
        self._stop.set()

    def shutdown_budget(self) -> float:
        return 5.0


def make_host(factory: Callable[[], object]) -> tuple[ServiceHost, FakeServiceControl]:
    control = FakeServiceControl()
    return ServiceHost(factory, control, tick=TICK, start_wait_hint_ms=3000), control  # type: ignore[arg-type]


def in_thread(fn: Callable[[], object]) -> tuple[threading.Thread, list[object]]:
    """Run `fn` in a helper thread and keep its return value."""
    result: list[object] = []
    thread = threading.Thread(target=lambda: result.append(fn()), name="test-helper")
    thread.start()
    return thread, result


def start_pending_checkpoints(control: FakeServiceControl) -> list[int]:
    return [checkpoint for state, checkpoint, _, _ in control.reports() if state is S.START_PENDING]


def collapse(states: list[ServiceState]) -> list[ServiceState]:
    """START_PENDING may repeat any number of times; keep one of each run."""
    return [state for i, state in enumerate(states) if i == 0 or states[i - 1] is not state]


# --------------------------------------------------------------------------- normal life cycle


def test_f4_6_host_start_and_stop_report_the_full_sequence(tmp_path: Path) -> None:
    # The real (default, NT1) agent: no module, starts, reports RUNNING, stops cleanly.
    host, control = make_host(lambda: build_agent(data_dir=tmp_path, clock=FakeClock()))
    assert host.start() is True
    assert control.states()[-1] is S.RUNNING
    assert host.stop(LIMIT) is True
    assert collapse(control.states()) == [S.START_PENDING, S.RUNNING, S.STOP_PENDING, S.STOPPED]
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 0)
    assert host.exit_code == 0
    assert control.errors() == []
    assert control.infos() == ["service_starting", "service_running", "service_stopping", "service_stopped"]


def test_f4_6_host_reports_increasing_checkpoints_while_the_agent_launches() -> None:
    gate = threading.Event()
    agent = FakeAgent(launch_gate=gate)
    host, control = make_host(lambda: agent)
    starter, started = in_thread(host.start)
    deadline = time.monotonic() + LIMIT
    while len(start_pending_checkpoints(control)) < 4 and time.monotonic() < deadline:
        time.sleep(TICK)  # polling an observable; it does not force any order
    gate.set()
    starter.join(LIMIT)
    assert started == [True]
    checkpoints = start_pending_checkpoints(control)
    assert checkpoints[:4] == [1, 2, 3, 4]
    assert checkpoints == list(range(1, len(checkpoints) + 1))
    assert all(hint == 3000 for state, _, hint, _ in control.reports() if state is S.START_PENDING)
    assert host.stop(LIMIT) is True


def test_f4_6_host_reports_running_as_soon_as_a_late_built_agent_launches() -> None:
    # The agent is built on the loop thread, possibly after start() began waiting.
    # start() must notice the new agent at once, not one checkpoint interval later
    # (here the interval is 5 s, so waiting for it would fail the time check).
    gate = threading.Event()

    def late_factory() -> FakeAgent:
        gate.wait(LIMIT)
        return FakeAgent()

    control = FakeServiceControl()
    host = ServiceHost(late_factory, control, tick=LIMIT)
    starter, started = in_thread(host.start)
    deadline = time.monotonic() + LIMIT
    while not start_pending_checkpoints(control) and time.monotonic() < deadline:
        time.sleep(TICK)
    time.sleep(0.1)  # start() is now waiting
    released = time.monotonic()
    gate.set()
    starter.join(LIMIT)
    assert started == [True]
    assert time.monotonic() - released < 1.0
    assert host.stop(LIMIT) is True


def test_f4_6_host_stop_twice_is_harmless_and_reports_once(tmp_path: Path) -> None:
    host, control = make_host(lambda: build_agent(data_dir=tmp_path, clock=FakeClock()))
    host.start()
    assert host.stop(LIMIT) is True
    count = len(control.calls)
    assert host.stop(LIMIT) is True
    host.request_stop()  # the loop is closed now
    assert len(control.calls) == count


def test_f4_6_host_concurrent_stops_report_once(tmp_path: Path) -> None:
    host, control = make_host(lambda: build_agent(data_dir=tmp_path, clock=FakeClock()))
    host.start()
    helpers = [in_thread(lambda: host.stop(LIMIT)) for _ in range(4)]
    for thread, _ in helpers:
        thread.join(LIMIT)
    assert [result for _, result in helpers] == [[True]] * 4
    assert control.states().count(S.STOPPED) == 1
    assert control.states().count(S.STOP_PENDING) == 1


# --------------------------------------------------------------------------- stop while starting


def test_f4_6_host_stop_during_start_is_honoured() -> None:
    agent = FakeAgent(launch_gate=threading.Event())  # never launches by itself
    host, control = make_host(lambda: agent)
    starter, started = in_thread(host.start)
    deadline = time.monotonic() + LIMIT
    while not start_pending_checkpoints(control) and time.monotonic() < deadline:
        time.sleep(TICK)
    assert host.stop(LIMIT) is True
    starter.join(LIMIT)
    assert started == [False]  # start() gave up: no RUNNING after a stop
    assert S.RUNNING not in control.states()
    assert collapse(control.states()) == [S.START_PENDING, S.STOP_PENDING, S.STOPPED]
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 0)


def test_f4_6_host_stop_before_start_starts_nothing() -> None:
    created: list[FakeAgent] = []
    host, control = make_host(lambda: created.append(FakeAgent()) or created[-1])
    host.request_stop()
    assert host.stop(LIMIT) is True
    assert host.start() is False
    assert created == []
    assert control.states() == [S.STOP_PENDING, S.STOPPED]


def test_f4_6_no_start_pending_after_a_stop_request_while_the_agent_is_built() -> None:
    # SvcStop reports STOP_PENDING itself, then calls request_stop(): start() must not
    # report START_PENDING again after that. A long tick makes the check exact: the
    # only START_PENDING allowed is the first one, reported inside start() itself.
    gate = threading.Event()

    def slow_factory() -> FakeAgent:
        gate.wait(LIMIT)  # the agent is still being built when the stop arrives
        return FakeAgent()

    control = FakeServiceControl()
    host = ServiceHost(slow_factory, control, tick=LIMIT)
    starter, started = in_thread(host.start)
    deadline = time.monotonic() + LIMIT
    while not start_pending_checkpoints(control) and time.monotonic() < deadline:
        time.sleep(TICK)
    time.sleep(0.1)  # let start() reach its wait, so the stop WAKES it (the case under test)
    host.request_stop()
    starter.join(LIMIT)
    assert started == [False]
    assert start_pending_checkpoints(control) == [1]
    gate.set()
    assert host.stop(LIMIT) is True


class PausingControl(FakeServiceControl):
    """Runs `on_stop_pending` while the host is inside its STOP_PENDING report."""

    def __init__(self) -> None:
        super().__init__()
        self.on_stop_pending: Callable[[], None] = lambda: None

    def report(self, state: ServiceState, checkpoint: int = 0, wait_hint_ms: int = 0, exit_code: int = 0) -> None:
        super().report(state, checkpoint, wait_hint_ms, exit_code)
        if state is S.STOP_PENDING:
            self.on_stop_pending()


def test_f4_6_running_is_never_reported_after_stop_pending() -> None:
    # Worst interleaving: the agent finishes launching exactly while stop() is
    # reporting STOP_PENDING. start() must then give up instead of reporting RUNNING.
    gate = threading.Event()
    agent = FakeAgent(launch_gate=gate)
    control = PausingControl()
    host = ServiceHost(lambda: agent, control, tick=TICK)

    def launch_now() -> None:
        gate.set()
        assert agent.launched.wait(LIMIT)
        time.sleep(0.1)  # widen the race window: start() is now waiting to report

    control.on_stop_pending = launch_now
    starter, started = in_thread(host.start)
    # The agent must already be inside run(), so the launch can happen while the
    # hook holds up the STOP_PENDING report.
    assert agent.running.wait(LIMIT)
    assert host.stop(LIMIT) is True
    starter.join(LIMIT)
    assert started == [False]
    assert S.RUNNING not in control.states()
    assert collapse(control.states()) == [S.START_PENDING, S.STOP_PENDING, S.STOPPED]


# --------------------------------------------------------------------------- failures


@pytest.mark.parametrize("where", ["factory", "run"])
def test_f4_6_agent_exception_ends_service_with_error(where: str) -> None:
    def factory() -> FakeAgent:
        if where == "factory":
            raise ValueError("secret.example C:\\Users\\child")
        return FakeAgent(fail_with=ValueError)

    host, control = make_host(factory)
    starter, started = in_thread(host.start)
    starter.join(LIMIT)
    assert not starter.is_alive(), "start() must never hang in START_PENDING"
    assert started == [False]
    # The worker woke the host by itself: no stop was requested.
    assert host.wait(LIMIT) is True
    assert host.finished.is_set()
    assert host.exit_code == 1
    assert host.stop(LIMIT) is True
    assert collapse(control.states()) == [S.START_PENDING, S.STOP_PENDING, S.STOPPED]
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 1)
    assert control.errors() == ["agent_failed:ValueError"]
    assert "secret" not in repr(control.calls)


def test_f4_6_agent_crash_after_running_ends_service_with_error() -> None:
    # The real-life crash: the service is already RUNNING when the agent dies.
    # wait() must return without any stop request, and STOPPED carries exit code 1.
    class CrashesAfterLaunch(FakeAgent):
        async def run(self) -> None:
            self.launched.set()
            await asyncio.sleep(TICK)
            raise KeyError("secret.example")

    host, control = make_host(CrashesAfterLaunch)
    assert host.start() is True
    assert host.wait(LIMIT) is True
    assert host.finished.is_set()
    assert host.exit_code == 1
    assert host.stop(LIMIT) is True
    assert collapse(control.states()) == [S.START_PENDING, S.RUNNING, S.STOP_PENDING, S.STOPPED]
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 1)
    assert control.errors() == ["agent_failed:KeyError"]
    assert "secret" not in repr(control.calls)


def test_f4_6_agent_that_ends_without_a_stop_request_is_a_failure() -> None:
    class QuitsAtOnce(FakeAgent):
        async def run(self) -> None:
            self.launched.set()

    host, control = make_host(QuitsAtOnce)
    host.start()
    assert host.wait(LIMIT) is True
    assert host.exit_code == 1
    host.stop(LIMIT)
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 1)
    assert control.errors() == ["agent_failed:agent_ended"]


def test_f4_6_agent_that_ends_before_the_host_looks_is_still_reported_running_first() -> None:
    """The loop thread may finish before the starting thread checks the launch.

    The agent did launch, so the report order must not depend on which thread ran first.
    """

    class QuitsAtOnce(FakeAgent):
        async def run(self) -> None:
            self.launched.set()

    class LateLookingHost(ServiceHost):
        def _wait_for_launch(self) -> bool:
            assert self.finished.wait(LIMIT)  # force the unlucky order: the thread is already done
            return super()._wait_for_launch()

    control = FakeServiceControl()
    host = LateLookingHost(QuitsAtOnce, control, tick=TICK, start_wait_hint_ms=3000)
    assert host.start() is True
    host.stop(LIMIT)
    assert S.RUNNING in control.states()
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 1)
    assert control.errors() == ["agent_failed:agent_ended"]


def test_f4_6_agent_that_launches_and_ends_between_the_two_checks_is_not_called_unlaunched() -> None:
    """The loop thread can run to its end while the host is in the middle of looking."""
    host, _ = make_host(FakeAgent)

    class EndsWhileBeingRead(threading.Event):
        def is_set(self) -> bool:
            before = super().is_set()
            if not before:  # right after this stale answer was taken, the agent launches and ends
                self.set()
                host.finished.set()
            return before

    agent = FakeAgent()
    agent.launched = EndsWhileBeingRead()
    host._agent = agent  # type: ignore[assignment]
    assert host._launch_outcome() is None  # still unknown: never "it did not launch"
    assert host._launch_outcome() is True


def test_f4_6_stop_timeout_is_reported_and_the_service_still_stops() -> None:
    busy = threading.Event()
    host, control = make_host(lambda: FakeAgent(busy_gate=busy))
    assert host.start() is True
    try:
        assert host.stop(0.05) is False  # the agent is stuck: stop() gives up in time
    finally:
        busy.set()  # let the stuck agent go so the thread ends
    assert host.finished.wait(LIMIT)
    assert control.states()[-1] is S.STOPPED
    assert control.errors() == ["agent_stop_timeout"]
    assert host.exit_code == 0  # a slow stop is not a crash: do not trigger a restart


# --------------------------------------------------------------------------- request_stop


def test_f4_6_stop_request_does_not_join_in_control_handler() -> None:
    # The SCM control handler calls request_stop(); it must return at once even
    # while the agent's loop thread is completely blocked.
    busy = threading.Event()
    agent = FakeAgent(busy_gate=busy)
    host, _ = make_host(lambda: agent)
    assert host.start() is True
    try:
        began = time.monotonic()
        host.request_stop()
        assert time.monotonic() - began < 0.5
        assert host.wait(0) is True  # the stop is visible to SvcDoRun
        assert agent.stop_requests == 1
        assert not host.finished.is_set()  # and nothing was joined
    finally:
        busy.set()
    assert host.stop(LIMIT) is True


def test_f4_6_host_request_stop_from_another_thread_wakes_wait(tmp_path: Path) -> None:
    host, control = make_host(lambda: build_agent(data_dir=tmp_path, clock=FakeClock()))
    assert host.start() is True
    assert host.wait(0) is False  # running, nobody asked to stop
    stopper, _ = in_thread(host.request_stop)
    assert host.wait(LIMIT) is True
    stopper.join(LIMIT)
    assert host.stop(LIMIT) is True
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 0)


# --------------------------------------------------------------------------- request_stop is the stop path


class BlockingControl(FakeServiceControl):
    """Holds ONE chosen report (state + checkpoint) until `release` is set."""

    def __init__(self, state: ServiceState, checkpoint: int) -> None:
        super().__init__()
        self.target = (state, checkpoint)
        self.entered = threading.Event()
        self.release = threading.Event()

    def report(self, state: ServiceState, checkpoint: int = 0, wait_hint_ms: int = 0, exit_code: int = 0) -> None:
        if (state, checkpoint) == self.target and not self.entered.is_set():
            self.entered.set()
            self.release.wait(LIMIT)
        super().report(state, checkpoint, wait_hint_ms, exit_code)


def test_f4_6_request_stop_reports_stop_pending_itself(tmp_path: Path) -> None:
    # SvcStop only calls request_stop(), so request_stop() must be what tells the SCM
    # "stopping"; stop() must not report STOP_PENDING a second time.
    host, control = make_host(lambda: build_agent(data_dir=tmp_path, clock=FakeClock()))
    assert host.start() is True
    caller, _ = in_thread(host.request_stop)
    caller.join(LIMIT)
    assert control.states()[-1] is S.STOP_PENDING
    assert host.stop(LIMIT) is True
    assert collapse(control.states()) == [S.START_PENDING, S.RUNNING, S.STOP_PENDING, S.STOPPED]
    assert control.states().count(S.STOP_PENDING) == 1


def test_f4_6_slow_start_report_does_not_delay_request_stop() -> None:
    control = BlockingControl(S.START_PENDING, 1)
    host = ServiceHost(FakeAgent, control, tick=TICK)
    starter, started = in_thread(host.start)
    assert control.entered.wait(LIMIT)  # start() is stuck inside its first report
    try:
        began = time.monotonic()
        host.request_stop()
        assert time.monotonic() - began < 0.5
    finally:
        control.release.set()
    starter.join(LIMIT)
    assert started == [False]
    assert host.stop(LIMIT) is True
    assert collapse(control.states()) == [S.START_PENDING, S.STOP_PENDING, S.STOPPED]


def test_f4_6_stop_request_during_a_slow_running_report_comes_after_it() -> None:
    control = BlockingControl(S.RUNNING, 0)
    host = ServiceHost(FakeAgent, control, tick=TICK)
    starter, _ = in_thread(host.start)
    assert control.entered.wait(LIMIT)
    try:
        began = time.monotonic()
        host.request_stop()
        assert time.monotonic() - began < 0.5
    finally:
        control.release.set()
    starter.join(LIMIT)
    assert host.stop(LIMIT) is True
    # never STOP_PENDING -> RUNNING: the late RUNNING report is followed by STOP_PENDING
    assert collapse(control.states()) == [S.START_PENDING, S.RUNNING, S.STOP_PENDING, S.STOPPED]


def test_f4_6_stopped_waits_for_a_report_still_in_flight() -> None:
    # stop() on another thread while start() is stuck reporting RUNNING: STOPPED must
    # come last, after RUNNING and the STOP_PENDING owed after it.
    control = BlockingControl(S.RUNNING, 0)
    host = ServiceHost(FakeAgent, control, tick=TICK)
    starter, _ = in_thread(host.start)
    assert control.entered.wait(LIMIT)
    stopper, stopped = in_thread(lambda: host.stop(LIMIT))
    time.sleep(0.2)  # let stop() reach its wait for the report in flight
    control.release.set()
    starter.join(LIMIT)
    stopper.join(LIMIT)
    assert stopped == [True]
    assert collapse(control.states()) == [S.START_PENDING, S.RUNNING, S.STOP_PENDING, S.STOPPED]


# --------------------------------------------------------------------------- start deadline


def test_f4_6_start_deadline_ends_a_factory_that_never_returns() -> None:
    gate = threading.Event()

    def stuck_factory() -> FakeAgent:
        gate.wait(LIMIT)  # "never" returns, within this test
        return FakeAgent()

    control = FakeServiceControl()
    host = ServiceHost(stuck_factory, control, tick=TICK, start_deadline_s=0.2)
    try:
        began = time.monotonic()
        assert host.start() is False
        assert time.monotonic() - began < 2.0
        assert host.wait(0) is True  # SvcDoRun goes on to stop() by itself
        assert host.exit_code == 1
        assert host.stop(0.1) is False  # the factory still hangs
    finally:
        gate.set()
    assert host.finished.wait(LIMIT)
    assert collapse(control.states()) == [S.START_PENDING, S.STOP_PENDING, S.STOPPED]
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 1)
    assert control.errors() == ["agent_failed:start_timeout", "agent_stop_timeout"]


def test_f4_6_start_deadline_ends_an_agent_that_never_launches() -> None:
    agent = FakeAgent(launch_gate=threading.Event())
    control = FakeServiceControl()
    host = ServiceHost(lambda: agent, control, tick=TICK, start_deadline_s=0.2)
    assert host.start() is False
    assert host.stop(LIMIT) is True  # this agent does obey the stop request
    assert agent.stop_requests >= 1
    assert control.reports()[-1] == (S.STOPPED, 0, 0, 1)
    assert control.errors() == ["agent_failed:start_timeout"]


# --------------------------------------------------------------------------- stop budget


class SlowStop(Module):
    """A module whose stop() takes a while, like closing sockets."""

    def __init__(self, bus: EventBus, ctx: AgentContext, name: str, stopped: list[str]) -> None:
        super().__init__(bus, ctx)
        self.name = name  # type: ignore[misc]
        self.stopped = stopped

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        await asyncio.sleep(0.2)
        self.stopped.append(self.name)


def test_f4_6_stop_budget_lets_slow_stopping_modules_finish(tmp_path: Path) -> None:
    stopped: list[str] = []

    def factory() -> Agent:
        clock = FakeClock()
        ctx = AgentContext(clock=clock, trusted_time=TrustedTime(clock), data_dir=tmp_path)
        bus = EventBus()
        modules = [SlowStop(bus, ctx, f"m{i}", stopped) for i in range(3)]
        return Agent(bus, ctx, modules, config=SupervisorConfig(stop_timeout=0.3))

    host, control = make_host(factory)
    assert host.stop_budget(0.1) == 0.1  # no agent yet: the caller's value
    assert host.start() is True
    budget = host.stop_budget(0.1)  # 3 x 0.3 + 2 = 2.9, but at least 5 s
    assert budget == 5.0
    assert host.stop(budget) is True  # 3 x 0.2 s of stops: far more than 0.1 s
    assert stopped == ["m2", "m1", "m0"]
    assert host.exit_code == 0
    assert control.errors() == []  # in particular no agent_stop_timeout
