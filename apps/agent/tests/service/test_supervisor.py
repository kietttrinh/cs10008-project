"""Owner: SV-Client — F4.6 (Supervisor, T-013).

Every test runs in VIRTUAL time. `VirtualLoop` is a real asyncio loop whose clock only
moves when the loop would otherwise sleep, so `asyncio.sleep(30)` and
`asyncio.timeout(10)` cost microseconds and the arithmetic of the timings is exact.
The tests are plain `def`s that hand a coroutine to `run_virtual`.
"""

from __future__ import annotations

import asyncio
import random
from collections import deque
from collections.abc import Awaitable, Callable, Coroutine
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from ogk_agent.modules.base import HealthReport, Module
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.supervisor import (
    ModuleStatus,
    Supervisor,
    SupervisorConfig,
    backoff,
    worst_case_detection,
)
from structlog.testing import capture_logs

# --------------------------------------------------------------------------- helpers


class VirtualLoop(asyncio.SelectorEventLoop):
    """An event loop with a fake clock: "waiting" just moves the clock forward.

    asyncio computes how long it may sleep and passes that to `selector.select()`.
    We replace that call: instead of really sleeping we add the time to a counter and
    poll with a zero timeout. Two guards turn a runaway test into a failure instead of
    a frozen test run.
    """

    def __init__(self) -> None:
        super().__init__()
        self._virtual_now = 0.0
        self._polls = 0
        real_select = self._selector.select

        def select(timeout: float | None = None) -> Any:
            self._polls += 1
            if timeout is None:
                raise RuntimeError("deadlock: nothing is ready and nothing is scheduled")
            if self._virtual_now > 100_000 or self._polls > 300_000:
                raise RuntimeError("runaway test: too much virtual time or too many loop turns")
            self._virtual_now += timeout
            return real_select(0)

        self._selector.select = select  # type: ignore[method-assign]

    def time(self) -> float:
        return self._virtual_now


def run_virtual(scenario: Coroutine[Any, Any, Any]) -> Any:
    loop = VirtualLoop()
    try:
        return loop.run_until_complete(scenario)
    finally:
        loop.close()


class ZeroJitter(random.Random):
    """A random source that never adds jitter, so delays are exact numbers."""

    def random(self) -> float:
        return 0.0


class Probe(Module):
    """A scripted fake module.

    Each of start/health/stop pops its next outcome from a script (default "ok"):
    "ok", "fail" (health: ok=False; start: raises), "raise", "hang" (never returns),
    "cancel" (CancelledError from inside the call) and "sync" (raises synchronously,
    before any coroutine exists).
    It also records what the Supervisor does so the tests can check the rules.
    """

    def __init__(
        self,
        name: str,
        events: list[tuple[float, str, str]],
        *,
        start: tuple[str, ...] = (),
        health: tuple[str, ...] = (),
        stop: tuple[str, ...] = (),
        start_delay: float = 0.0,
    ) -> None:
        super().__init__(EventBus(), None)  # type: ignore[arg-type]
        self.name = name  # type: ignore[misc]
        self.events = events
        self.scripts = {"start": deque(start), "health": deque(health), "stop": deque(stop)}
        self.start_delay = start_delay
        self.active = False  # True between a good start() and the next stop()
        self.needs_stop = False  # True after any start() until stop() is called
        self.start_times: list[float] = []
        self.stop_times: list[float] = []
        self.violations: list[str] = []

    def _record(self, what: str) -> None:
        self.events.append((asyncio.get_running_loop().time(), self.name, what))

    def _next(self, kind: str) -> str:
        script = self.scripts[kind]
        return script.popleft() if script else "ok"

    # start/stop/health are plain `def`s that RETURN a coroutine, so the "sync" outcome
    # can raise before any coroutine exists (a module written without `async`).

    def start(self) -> Awaitable[None]:  # type: ignore[override]
        self._record("start")
        self.start_times.append(asyncio.get_running_loop().time())
        if self.active:
            self.violations.append("start while still active")
        if self.needs_stop:
            self.violations.append("start without a stop first")
        self.needs_stop = True
        outcome = self._next("start")
        if outcome == "sync":
            raise RuntimeError("secret.example/sync-start")
        return self._start_body(outcome)

    async def _start_body(self, outcome: str) -> None:
        if self.start_delay:
            await asyncio.sleep(self.start_delay)
        await _play(outcome, "start")
        self.active = True

    def stop(self) -> Awaitable[None]:  # type: ignore[override]
        self._record("stop")
        self.stop_times.append(asyncio.get_running_loop().time())
        self.active = False  # first, so a raising or hanging stop is still a stop
        self.needs_stop = False
        outcome = self._next("stop")
        if outcome == "sync":
            raise RuntimeError("secret.example/sync-stop")
        return _play(outcome, "stop")

    def health(self) -> Awaitable[HealthReport]:  # type: ignore[override]
        self._record("health")
        outcome = self._next("health")
        if outcome == "sync":
            raise RuntimeError("secret.example/sync-health")
        return self._health_body(outcome)

    async def _health_body(self, outcome: str) -> HealthReport:
        if outcome != "fail":  # for health, "fail" means "answers ok=False"
            await _play(outcome, "health")
        return HealthReport(ok=outcome != "fail", code="fake")


async def _play(outcome: str, call: str) -> None:
    """Act out one scripted outcome inside a module call.

    "cancel" raises CancelledError from INSIDE the call, as when the module awaits a
    child task that somebody else cancelled; the Supervisor itself is not cancelled.
    """
    if outcome == "hang":
        await asyncio.Event().wait()
    if outcome in ("fail", "raise"):
        raise RuntimeError(f"secret.example/{call}-boom")
    if outcome == "cancel":
        raise asyncio.CancelledError


def make_supervisor(modules: list[Probe], **config: float) -> Supervisor:
    """Build a Supervisor on the running virtual loop with exact (jitter-free) delays."""
    return Supervisor(
        modules,
        SupervisorConfig(**config),
        clock=asyncio.get_running_loop().time,
        rng=ZeroJitter(),
    )


async def run_for(supervisor: Supervisor, seconds: float, while_running: Callable[[], None] | None = None) -> float:
    """Run the Supervisor for `seconds` of virtual time, cancel it, return the time taken
    by the shutdown. `run()` must end with CancelledError and never with another error.
    `while_running` is called just before the cancel (the shutdown stops every module,
    so "is it up?" can only be asked before that)."""
    loop = asyncio.get_running_loop()
    task = asyncio.create_task(supervisor.run())
    await asyncio.sleep(seconds)
    assert not task.done(), "run() ended before it was cancelled"
    if while_running is not None:
        while_running()
    cancelled_at = loop.time()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    return loop.time() - cancelled_at


def _up(module: Probe) -> None:
    assert module.active, f"{module.name} should be running"


def gaps(stops: list[float], starts: list[float]) -> list[float]:
    """Delay between each stop() and the start() that follows it."""
    return [s - p for p, s in zip(stops, starts[1:], strict=False)]


# --------------------------------------------------------------------------- backoff


def test_f4_6_backoff_table_without_jitter() -> None:
    rng = ZeroJitter()
    delays = [backoff(n, 0.5, 30.0, rng) for n in range(10)]
    # attempt 0 is the immediate first restart, then 0.5 * 2**(n-1) up to the cap.
    assert delays == [0.0, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0]


def test_f4_6_backoff_jitter_stays_within_twenty_percent_and_cap() -> None:
    rng = random.Random(1234)
    for n in range(1, 40):
        raw = 0.5 * 2 ** min(n - 1, 20)
        delay = backoff(n, 0.5, 30.0, rng)
        assert min(raw, 30.0) <= delay <= 30.0
        assert delay <= raw * 1.2 + 1e-9
    assert backoff(0, 0.5, 30.0, rng) == 0.0  # no jitter on the immediate restart


def test_f4_6_backoff_is_deterministic_for_a_seed() -> None:
    first = [backoff(n, 0.5, 30.0, random.Random(7)) for n in range(1, 8)]
    again = [backoff(n, 0.5, 30.0, random.Random(7)) for n in range(1, 8)]
    assert first == again
    assert backoff(1, 0.5, 30.0, random.Random(7)) > 0.5  # jitter is really applied


def test_f4_6_backoff_survives_huge_attempt_numbers() -> None:
    assert backoff(10_000, 0.5, 30.0, random.Random(1)) <= 30.0


def test_f4_6_detection_budget_formula() -> None:
    assert worst_case_detection(SupervisorConfig()) == 6.0  # 2 + 1 + 3
    custom = SupervisorConfig(health_interval=5.0, health_timeout=0.5, stop_timeout=1.0)
    assert worst_case_detection(custom) == 6.5


# --------------------------------------------------------------------------- start order


def test_f4_6_start_order_and_failing_start_does_not_block_next() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        a = Probe("a", events, start=("fail",), start_delay=1.0)
        b = Probe("b", events, start_delay=1.0)
        c = Probe("c", events)
        await run_for(make_supervisor([a, b, c]), 2.5)
        # The FIRST start of each module comes in the given order. (a's watcher may
        # already retry a while b starts: each module is supervised from its own start.)
        first_starts = list(dict.fromkeys(name for _, name, what in events if what == "start"))
        assert first_starts == ["a", "b", "c"]
        # one after the other: b begins only after a's start() has ended (1 s later)
        assert a.start_times[0] == 0.0
        assert b.start_times[0] == pytest.approx(1.0)
        assert c.start_times[0] == pytest.approx(2.0)

    run_virtual(scenario())


def test_f4_6_launched_is_set_once_every_module_had_its_first_start() -> None:
    # The service host reports RUNNING on this signal, so it must come after the LAST
    # first start() (even a failing one), and never before.
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        a = Probe("a", events, start=("fail",), start_delay=1.0)
        b = Probe("b", events, start_delay=1.0)
        supervisor = make_supervisor([a, b])
        task = asyncio.create_task(supervisor.run())
        await asyncio.sleep(1.5)  # a has failed, b is still starting
        assert not supervisor.launched.is_set()
        await asyncio.wait_for(supervisor.launched.wait(), timeout=5.0)
        assert asyncio.get_running_loop().time() == pytest.approx(2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run_virtual(scenario())


def test_f4_6_failing_module_does_not_stop_others() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        a = Probe("a", events, start=("fail",) * 1000)
        b = Probe("b", events)
        await run_for(make_supervisor([a, b]), 60.5, lambda: _up(b))  # run() must not raise
        assert len(a.start_times) > 3  # a keeps being retried
        assert len(b.start_times) == 1  # b never needed a restart

    run_virtual(scenario())


# --------------------------------------------------------------------------- restart rules


@pytest.mark.parametrize("outcome", ["fail", "raise", "hang"])
def test_f4_6_restart_on_unhealthy_raising_or_hung_health(outcome: str) -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mod = Probe("a", events, health=("ok", outcome))
        await run_for(make_supervisor([mod]), 10.5)
        assert len(mod.start_times) == 2
        assert len(mod.stop_times) >= 1
        assert mod.stop_times[0] <= mod.start_times[1]  # stop first, then start
        assert mod.violations == []

    run_virtual(scenario())


def test_f4_6_hung_health_counts_as_failed() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mod = Probe("a", events, health=("ok", "hang"))
        await run_for(make_supervisor([mod]), 10.5)
        # second poll at t=2 hangs, times out at t=3 (health_timeout=1) -> stop at 3
        assert mod.stop_times[0] == pytest.approx(3.0)

    run_virtual(scenario())


def test_f4_6_first_restart_after_a_stable_run_is_immediate() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        # 20 good polls (40 s, past stable_after=30), then one failure
        mod = Probe("a", events, health=("ok",) * 20 + ("fail",))
        await run_for(make_supervisor([mod]), 60.5)
        assert gaps(mod.stop_times, mod.start_times) == [0.0]

    run_virtual(scenario())


def test_f4_6_unstable_module_keeps_backing_off() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        # start() always works, but the module dies at its very first health check
        mod = Probe("a", events, health=("fail",) * 100)
        await run_for(make_supervisor([mod]), 120.5)
        assert gaps(mod.stop_times, mod.start_times)[:7] == [0.0, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0]

    run_virtual(scenario())


@pytest.mark.parametrize(
    ("good_polls", "expected_last_gap"),
    [(20, 0.0), (5, 2.0)],  # 40 s healthy resets the counter, 10 s does not
)
def test_f4_6_backoff_grows_until_stable(good_polls: int, expected_last_gap: float) -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        script = ("fail",) * 3 + ("ok",) * good_polls + ("fail",)
        mod = Probe("a", events, health=script)
        await run_for(make_supervisor([mod]), 100.5)
        found = gaps(mod.stop_times, mod.start_times)
        assert found[:4] == [0.0, 0.5, 1.0, expected_last_gap]

    run_virtual(scenario())


def test_f4_6_backoff_counter_is_per_module() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        noisy = Probe("noisy", events, health=("fail",) * 4)
        calm = Probe("calm", events, health=("ok",) * 10 + ("fail",))
        await run_for(make_supervisor([noisy, calm]), 60.5)
        # calm fails once, for the first time: its restart must be immediate even
        # though noisy has already failed several times.
        assert gaps(calm.stop_times, calm.start_times) == [0.0]
        assert gaps(noisy.stop_times, noisy.start_times)[:4] == [0.0, 0.5, 1.0, 2.0]

    run_virtual(scenario())


def test_f4_6_injected_sleep_and_clock_are_used() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        delays: list[float] = []

        async def recording_sleep(seconds: float) -> None:
            delays.append(seconds)
            await asyncio.sleep(seconds)

        mod = Probe("a", events, health=("fail", "fail"))
        sup = Supervisor(
            [mod],
            SupervisorConfig(),
            sleep=recording_sleep,
            clock=asyncio.get_running_loop().time,
            rng=ZeroJitter(),
        )
        await run_for(sup, 5.5)
        assert delays[:3] == [0.0, 0.5, 2.0]  # two backoffs, then the health interval

    run_virtual(scenario())


# --------------------------------------------------------------------------- timeouts


def test_f4_6_hung_start_is_failed_and_others_continue() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        a = Probe("a", events, start=("hang",))
        b = Probe("b", events)
        await run_for(make_supervisor([a, b]), 40.5, lambda: (_up(a), _up(b)))
        # a hangs for start_timeout (10 s), only then b starts; a is retried afterwards
        assert b.start_times[0] == pytest.approx(10.0)
        assert len(a.start_times) == 2
        assert len(b.start_times) == 1

    run_virtual(scenario())


def test_f4_6_hung_stop_is_failed_and_restart_continues() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mod = Probe("a", events, health=("fail",), stop=("hang",))
        await run_for(make_supervisor([mod]), 20.5, lambda: _up(mod))
        # stop() hangs for stop_timeout (3 s), then the restart goes on
        assert mod.start_times[1] - mod.stop_times[0] == pytest.approx(3.0)

    run_virtual(scenario())


def test_f4_6_raising_stop_does_not_prevent_restart() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mod = Probe("a", events, health=("fail",), stop=("raise",))
        await run_for(make_supervisor([mod]), 20.5, lambda: _up(mod))
        assert len(mod.start_times) == 2

    run_virtual(scenario())


def test_f4_6_detection_budget_is_reached_by_the_worst_case() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        # last good poll at t=0; the next poll hangs, then stop() hangs too
        mod = Probe("a", events, health=("ok", "hang"), stop=("hang",))
        config = SupervisorConfig()
        await run_for(make_supervisor([mod]), 20.5)
        last_good_poll = 0.0
        restart_issued = mod.start_times[1]
        assert restart_issued - last_good_poll == pytest.approx(worst_case_detection(config))

    run_virtual(scenario())


# --------------------------------------------------------------------------- shutdown


def test_f4_6_shutdown_stops_in_reverse_order_even_if_a_stop_fails_or_hangs() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        a = Probe("a", events)
        b = Probe("b", events, stop=("hang",))
        c = Probe("c", events, stop=("raise",))
        d = Probe("d", events)
        elapsed = await run_for(make_supervisor([a, b, c, d]), 5.5)
        stops = [name for _, name, what in events if what == "stop"]
        assert stops == ["d", "c", "b", "a"]  # reverse start order, none skipped
        assert elapsed == pytest.approx(3.0)  # only the hanging stop costs time

    run_virtual(scenario())


def test_f4_6_watch_tasks_never_stop_modules_on_cancel_by_themselves() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mods = [Probe(n, events) for n in "abc"]
        await run_for(make_supervisor(mods), 5.5)
        # exactly one stop() per module: the central one, not one from each watch task
        assert [len(m.stop_times) for m in mods] == [1, 1, 1]

    run_virtual(scenario())


def test_f4_6_cancellation_during_backoff_sleep_is_handled() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mod = Probe("a", events, health=("fail",) * 100)
        sup = make_supervisor([mod], backoff_base=1000.0, backoff_cap=1000.0)
        loop = asyncio.get_running_loop()
        task = asyncio.create_task(sup.run())
        await asyncio.sleep(3.5)  # attempt 0 is immediate; now sleeping 1000 s
        assert sup.status()["a"].state == "backoff"
        before = loop.time()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert loop.time() - before < 1.0  # did not wait for the 1000 s sleep
        assert mod.violations == []

    run_virtual(scenario())


@pytest.mark.parametrize(
    ("script", "cancel_at"),
    [
        ({"health": ("ok", "hang")}, 2.5),  # cancelled inside a hung health()
        ({"health": ("fail",), "stop": ("hang",)}, 1.5),  # cancelled inside a hung stop()
        ({"start": ("ok", "hang"), "health": ("fail",)}, 1.5),  # inside a hung restart start()
    ],
)
def test_f4_6_cancellation_inside_a_module_call_is_not_swallowed(
    script: dict[str, tuple[str, ...]], cancel_at: float
) -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mod = Probe("a", events, **script)
        elapsed = await run_for(make_supervisor([mod]), cancel_at)
        assert elapsed < 1.0  # the shutdown did not wait for the hung call's timeout

    run_virtual(scenario())


def test_f4_6_cancelling_while_modules_are_still_starting_stops_them() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        a = Probe("a", events)
        b = Probe("b", events, start=("hang",))
        task = asyncio.create_task(make_supervisor([a, b]).run())
        await asyncio.sleep(1.5)  # b is stuck in start()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert a.stop_times and b.stop_times  # both cleaned up

    run_virtual(scenario())


def test_f4_6_no_task_is_leaked_after_run_ends() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        before = asyncio.all_tasks()  # includes the task running this test
        mods = [
            Probe("a", events, health=("fail",) * 5),
            Probe("b", events, start=("hang",)),
            Probe("c", events, stop=("hang",)),
        ]
        await run_for(make_supervisor(mods), 30.5)
        assert asyncio.all_tasks() == before

    run_virtual(scenario())


# --------------------------------------------------------------------------- odd module failures


@pytest.mark.parametrize("call", ["start", "health", "stop"])
@pytest.mark.parametrize("outcome", ["cancel", "sync"])
def test_f4_6_child_cancel_or_sync_raise_inside_a_module_is_a_failure(call: str, outcome: str) -> None:
    # A CancelledError raised INSIDE a module call (the Supervisor itself is not being
    # cancelled) and a synchronous raise are module failures like any other: the
    # module is restarted and run() keeps going. This includes the INITIAL start.
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        script: dict[str, tuple[str, ...]] = {call: (outcome,)}
        if call == "stop":
            script["health"] = ("fail",)  # a failed check makes the Supervisor call stop()
        mod = Probe("a", events, **script)
        other = Probe("b", events)
        await run_for(make_supervisor([mod, other]), 5.5, lambda: _up(other))
        assert len(mod.start_times) >= 2  # restarted
        assert mod.violations == []

    run_virtual(scenario())


def test_f4_6_child_cancel_is_reported_as_cancelled() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mod = Probe("a", events, health=("cancel",))
        sup = make_supervisor([mod], backoff_base=1000.0, backoff_cap=1000.0)
        await run_for(sup, 0.5, lambda: None)
        assert sup.status()["a"].last_error_type == "cancelled"

    run_virtual(scenario())


def test_f4_6_early_module_is_supervised_while_later_ones_still_start() -> None:
    # DnsGuard starts first; a slow module after it must not delay its supervision.
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        early = Probe("early", events, health=("fail",))
        slow = Probe("slow", events, start_delay=5.0)
        sup = make_supervisor([early, slow])
        task = asyncio.create_task(sup.run())
        await asyncio.sleep(4.0)  # slow is still inside its first start()
        assert len(early.start_times) == 2  # early was checked AND restarted already
        assert not sup.launched.is_set()  # launched still waits for the last first start
        await asyncio.sleep(1.5)
        assert sup.launched.is_set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run_virtual(scenario())


def test_f4_6_second_cancel_during_shutdown_still_stops_every_module() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        a, b = Probe("a", events), Probe("b", events)
        c = Probe("c", events, stop=("hang",))  # the last one hangs in stop()
        task = asyncio.create_task(make_supervisor([a, b, c]).run())
        await asyncio.sleep(1.5)
        task.cancel()
        await asyncio.sleep(1.0)  # shutdown is now inside c's hanging stop()
        assert c.stop_times and not b.stop_times
        task.cancel()  # impatient second cancel
        with pytest.raises(asyncio.CancelledError):
            await task
        assert b.stop_times and a.stop_times  # their stop was still attempted
        assert [n for _, n, w in events if w == "stop"] == ["c", "b", "a"]

    run_virtual(scenario())


# --------------------------------------------------------------------------- construction, status


def test_f4_6_duplicate_module_names_are_rejected() -> None:
    events: list[tuple[float, str, str]] = []
    with pytest.raises(ValueError, match="dup"):
        Supervisor([Probe("dup", events), Probe("dup", events)])


def test_f4_6_status_reports_state_attempts_and_error_type() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        good = Probe("good", events)
        bad = Probe("bad", events, start=("fail",) * 100)
        sup = make_supervisor([good, bad], backoff_base=1000.0, backoff_cap=1000.0)
        assert sup.status()["good"] == ModuleStatus("starting", 0, "")
        task = asyncio.create_task(sup.run())
        await asyncio.sleep(3.5)
        status = sup.status()
        assert status["good"] == ModuleStatus("running", 0, "")
        assert status["bad"].state == "backoff"
        assert status["bad"].attempts >= 1
        assert status["bad"].last_error_type == "RuntimeError"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert {s.state for s in sup.status().values()} == {"stopped"}

    run_virtual(scenario())


def test_f4_6_status_names_hung_and_unhealthy_errors() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        hung = Probe("hung", events, health=("hang",))
        sick = Probe("sick", events, health=("fail",))
        sup = make_supervisor([hung, sick], backoff_base=1000.0, backoff_cap=1000.0)
        task = asyncio.create_task(sup.run())
        await asyncio.sleep(1.5)
        status = sup.status()
        assert status["hung"].last_error_type == "TimeoutError"
        assert status["sick"].last_error_type == "unhealthy"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run_virtual(scenario())


# --------------------------------------------------------------------------- logging


def test_f4_6_logs_contain_no_exception_text() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        a = Probe("a", events, start=("raise",))  # message holds "secret.example"
        b = Probe("b", events, health=("raise", "fail", "hang"))
        await run_for(make_supervisor([a, b]), 30.5)

    with capture_logs() as logs:
        run_virtual(scenario())
    assert logs, "failures must be logged"
    allowed = {"event", "log_level", "module", "attempt", "error_type"}
    for entry in logs:
        assert set(entry) <= allowed
        assert "secret" not in repr(entry)
    first = logs[0]
    assert first["module"] == "a"
    assert first["attempt"] == 0
    assert first["error_type"] == "RuntimeError"
    assert {e["error_type"] for e in logs} >= {"RuntimeError", "TimeoutError", "unhealthy"}


def test_f4_6_one_log_line_per_failure() -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mod = Probe("a", events, health=("fail", "fail", "fail"))
        await run_for(make_supervisor([mod]), 30.5)

    with capture_logs() as logs:
        run_virtual(scenario())
    assert len(logs) == 3
    assert [entry["attempt"] for entry in logs] == [0, 1, 2]


# --------------------------------------------------------------------------- property

OUTCOMES = st.lists(st.sampled_from(["ok", "fail", "raise", "hang", "cancel", "sync"]), max_size=12)


@settings(
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(
    scripts=st.lists(st.tuples(OUTCOMES, OUTCOMES, OUTCOMES), min_size=1, max_size=3),
    seed=st.integers(min_value=0, max_value=2**16),
)
def test_f4_6_property_random_outcomes_never_break_the_rules(
    scripts: list[tuple[list[str], list[str], list[str]]], seed: int
) -> None:
    async def scenario() -> None:
        events: list[tuple[float, str, str]] = []
        mods = [
            Probe(f"m{i}", events, start=tuple(s), health=tuple(h), stop=tuple(p))
            for i, (s, h, p) in enumerate(scripts)
        ]
        before = asyncio.all_tasks()
        sup = Supervisor(
            mods,
            SupervisorConfig(),
            clock=asyncio.get_running_loop().time,
            rng=random.Random(seed),
        )
        await run_for(sup, 150.5)  # run() must end only by our cancel
        assert asyncio.all_tasks() == before
        for mod in mods:
            assert mod.violations == []

    run_virtual(scenario())
