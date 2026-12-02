"""Owner: SV-Client — F4.6 (Agent composition root, T-013).

The Agent is the object the Windows service runs: it owns the EventBus, the shared
context and the Supervisor. These tests run on any OS with fake modules and real
asyncio loops; nothing here touches Windows.
"""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import UTC, timedelta
from pathlib import Path

import ogk_agent.service.agent as agent_module
import pytest
from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.system_clock import SystemClock
from ogk_agent.service.agent import Agent, ModuleFactory, build_agent
from ogk_agent.service.event_bus import EventBus

# --------------------------------------------------------------------------- SystemClock


def test_f4_6_system_clock_monotonic_never_goes_back() -> None:
    clock = SystemClock()
    first = clock.monotonic()
    second = clock.monotonic()
    assert second >= first


def test_f4_6_system_clock_wall_is_utc_and_current() -> None:
    # The wall clock is used only to DETECT tampering (TrustedTime), so it must be
    # timezone-aware UTC: a naive datetime would compare wrongly with server time.
    wall = SystemClock().wall()
    assert wall.tzinfo is not None
    assert wall.utcoffset() == timedelta(0)
    assert abs(wall.timestamp() - time.time()) < 5.0
    assert wall.tzinfo == UTC


# --------------------------------------------------------------------------- helpers


class Recorder(Module):
    """A fake module that records start/stop into a shared journal."""

    def __init__(self, bus: EventBus, ctx: AgentContext, name: str, journal: list[str]) -> None:
        super().__init__(bus, ctx)
        self.name = name  # type: ignore[misc]
        self.journal = journal

    async def start(self) -> None:
        self.journal.append(f"start {self.name}")

    async def stop(self) -> None:
        self.journal.append(f"stop {self.name}")


def make_agent(tmp_path: Path, names: tuple[str, ...] = (), journal: list[str] | None = None) -> Agent:
    """An Agent built by the real composition root, with Recorder modules."""
    log = journal if journal is not None else []

    def factory(name: str) -> ModuleFactory:
        return lambda bus, ctx: Recorder(bus, ctx, name, log)

    return build_agent(data_dir=tmp_path, clock=FakeClock(), modules=[factory(n) for n in names])


def run_in_thread(agent: Agent) -> tuple[threading.Thread, list[BaseException]]:
    """Run `agent.run()` on a fresh loop in its own thread, like the service host does."""
    errors: list[BaseException] = []

    def target() -> None:
        try:
            asyncio.run(agent.run())
        except BaseException as exc:  # the test inspects it
            errors.append(exc)

    thread = threading.Thread(target=target, name="test-agent-loop")
    thread.start()
    return thread, errors


# --------------------------------------------------------------------------- composition root


def test_f4_6_default_agent_has_no_enforcing_module(tmp_path: Path) -> None:
    # NT1 gate: without a tray (T-015, T-021) the service must not filter DNS or block
    # apps, so the composition root starts NO module unless a later task adds one.
    agent = build_agent(data_dir=tmp_path)
    assert agent.modules == ()


def test_f4_6_build_agent_wires_one_bus_and_one_context(tmp_path: Path) -> None:
    clock = FakeClock()
    seen: list[tuple[EventBus, AgentContext]] = []

    def factory(bus: EventBus, ctx: AgentContext) -> Module:
        seen.append((bus, ctx))
        return Recorder(bus, ctx, "rec", [])

    agent = build_agent(data_dir=tmp_path, clock=clock, modules=[factory])
    assert agent.ctx.data_dir == tmp_path
    assert agent.ctx.clock is clock
    assert agent.ctx.trusted_time.clock is clock
    # every module gets THE bus and THE context of this agent, not private copies
    assert seen == [(agent.bus, agent.ctx)]
    assert [m.name for m in agent.modules] == ["rec"]


def test_f4_6_build_agent_defaults_to_the_system_clock(tmp_path: Path) -> None:
    assert isinstance(build_agent(data_dir=tmp_path).ctx.clock, SystemClock)


# --------------------------------------------------------------------------- run and stop


async def test_f4_6_agent_runs_modules_and_stop_stops_them_in_reverse_order(tmp_path: Path) -> None:
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a", "b"), journal)
    before = asyncio.all_tasks()
    task = asyncio.create_task(agent.run())
    assert await asyncio.to_thread(agent.launched.wait, 5.0)
    assert journal == ["start a", "start b"]
    agent.request_stop()
    await asyncio.wait_for(task, timeout=5.0)
    assert journal == ["start a", "start b", "stop b", "stop a"]
    assert asyncio.all_tasks() == before  # nothing left behind


def test_f4_6_agent_request_stop_from_another_thread(tmp_path: Path) -> None:
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a",), journal)
    thread, errors = run_in_thread(agent)
    assert agent.launched.wait(5.0)
    agent.request_stop()  # called from the test thread, the loop runs in `thread`
    thread.join(5.0)
    assert not thread.is_alive()
    assert errors == []
    assert journal == ["start a", "stop a"]


def test_f4_6_agent_request_stop_twice_and_after_the_loop_closed_is_harmless(tmp_path: Path) -> None:
    agent = make_agent(tmp_path, ("a",))
    thread, errors = run_in_thread(agent)
    assert agent.launched.wait(5.0)
    agent.request_stop()
    agent.request_stop()
    thread.join(5.0)
    assert not thread.is_alive()
    agent.request_stop()  # the loop is closed now: must not raise
    assert errors == []


def test_f4_6_agent_stop_requested_before_run_returns_at_once(tmp_path: Path) -> None:
    # The host may ask for a stop before the loop thread reached run(); that request
    # must not be lost, and no module should be started for nothing.
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a",), journal)
    agent.request_stop()
    asyncio.run(asyncio.wait_for(agent.run(), timeout=5.0))
    assert journal == []
    assert not agent.launched.is_set()


async def test_f4_6_agent_cannot_run_twice_at_the_same_time(tmp_path: Path) -> None:
    agent = make_agent(tmp_path)
    task = asyncio.create_task(agent.run())
    assert await asyncio.to_thread(agent.launched.wait, 5.0)
    with pytest.raises(RuntimeError):
        await agent.run()
    agent.request_stop()
    await asyncio.wait_for(task, timeout=5.0)


async def test_f4_6_agent_run_raises_when_the_supervisor_dies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # If the Supervisor itself ever ends, the agent supervises nothing: run() must
    # fail loudly (the host then reports an error exit) instead of idling.
    class DyingSupervisor:
        def __init__(self, modules: object, config: object) -> None:
            self.launched = asyncio.Event()

        async def run(self) -> None:
            raise LookupError("secret.example/path")

    monkeypatch.setattr(agent_module, "Supervisor", DyingSupervisor)
    agent = make_agent(tmp_path)
    with pytest.raises(LookupError):
        await asyncio.wait_for(agent.run(), timeout=5.0)


# --------------------------------------------------------------------------- shutdown


async def test_f4_6_agent_closes_the_bus_before_any_module_stops(tmp_path: Path) -> None:
    # A handler still busy with an old event must be cancelled BEFORE the modules it
    # might touch are stopped.
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a",), journal)

    async def held(event: object) -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            journal.append("handler cancelled")
            raise

    agent.bus.subscribe(int, held)
    task = asyncio.create_task(agent.run())
    assert await asyncio.to_thread(agent.launched.wait, 5.0)
    agent.bus.publish_nowait(1)
    await asyncio.sleep(0)  # the handler is now waiting
    agent.request_stop()
    await asyncio.wait_for(task, timeout=5.0)
    assert journal == ["start a", "handler cancelled", "stop a"]


async def test_f4_6_agent_waits_for_a_cancelled_handler_to_finish_its_cleanup_before_stopping_modules(
    tmp_path: Path,
) -> None:
    # A handler that awaits inside its `finally` must be done before the module it uses is stopped.
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a",), journal)

    async def slow_cleanup(event: object) -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.05)
            journal.append("handler cleaned up")

    agent.bus.subscribe(int, slow_cleanup)
    task = asyncio.create_task(agent.run())
    assert await asyncio.to_thread(agent.launched.wait, 5.0)
    agent.bus.publish_nowait(1)
    await asyncio.sleep(0)
    agent.request_stop()
    await asyncio.wait_for(task, timeout=5.0)
    assert journal == ["start a", "handler cleaned up", "stop a"]


@pytest.mark.parametrize(("count", "expected"), [(0, 5.0), (1, 5.0), (3, 11.0), (5, 17.0)])
def test_f4_6_agent_shutdown_budget_covers_the_sequential_stops(tmp_path: Path, count: int, expected: float) -> None:
    # The Supervisor stops modules ONE AFTER THE OTHER, each up to stop_timeout (3 s
    # by default), so the host must wait at least that long, plus a margin.
    names = tuple(f"m{i}" for i in range(count))
    assert make_agent(tmp_path, names).shutdown_budget() == expected
