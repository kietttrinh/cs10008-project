"""Agent: the object the service runs, and `build_agent`, the composition root.

The composition root is the ONE place where the concrete objects are created and
plugged together (EventBus, clock, context, modules). Every other class receives its
dependencies through its constructor, so tests can hand it fakes.

Threading model: `run()` executes on the agent's own event-loop thread (started by
`ServiceHost`). `request_stop()` may be called from ANY thread (the Windows service
control handler runs on a different one), so it never touches asyncio objects
directly: it hands the work to the loop with `loop.call_soon_threadsafe`.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import Callable, Sequence
from pathlib import Path

from ogk_core.domain.clock import Clock, TrustedTime

from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.platform.system_clock import SystemClock
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.paths import service_data_dir
from ogk_agent.service.supervisor import Supervisor, SupervisorConfig

# A module cannot be built before the bus and the context exist, so the composition
# root receives "how to build it" (a factory) instead of a finished module. A Module
# subclass whose constructor is (bus, ctx) is itself a valid factory.
ModuleFactory = Callable[[EventBus, AgentContext], Module]

_SHUTDOWN_MARGIN_S = 2.0  # for cancelling the watchers and closing the loop
_MIN_SHUTDOWN_S = 5.0


class Agent:
    """Runs the Supervisor over the modules until someone asks it to stop.

    `launched` is a `threading.Event` (not an asyncio one) because the thread that
    waits for it, the service host, is not the event-loop thread.

    Owner: SV-Client · Task: T-013
    """

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        modules: Sequence[Module],
        *,
        config: SupervisorConfig | None = None,
    ) -> None:
        self.bus = bus
        self.ctx = ctx
        self.modules = tuple(modules)
        self.launched = threading.Event()
        self._config = config if config is not None else SupervisorConfig()
        # The lock makes "is run() active, on which loop?" and "a stop was asked"
        # change together, so a stop request can never fall between the two.
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._stop_requested = False

    async def run(self) -> None:
        """Supervise the modules until `request_stop()`; then stop them and return.

        Raises if the Supervisor ends by itself (it never should): an agent that
        silently supervises nothing would look healthy while doing nothing.
        """
        stop = self._attach_to_loop()
        try:
            if stop.is_set():  # the stop came before run(): start nothing
                return
            await self._supervise(stop)
        finally:
            self._detach_from_loop()

    async def _supervise(self, stop: asyncio.Event) -> None:
        supervisor = Supervisor(self.modules, self._config)
        supervising = asyncio.create_task(supervisor.run(), name="ogk-supervisor")
        stopping = asyncio.create_task(stop.wait(), name="ogk-stop-request")
        announcing = asyncio.create_task(self._announce_launch(supervisor), name="ogk-launched")
        tasks = (supervising, stopping, announcing)
        try:
            await asyncio.wait((supervising, stopping), return_when=asyncio.FIRST_COMPLETED)
        finally:
            # First silence the bus: handlers still busy with old events are
            # cancelled before any module they could touch is stopped.
            self.bus.close()
            # Cancelling the Supervisor is its normal shutdown path: it stops the
            # modules in reverse start order before the task ends.
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if not stopping.done() or stopping.cancelled():
            supervising.result()  # re-raises the Supervisor's own error, if any
            raise RuntimeError("supervisor_ended")

    def shutdown_budget(self) -> float:
        """Seconds a clean stop may take: the Supervisor stops the modules one after
        the other, each for up to `stop_timeout`, plus 2 s of margin (at least 5 s).

        The service host waits this long before giving up on the agent's thread.
        """
        return max(_MIN_SHUTDOWN_S, len(self.modules) * self._config.stop_timeout + _SHUTDOWN_MARGIN_S)

    async def _announce_launch(self, supervisor: Supervisor) -> None:
        await supervisor.launched.wait()
        self.launched.set()

    def request_stop(self) -> None:
        """Ask the agent to stop. Safe from any thread, returns at once, never raises.

        Before `run()` starts, the request is remembered and `run()` returns at once.
        After the loop has closed it does nothing.
        """
        with self._lock:
            self._stop_requested = True
            loop, stop = self._loop, self._stop_event
            if loop is None or stop is None:
                return
            # `call_soon_threadsafe` raises RuntimeError if the loop has just closed.
            # Checking `is_closed()` first would be a race; catching it is not.
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(stop.set)

    def publish_threadsafe(self, event: object) -> bool:
        """Publish an event on the bus from ANY thread (the SCM control handler).

        `EventBus.publish_nowait` must run on the loop thread, so this only schedules
        it there with `loop.call_soon_threadsafe` and returns at once. False means the
        event was dropped: `run()` has not started yet or the loop is closed. If the
        loop is alive but the bus is already closed, `publish_nowait` ignores it later.
        Never raises (same pattern as `request_stop`).
        """
        with self._lock:
            loop = self._loop
            if loop is None:
                return False
            try:
                loop.call_soon_threadsafe(self.bus.publish_nowait, event)
            except RuntimeError:  # the loop has just closed
                return False
            return True

    def _attach_to_loop(self) -> asyncio.Event:
        stop = asyncio.Event()
        with self._lock:
            if self._loop is not None:
                raise RuntimeError("agent_already_running")
            self._loop = asyncio.get_running_loop()
            self._stop_event = stop
            if self._stop_requested:
                stop.set()
        return stop

    def _detach_from_loop(self) -> None:
        with self._lock:
            self._loop = None
            self._stop_event = None


def build_agent(
    *,
    data_dir: Path,
    clock: Clock | None = None,
    modules: Sequence[ModuleFactory] = (),
) -> Agent:
    """Composition root: create the bus, the context and the modules of one agent.

    NT1 gate: the default module list is EMPTY. No module that filters DNS or blocks
    apps is started until later tasks add the tray-readiness checks (T-015, T-021),
    so a service running without its visible tray never enforces anything.

    Owner: SV-Client · Task: T-013
    """
    real_clock: Clock = clock if clock is not None else SystemClock()
    bus = EventBus()
    ctx = AgentContext(clock=real_clock, trusted_time=TrustedTime(real_clock), data_dir=data_dir)
    return Agent(bus, ctx, [make(bus, ctx) for make in modules])


def build_production_agent() -> Agent:
    """The agent the service (and the console debug mode) really runs.

    NT1 gate: like `build_agent()`, it starts no enforcing module yet.

    Owner: SV-Client · Task: T-013
    """
    return build_agent(data_dir=service_data_dir())
