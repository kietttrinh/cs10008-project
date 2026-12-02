"""Script process starts and exits so tests can exercise enforcement without real kills.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

from ogk_agent.platform.ports import ProcessMonitor, ProcessStart


class FakeProcessMonitor(ProcessMonitor):
    """Keep process identities separate from paths so tests can simulate PID reuse."""

    kind = "fake"

    def __init__(self) -> None:
        self.processes: dict[int, ProcessStart] = {}
        self.paths: dict[tuple[int, float], Path] = {}
        self.terminated: list[tuple[int, float]] = []
        self._events: asyncio.Queue[ProcessStart | None] = asyncio.Queue()
        self._started = False
        self._healthy = True

    def emit(self, start: ProcessStart) -> None:
        """Record the newest owner of this PID and deliver its start to the listener."""
        previous = self.processes.get(start.pid)
        if previous is not None and previous.create_time != start.create_time:
            self.paths.pop((start.pid, previous.create_time), None)
        self.processes[start.pid] = start
        self._events.put_nowait(start)

    async def start(self) -> None:
        self._started = True

    async def stop(self) -> None:
        if self._started:
            self._started = False
            self._events.put_nowait(None)
            self._events = asyncio.Queue()

    async def events(self) -> AsyncIterator[ProcessStart]:
        queue = self._events
        while self._started and (start := await queue.get()) is not None:
            if queue is not self._events:
                return
            yield start

    def running(self) -> list[ProcessStart]:
        return list(self.processes.values())

    def exe_path(self, pid: int, create_time: float) -> Path | None:
        return self.paths.get((pid, create_time))

    def terminate(self, pid: int, create_time: float) -> bool:
        self.terminated.append((pid, create_time))
        start = self.processes.get(pid)
        if start is None or start.create_time != create_time:
            return False
        self.paths.pop((pid, create_time), None)
        del self.processes[pid]
        return True

    def healthy(self) -> bool:
        return self._started and self._healthy

    def set_healthy(self, healthy: bool) -> None:
        """Let a test model a listener that has stopped working while the service runs."""
        self._healthy = healthy
