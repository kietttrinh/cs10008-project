"""Watch for new processes on hosts where event-driven monitoring is unavailable."""

from __future__ import annotations

import asyncio
import math
from collections.abc import AsyncIterator
from pathlib import Path
from threading import Lock

import psutil

from ogk_agent.platform.ports import ProcessMonitor, ProcessStart
from ogk_agent.platform.start_queue import MAX_PENDING_STARTS, StartQueue
from ogk_agent.platform.windows.process_identity import SessionLookup, default_session_lookup, owner_name

_PROCESS_SCAN_LOCK = Lock()


class PollingProcessMonitor(ProcessMonitor):
    """Compare snapshots by PID and start time because a PID can be reused."""

    kind = "poll"

    def __init__(
        self,
        interval: float = 2.0,
        session_lookup: SessionLookup = default_session_lookup,
        max_pending: int = MAX_PENDING_STARTS,
    ) -> None:
        if not math.isfinite(interval) or interval <= 0:
            raise ValueError("polling interval must be positive and finite")
        self._interval = interval
        self._session_lookup = session_lookup
        self._max_pending = max_pending
        self._events = StartQueue(max_pending)
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        """Take a baseline before listening so only later arrivals count as starts."""
        if self._task is None:
            baseline = await asyncio.to_thread(self.running)
            self._task = asyncio.create_task(self._poll(baseline, self._events))

    async def stop(self) -> None:
        """Wake the listener and discard queued starts from the old run."""
        task, self._task = self._task, None
        if task is not None:
            queue, self._events = self._events, StartQueue(self._max_pending)
            queue.close()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _poll(self, baseline: list[ProcessStart], queue: StartQueue) -> None:
        previous = {(start.pid, start.create_time) for start in baseline}
        try:
            while True:
                await asyncio.sleep(self._interval)
                snapshot = await asyncio.to_thread(self.running)
                for start in snapshot:
                    if (start.pid, start.create_time) not in previous:
                        queue.offer(start)
                previous = {(start.pid, start.create_time) for start in snapshot}
        finally:
            queue.close()

    @property
    def dropped_events(self) -> int:
        """Starts dropped because the consumer fell behind (the periodic scan covers them)."""
        return self._events.dropped

    async def events(self) -> AsyncIterator[ProcessStart]:
        queue = self._events
        while self._task is not None and (start := await queue.get()) is not None:
            if queue is not self._events:
                return
            yield start

    def running(self) -> list[ProcessStart]:
        """Refresh process identities because psutil can cache old PID entries."""
        result = []
        with _PROCESS_SCAN_LOCK:
            psutil.process_iter.cache_clear()
            for proc in psutil.process_iter(["pid", "name", "create_time", "username"]):
                pid, name, create_time = (proc.info[field] for field in ("pid", "name", "create_time"))
                if pid is not None and name and create_time is not None:
                    owner = owner_name(proc.info["username"])
                    result.append(ProcessStart(pid, name, create_time, self._session_lookup(pid), owner))
        return result

    def exe_path(self, pid: int, create_time: float) -> Path | None:
        """Check identity again after reading the path in case the PID changed owners."""
        try:
            proc = psutil.Process(pid)
            if proc.create_time() == create_time:
                path = proc.exe()
                if path and proc.is_running():
                    return Path(path)
        except psutil.Error:
            return None
        return None

    def terminate(self, pid: int, create_time: float) -> bool:
        """Give the app one second to exit before forcing it to stop."""
        try:
            proc = psutil.Process(pid)
            if proc.create_time() != create_time:
                return False
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except psutil.TimeoutExpired:
                # The same Process instance also checks its identity before signalling.
                if proc.is_running():
                    proc.kill()
                    proc.wait(timeout=1)
            return True
        except psutil.Error:
            return False

    def healthy(self) -> bool:
        """A stopped polling task cannot report new app starts."""
        return self._task is not None and not self._task.done()
