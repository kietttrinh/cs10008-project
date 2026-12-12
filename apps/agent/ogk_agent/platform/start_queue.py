"""A bounded hand-over queue for process starts.

A monitor (the producer) must never wait for AppGuard (the consumer): AppGuard may be busy
reading a big file. An unbounded queue would then grow without limit during a process storm,
so this one holds at most `maxsize` starts and, when full, drops the NEWEST one.

Dropping is safe because the start events are only a fast path. AppGuard also rescans every
running process on a timer, and that scan finds whatever was dropped.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import asyncio

import structlog

from ogk_agent.platform.ports import ProcessStart

log = structlog.get_logger()

MAX_PENDING_STARTS = 1000


class StartQueue:
    """FIFO of `ProcessStart` with an end marker (None) that always gets through."""

    def __init__(self, maxsize: int = MAX_PENDING_STARTS) -> None:
        self._queue: asyncio.Queue[ProcessStart | None] = asyncio.Queue(maxsize=maxsize)
        self.dropped = 0
        self._in_burst = False

    def offer(self, start: ProcessStart) -> bool:
        """Queue a start; when full, drop it, count it and log one line per burst.

        A burst ends as soon as one start fits again, so a long flood writes one log line,
        not one per process (a flood of log lines would be a problem of its own).
        """
        try:
            self._queue.put_nowait(start)
        except asyncio.QueueFull:
            self.dropped += 1
            if not self._in_burst:
                self._in_burst = True
                log.warning("process_events_dropped")
            return False
        self._in_burst = False
        return True

    def close(self) -> None:
        """Wake the reader with the end marker, even if the queue is full.

        Without room the oldest start is discarded: the stream is ending, and the periodic
        scan does not depend on it.
        """
        while True:
            try:
                self._queue.put_nowait(None)
                return
            except asyncio.QueueFull:
                self._queue.get_nowait()

    async def get(self) -> ProcessStart | None:
        """Wait for the next start; None means the stream has ended."""
        return await self._queue.get()
