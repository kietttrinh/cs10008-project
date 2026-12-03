"""EventBus (Observer): agent modules communicate through events, never by calling each other directly.

A failing handler must not starve the handlers after it (the same isolation idea as the
Supervisor has for modules). Logs carry only the NAMES of the event type and the handler:
never the event content and never exception text, which may hold a domain or a path.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import Awaitable, Callable
from typing import Any

import structlog

log = structlog.get_logger()

Handler = Callable[[Any], Awaitable[None]]


class EventBus:
    """Publish/subscribe by event type. One bus per agent process.

    Owner: SV-Client · Task: T-013
    """

    def __init__(self) -> None:
        self._subs: dict[type, list[Handler]] = defaultdict(list)
        # asyncio keeps only a WEAK reference to a running task, so a task created by
        # publish_nowait() could be garbage-collected mid-way. We hold it here until done.
        self._tasks: set[asyncio.Task[None]] = set()
        self._closed = False
        self._closed_logged = False

    def subscribe(self, event_type: type, handler: Handler) -> None:
        self._subs[event_type].append(handler)

    async def publish(self, event: Any) -> None:
        """Call every handler of this event type, in order, awaiting each one.

        A handler that raises `Exception` is logged and skipped; the next handler still
        runs and the publisher never sees the error. `CancelledError` is a
        BaseException on purpose NOT caught here, so cancelling a publisher still works.
        """
        for handler in list(self._subs[type(event)]):
            try:
                await handler(event)
            except Exception:
                log.error(
                    "bus_handler_failed",
                    event_type=type(event).__name__,
                    handler=getattr(handler, "__qualname__", type(handler).__name__),
                )

    def publish_nowait(self, event: Any) -> None:
        """Schedule `publish(event)` as a task and return at once.

        Must run on the event-loop thread. Code on another thread (for example the
        Windows service control callback) calls it as
        `loop.call_soon_threadsafe(bus.publish_nowait, event)`: asyncio objects are not
        thread-safe, so only that one scheduling call may cross threads.
        """
        if self._closed:
            if not self._closed_logged:  # once, so a chatty source cannot flood the log
                self._closed_logged = True
                log.warning("bus_closed_publish_ignored")
            return
        task = asyncio.get_running_loop().create_task(self._publish_logged(event))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def close(self) -> None:
        """Stop accepting `publish_nowait` and cancel the handlers still running.

        Called at the very start of shutdown: a handler still busy with an old event
        must not act on a module that is about to be stopped. Must run on the loop
        thread. `publish()` (awaited by its caller) is not affected. Calling it twice
        is harmless.
        """
        self._closed = True
        for task in list(self._tasks):
            task.cancel()

    async def aclose(self, patience: float = 2.0) -> None:
        """Close the bus, then wait until the cancelled handlers have finished their cleanup.

        `close()` only asks the handlers to stop. A handler that awaits inside its `finally`
        block is still running afterwards, so the modules it uses must not be stopped yet.
        A handler that ignores cancellation cannot hold shutdown for more than `patience` seconds.
        """
        pending = list(self._tasks)
        self.close()
        if pending:
            await asyncio.wait(pending, timeout=patience)

    async def _publish_logged(self, event: Any) -> None:
        """Run `publish` and log a failure instead of leaving an unretrieved exception."""
        try:
            await self.publish(event)
        except Exception:
            log.error("bus_publish_failed", event_type=type(event).__name__)
