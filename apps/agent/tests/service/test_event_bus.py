"""Owner: SV-Client — F4.6 (EventBus isolation and thread-safe publish, T-013)."""

from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass

import pytest
from ogk_agent.service.event_bus import EventBus
from structlog.testing import capture_logs


@dataclass(frozen=True)
class Ping:
    """A tiny event type for the tests. It never holds personal data."""

    n: int = 0


@dataclass(frozen=True)
class Other:
    n: int = 0


async def test_f4_6_bus_handlers_run_in_subscription_order_and_are_awaited() -> None:
    bus = EventBus()
    seen: list[str] = []

    async def first(event: Ping) -> None:
        await asyncio.sleep(0)  # a handler that really suspends must still finish first
        seen.append("first")

    async def second(event: Ping) -> None:
        seen.append("second")

    bus.subscribe(Ping, first)
    bus.subscribe(Ping, second)
    await bus.publish(Ping())
    assert seen == ["first", "second"]  # publish() returned only after both were awaited


async def test_f4_6_bus_only_calls_handlers_of_the_event_type() -> None:
    bus = EventBus()
    seen: list[str] = []

    async def on_other(event: Other) -> None:
        seen.append("other")

    bus.subscribe(Other, on_other)
    await bus.publish(Ping())
    assert seen == []


async def test_f4_6_bus_handler_failure_is_isolated() -> None:
    bus = EventBus()
    seen: list[str] = []

    async def broken(event: Ping) -> None:
        raise RuntimeError("secret.example/path")

    async def later(event: Ping) -> None:
        seen.append("later")

    bus.subscribe(Ping, broken)
    bus.subscribe(Ping, later)
    await bus.publish(Ping())  # must not raise
    assert seen == ["later"]  # the handler after the broken one still ran


async def test_f4_6_bus_failure_is_logged_once_with_names_only() -> None:
    bus = EventBus()

    async def broken(event: Ping) -> None:
        raise RuntimeError("secret.example/path")

    bus.subscribe(Ping, broken)
    with capture_logs() as logs:
        await bus.publish(Ping(n=1))
    assert len(logs) == 1
    entry = logs[0]
    assert entry["event"] == "bus_handler_failed"
    assert entry["event_type"] == "Ping"
    assert "broken" in entry["handler"]
    assert set(entry) <= {"event", "log_level", "event_type", "handler"}
    assert "secret" not in repr(entry)  # no exception text, no event content


async def test_f4_6_bus_cancelled_error_inside_a_handler_propagates() -> None:
    bus = EventBus()
    seen: list[str] = []

    async def cancelled(event: Ping) -> None:
        raise asyncio.CancelledError

    async def later(event: Ping) -> None:
        seen.append("later")

    bus.subscribe(Ping, cancelled)
    bus.subscribe(Ping, later)
    with pytest.raises(asyncio.CancelledError):
        await bus.publish(Ping())
    assert seen == []  # cancellation stops the publish, it is never swallowed


async def test_f4_6_bus_publish_nowait_runs_handlers_and_keeps_the_reference() -> None:
    bus = EventBus()
    gate = asyncio.Event()
    seen: list[int] = []

    async def handler(event: Ping) -> None:
        await gate.wait()
        seen.append(event.n)

    bus.subscribe(Ping, handler)
    bus.publish_nowait(Ping(n=5))
    await asyncio.sleep(0)
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    assert len(pending) == 1  # the publish task exists and the bus holds it
    assert pending[0] in bus._tasks
    gate.set()
    await pending[0]
    await asyncio.sleep(0)
    assert seen == [5]
    assert bus._tasks == set()  # dropped once done


async def test_f4_6_bus_publish_nowait_logs_a_handler_failure() -> None:
    bus = EventBus()
    seen: list[str] = []

    async def broken(event: Ping) -> None:
        raise RuntimeError("secret.example/path")

    async def later(event: Ping) -> None:
        seen.append("later")

    bus.subscribe(Ping, broken)
    bus.subscribe(Ping, later)
    with capture_logs() as logs:
        bus.publish_nowait(Ping())
        await _drain(bus)
    assert seen == ["later"]
    assert [entry["event"] for entry in logs] == ["bus_handler_failed"]


async def test_f4_6_bus_publish_nowait_logs_a_publish_failure_not_a_lost_exception() -> None:
    bus = EventBus()

    async def broken_publish(event: Ping) -> None:
        raise RuntimeError("secret.example/path")

    bus.publish = broken_publish  # type: ignore[method-assign]
    with capture_logs() as logs:
        bus.publish_nowait(Ping())
        await _drain(bus)
    assert len(logs) == 1
    assert logs[0]["event"] == "bus_publish_failed"
    assert logs[0]["event_type"] == "Ping"
    assert "secret" not in repr(logs[0])
    assert bus._tasks == set()


async def test_f4_6_bus_publish_nowait_works_from_another_thread() -> None:
    bus = EventBus()
    loop = asyncio.get_running_loop()
    done = asyncio.Event()
    seen: list[tuple[int, str]] = []

    async def handler(event: Ping) -> None:
        seen.append((event.n, threading.current_thread().name))
        done.set()

    bus.subscribe(Ping, handler)
    caller = threading.Thread(
        target=lambda: loop.call_soon_threadsafe(bus.publish_nowait, Ping(n=9)),
        name="scm-callback",
    )
    caller.start()
    await asyncio.wait_for(done.wait(), timeout=2)
    caller.join(timeout=2)
    assert not caller.is_alive()
    # the handler ran on the loop thread, not on the caller's thread
    assert seen == [(9, threading.current_thread().name)]


async def test_f4_6_bus_close_cancels_pending_publish_tasks() -> None:
    bus = EventBus()
    seen: list[str] = []

    async def held(event: Ping) -> None:
        try:
            await asyncio.Event().wait()  # a handler that would block shutdown
        except asyncio.CancelledError:
            seen.append("cancelled")
            raise

    bus.subscribe(Ping, held)
    bus.publish_nowait(Ping())
    await asyncio.sleep(0)  # the handler is now running
    bus.close()
    await _drain(bus)
    assert seen == ["cancelled"]


async def test_f4_6_bus_ignores_publish_nowait_after_close_and_logs_once_by_code() -> None:
    bus = EventBus()
    seen: list[int] = []

    async def handler(event: Ping) -> None:
        seen.append(event.n)

    bus.subscribe(Ping, handler)
    bus.close()
    with capture_logs() as logs:
        bus.publish_nowait(Ping(n=1))
        bus.publish_nowait(Ping(n=2))
        await asyncio.sleep(0)
    assert seen == []
    assert bus._tasks == set()
    assert logs == [{"event": "bus_closed_publish_ignored", "log_level": "warning"}]
    bus.close()  # closing twice is harmless


async def test_f4_6_bus_aclose_waits_for_cancelled_handlers_to_finish() -> None:
    bus = EventBus()
    seen: list[str] = []

    async def slow_cleanup(event: Ping) -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.05)
            seen.append("cleaned up")

    bus.subscribe(Ping, slow_cleanup)
    bus.publish_nowait(Ping())
    await asyncio.sleep(0)
    await bus.aclose()
    assert seen == ["cleaned up"]


async def test_f4_6_bus_aclose_gives_up_on_a_handler_that_ignores_cancellation() -> None:
    bus = EventBus()
    release = asyncio.Event()

    async def stubborn(event: Ping) -> None:
        while not release.is_set():
            try:
                await release.wait()
            except asyncio.CancelledError:
                continue  # refuses to stop

    bus.subscribe(Ping, stubborn)
    bus.publish_nowait(Ping())
    await asyncio.sleep(0)
    await asyncio.wait_for(bus.aclose(patience=0.1), timeout=2)  # returns instead of hanging
    release.set()
    await _drain(bus)


async def _drain(bus: EventBus) -> None:
    """Wait until every publish_nowait task has finished."""
    for _ in range(100):
        if not bus._tasks:
            return
        await asyncio.sleep(0)
    raise AssertionError("publish_nowait tasks did not finish")
