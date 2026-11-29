"""The bounded queue that carries process starts from a monitor to AppGuard.

Owner: SV-Client · Task: T-030
"""

import asyncio

from ogk_agent.platform.ports import ProcessStart
from ogk_agent.platform.start_queue import StartQueue
from structlog.testing import capture_logs


def start(pid: int) -> ProcessStart:
    return ProcessStart(pid, "game.exe", float(pid))


async def test_a_full_queue_drops_the_newest_start_and_logs_once_per_burst() -> None:
    queue = StartQueue(maxsize=2)
    with capture_logs() as logs:
        assert queue.offer(start(1))
        assert queue.offer(start(2))
        assert not queue.offer(start(3))
        assert not queue.offer(start(4))
        assert [log["event"] for log in logs] == ["process_events_dropped"]  # one line for the whole burst
        assert await queue.get() == start(1)  # the OLDEST stays: they are still in order
        assert queue.offer(start(5))
        assert not queue.offer(start(6))  # a second burst, after the consumer made room
        assert [log["event"] for log in logs] == ["process_events_dropped"] * 2
    assert queue.dropped == 3
    assert [await queue.get(), await queue.get()] == [start(2), start(5)]


async def test_closing_a_full_queue_still_wakes_the_reader() -> None:
    queue = StartQueue(maxsize=1)
    queue.offer(start(1))
    queue.close()
    assert await asyncio.wait_for(queue.get(), 1) is None


async def test_closing_twice_is_harmless() -> None:
    queue = StartQueue(maxsize=1)
    queue.close()
    queue.close()
    assert await queue.get() is None
