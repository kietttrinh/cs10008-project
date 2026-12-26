"""``InMemoryCommandHub`` and ``AgentConnection`` with a fake socket (spec T-044 §2 "Deliver").

Owner: SV-Server · Task: T-044, T-094
"""

from __future__ import annotations

import asyncio
import uuid

from ogk_core.protocol.messages import SignedEnvelope
from ogk_server.infra.ws_hub import (
    CLOSE_REVOKED,
    CLOSE_SUPERSEDED,
    CLOSE_TOO_SLOW,
    AgentConnection,
    InMemoryCommandHub,
)

DEVICE, CHILD = uuid.uuid4(), uuid.uuid4()
ENVELOPE = SignedEnvelope(body={"cmd_id": "x"}, kid="srv-test", sig="c2ln")


class FakeSocket:
    def __init__(self, *, stuck: bool = False, broken: bool = False) -> None:
        self.sent: list[str] = []
        self.closed: list[int] = []
        self._stuck, self._broken = stuck, broken
        self.send_started = asyncio.Event()
        self.close_called = asyncio.Event()

    async def send_text(self, data: str) -> None:
        self.send_started.set()
        if self._broken:
            raise ConnectionResetError
        if self._stuck:
            await asyncio.sleep(3600)
        self.sent.append(data)

    async def close(self, code: int = 1000) -> None:
        self.closed.append(code)
        self.close_called.set()


def _conn(socket: FakeSocket, device: uuid.UUID = DEVICE, **kw: float) -> AgentConnection:
    return AgentConnection(device, (CHILD,), socket, **kw)  # type: ignore[arg-type]


async def _run(conn: AgentConnection) -> asyncio.Task[None]:
    task = asyncio.create_task(conn.run())
    await asyncio.sleep(0)
    return task


async def test_f4_2_hub_pushes_the_envelope_as_one_text_frame() -> None:
    hub, socket = InMemoryCommandHub(), FakeSocket()
    conn = _conn(socket)
    hub.register(conn)
    task = await _run(conn)
    assert hub.push(DEVICE, ENVELOPE) is True
    await asyncio.sleep(0.01)
    assert socket.sent == [ENVELOPE.model_dump_json()]
    conn.request_close(1000)
    await task


async def test_f4_2_hub_push_false_when_not_connected() -> None:
    assert InMemoryCommandHub().push(uuid.uuid4(), ENVELOPE) is False


async def test_f4_2_ws_newest_connection_wins() -> None:
    hub = InMemoryCommandHub()
    old, new = _conn(FakeSocket()), _conn(FakeSocket())
    assert hub.register(old) is None
    assert hub.register(new) is old
    hub.unregister(old)  # the old handler finishing must not drop the new connection
    assert hub.is_connected(DEVICE)
    hub.unregister(new)
    assert not hub.is_connected(DEVICE)
    socket = FakeSocket()  # what the route does with the returned older connection
    superseded = _conn(socket)
    task = await _run(superseded)
    superseded.request_close(CLOSE_SUPERSEDED)
    await task
    assert socket.closed == [CLOSE_SUPERSEDED]


async def test_f4_2_ws_slow_consumer_closed_on_full_queue() -> None:
    hub, socket = InMemoryCommandHub(), FakeSocket(stuck=True)
    conn = _conn(socket, queue_size=2, send_timeout=5)
    hub.register(conn)
    task = await _run(conn)
    assert hub.push(DEVICE, ENVELOPE)  # taken by the sender, which now sticks
    await socket.send_started.wait()
    assert hub.push(DEVICE, ENVELOPE) and hub.push(DEVICE, ENVELOPE)  # fills the queue
    assert hub.push(DEVICE, ENVELOPE) is False  # one too many: the connection is closed
    assert hub.is_connected(DEVICE) is False
    assert hub.push(DEVICE, ENVELOPE) is False
    task.cancel()


async def test_f4_2_ws_slow_consumer_closed_on_send_timeout() -> None:
    hub, socket = InMemoryCommandHub(), FakeSocket(stuck=True)
    conn = _conn(socket, send_timeout=0.05)
    hub.register(conn)
    task = await _run(conn)
    assert hub.push(DEVICE, ENVELOPE)
    await asyncio.wait_for(task, 1)
    assert socket.closed == [CLOSE_TOO_SLOW]
    assert hub.push(DEVICE, ENVELOPE) is False


async def test_f4_2_ws_send_error_closes_the_connection() -> None:
    hub, socket = InMemoryCommandHub(), FakeSocket(broken=True)
    conn = _conn(socket)
    hub.register(conn)
    task = await _run(conn)
    assert hub.push(DEVICE, ENVELOPE)
    await asyncio.wait_for(task, 1)
    assert socket.closed == [CLOSE_TOO_SLOW]
    assert hub.push(DEVICE, ENVELOPE) is False


async def test_f4_2_ws_close_code_and_queue_dropped() -> None:
    hub, socket = InMemoryCommandHub(), FakeSocket()
    conn = _conn(socket)
    hub.register(conn)
    assert hub.push(DEVICE, ENVELOPE)  # queued, not yet sent: the sender has not started
    hub.close(DEVICE, CLOSE_REVOKED)
    await asyncio.wait_for(conn.run(), 1)
    assert (socket.sent, socket.closed) == ([], [CLOSE_REVOKED])  # a revoked PC is sent nothing more
    assert hub.push(DEVICE, ENVELOPE) is False


async def test_f4_2_hub_devices_of_and_close_all() -> None:
    hub, other_child = InMemoryCommandHub(), uuid.uuid4()
    a, b = uuid.uuid4(), uuid.uuid4()
    first, second = _conn(FakeSocket(), a), AgentConnection(b, (other_child,), FakeSocket())
    hub.register(first)
    hub.register(second)
    assert hub.devices_of(CHILD) == [a]
    assert hub.devices_of(other_child) == [b]
    hub.close_all(1001)
    assert hub.devices_of(CHILD) == [] and not hub.is_connected(b)


def test_f4_1_hub_forget_child_stops_nudges_for_an_unbound_child() -> None:
    """T-094: after unbinding, ``devices_of(child)`` no longer lists the PC; its other children stay."""
    hub, sibling = InMemoryCommandHub(), uuid.uuid4()
    hub.register(AgentConnection(DEVICE, (CHILD, sibling), FakeSocket()))
    hub.forget_child(DEVICE, CHILD)
    hub.forget_child(uuid.uuid4(), CHILD)  # a device without a socket: nothing to do
    assert (hub.devices_of(CHILD), hub.devices_of(sibling)) == ([], [DEVICE])


def _frame(cmd_id: str, issued_at: str, kind: str = "lock") -> str:
    body = {"cmd_id": cmd_id, "kind": kind, "issued_at": issued_at}
    return SignedEnvelope(body=body, kid="srv-test", sig="c2ln").model_dump_json()


def _kinds(socket: FakeSocket) -> list[str]:
    return [SignedEnvelope.model_validate_json(frame).body["kind"] for frame in socket.sent]


def test_f4_1_hub_remember_child_nudges_a_child_bound_while_connected() -> None:
    """The children of a connection are fixed when it opens: a later bind must reach it (T-110)."""
    hub, added = InMemoryCommandHub(), uuid.uuid4()
    conn = _conn(FakeSocket())
    hub.register(conn)
    hub.remember_child(conn.device_id, added)
    hub.remember_child(conn.device_id, added)  # a retried bind adds nothing twice
    hub.remember_child(uuid.uuid4(), added)  # a device without a socket: nothing to do
    assert hub.devices_of(added) == [conn.device_id]
    assert conn.children.count(added) == 1


async def test_f4_2_ws_push_during_replay_waits_for_older_pending() -> None:
    """Review #123 item 4: an unlock pushed while the pending lock is being read must not overtake it."""
    socket = FakeSocket()
    conn = _conn(socket)
    task = await _run(conn)
    conn.hold()
    assert conn.enqueue(_frame("u", "2026-12-19T10:00:30Z", "unlock")) is True  # pushed during the replay read
    await asyncio.sleep(0.01)
    assert socket.sent == []  # held, not sent ahead of the replay
    conn.release([_frame("l", "2026-12-19T10:00:00Z", "lock")])
    await asyncio.sleep(0.01)
    assert _kinds(socket) == ["lock", "unlock"]
    conn.request_close(1000)
    await task


async def test_f4_2_ws_release_drops_duplicates_and_sorts_by_issued_at() -> None:
    socket = FakeSocket()
    conn = _conn(socket)
    task = await _run(conn)
    conn.hold()
    conn.enqueue(_frame("b", "2026-12-19T10:00:20Z", "unlock"))  # also committed before the replay read
    conn.enqueue(_frame("a", "2026-12-19T10:00:10Z", "add_minutes"))  # committed later than b, issued earlier
    conn.release([_frame("l", "2026-12-19T10:00:00Z", "lock"), _frame("b", "2026-12-19T10:00:20Z", "unlock")])
    await asyncio.sleep(0.01)
    assert _kinds(socket) == ["lock", "add_minutes", "unlock"]
    conn.enqueue(_frame("n", "2026-12-19T10:00:40Z", "refresh_policy"))  # after release: straight to the queue
    await asyncio.sleep(0.01)
    assert _kinds(socket)[-1] == "refresh_policy"
    conn.request_close(1000)
    await task


async def test_f4_2_ws_close_during_replay_sends_nothing() -> None:
    socket = FakeSocket()
    conn = _conn(socket)
    conn.hold()
    conn.enqueue(_frame("u", "2026-12-19T10:00:30Z", "unlock"))
    conn.request_close(CLOSE_SUPERSEDED)
    conn.release([_frame("l", "2026-12-19T10:00:00Z")])
    await conn.run()
    assert (socket.sent, socket.closed) == ([], [CLOSE_SUPERSEDED])


async def test_f4_2_ws_too_many_held_frames_close_the_connection() -> None:
    socket = FakeSocket()
    conn = _conn(socket, queue_size=2)
    conn.hold()
    assert conn.enqueue(_frame("1", "2026-12-19T10:00:01Z")) is True
    assert conn.enqueue(_frame("2", "2026-12-19T10:00:02Z")) is True
    assert conn.enqueue(_frame("3", "2026-12-19T10:00:03Z")) is False  # a stuck replay is a stuck peer
    await conn.run()
    assert socket.closed == [CLOSE_TOO_SLOW]
