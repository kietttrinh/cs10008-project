"""Owner: SV-Client — F2.3 (DnsServer lifecycle: no leaked sockets or tasks, T-005).

All tests use port 0 (the OS picks a free port) or a port the test just learned,
so they never touch port 53 and never collide with each other.
"""

import asyncio
import contextlib
import socket
from collections.abc import Iterator

import dns.asyncquery
import dns.message
import pytest
from dnslib import DNSRecord
from ogk_agent.modules.dns_guard.pipeline import Ctx, DnsServer, Pipeline, UdpUpstream

HOST = "127.0.0.1"


async def _answer(ctx: Ctx) -> DNSRecord:
    """Trivial terminal: reply with an empty NOERROR answer."""
    return ctx.req.reply()


def make_server(port: int = 0, terminal=_answer) -> DnsServer:
    return DnsServer(Pipeline([], terminal), HOST, port)


async def wait_until(predicate, limit: float = 2.0) -> None:
    """Poll until `predicate()` is true; fail loudly instead of hanging."""
    deadline = asyncio.get_running_loop().time() + limit
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.01)


def assert_udp_port_free(port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((HOST, port))


def assert_tcp_port_free(port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, port))


@pytest.fixture
def busy_tcp_port() -> Iterator[int]:
    """A TCP port held by a plain socket, to make DnsServer's TCP bind fail."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, 0))
    s.listen()
    try:
        yield s.getsockname()[1]
    finally:
        s.close()


async def test_f2_3_failed_tcp_bind_releases_udp_port(busy_tcp_port: int) -> None:
    srv = make_server(busy_tcp_port)
    with pytest.raises(OSError):
        await srv.start()
    # The UDP socket opened first must have been closed again.
    assert_udp_port_free(busy_tcp_port)
    assert srv.status() == (False, False)


async def test_f2_3_cancelled_start_releases_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    async def hang(*args, **kwargs):  # stands in for a slow TCP bind
        await asyncio.sleep(3600)

    monkeypatch.setattr(asyncio, "start_server", hang)
    srv = make_server()
    task = asyncio.create_task(srv.start())
    await wait_until(lambda: srv.udp is not None)  # UDP is bound, TCP bind is "slow"
    await asyncio.sleep(0)
    port = srv.port
    assert port != 0  # port 0 was replaced by the real UDP port
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert_udp_port_free(port)
    assert_tcp_port_free(port)


async def test_f2_3_aclose_with_idle_tcp_client_returns() -> None:
    srv = make_server()
    await srv.start()
    _rd, wr = await asyncio.open_connection(HOST, srv.port)  # connects, sends nothing
    try:
        await wait_until(lambda: len(srv._tasks) == 1)  # the TCP handler is running
        tracked = set(srv._tasks)
        await asyncio.wait_for(srv.aclose(), 5)
        assert all(t.done() for t in tracked)
        assert not srv._tasks
        assert not srv._writers
    finally:
        wr.close()


async def test_f2_3_aclose_cancels_inflight_udp_handlers() -> None:
    gate = asyncio.Event()

    async def slow(ctx: Ctx) -> DNSRecord:
        await gate.wait()  # never released: the query stays in flight
        return ctx.req.reply()

    srv = make_server(terminal=slow)
    await srv.start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(DNSRecord.question("a.example").pack(), (HOST, srv.port))
        await wait_until(lambda: len(srv._tasks) == 1)
        tracked = set(srv._tasks)
        await asyncio.wait_for(srv.aclose(), 5)
    assert all(t.cancelled() for t in tracked)
    assert not srv._tasks


async def test_f2_3_aclose_frees_ports_at_once() -> None:
    srv = make_server()
    await srv.start()
    port = srv.port
    await srv.aclose()
    for _ in range(5):
        # Plain sockets without SO_REUSEADDR: the ports must really be gone.
        assert_udp_port_free(port)
        assert_tcp_port_free(port)
        await srv.start()  # same port, immediately
        assert srv.port == port
        await srv.aclose()


async def test_f2_3_aclose_twice_and_without_start() -> None:
    srv = make_server()
    await srv.aclose()  # never started
    await srv.start()
    await srv.aclose()
    await srv.aclose()  # already closed
    assert srv.status() == (False, False)


async def test_f2_3_start_twice_raises() -> None:
    srv = make_server()
    await srv.start()
    try:
        with pytest.raises(RuntimeError):
            await srv.start()
        # The failed second start must not have damaged the running server.
        q = dns.message.make_query("a.example", "A")
        r = await dns.asyncquery.udp(q, HOST, port=srv.port, timeout=2)
        assert r.rcode() == 0
    finally:
        await srv.aclose()


async def _hang_up_after_query(rd: asyncio.StreamReader, wr: asyncio.StreamWriter) -> None:
    """Fake resolver that reads the whole query and then closes without answering."""
    n = int.from_bytes(await rd.readexactly(2), "big")
    await rd.readexactly(n)
    wr.close()


async def _stall_after_query(rd: asyncio.StreamReader, wr: asyncio.StreamWriter) -> None:
    """Fake resolver that reads the query, sends half a reply and then goes silent."""
    n = int.from_bytes(await rd.readexactly(2), "big")
    await rd.readexactly(n)
    wr.write(b"\x00\x64abc")  # promises 100 bytes, delivers 3
    await wr.drain()
    await rd.read()  # stay silent until the client hangs up


@pytest.mark.parametrize(
    ("behaviour", "expected"),
    [
        (_hang_up_after_query, (asyncio.IncompleteReadError, ConnectionError)),
        (_stall_after_query, (TimeoutError,)),  # the caller gives up: the task is cancelled
    ],
)
async def test_f2_3_upstream_tcp_socket_is_closed_on_error(
    monkeypatch: pytest.MonkeyPatch, behaviour, expected
) -> None:
    fake = await asyncio.start_server(behaviour, HOST, 0)
    port = fake.sockets[0].getsockname()[1]
    opened: list[asyncio.StreamWriter] = []
    real_open_connection = asyncio.open_connection

    async def spy(*args, **kwargs):
        rd, wr = await real_open_connection(*args, **kwargs)
        opened.append(wr)
        return rd, wr

    monkeypatch.setattr(asyncio, "open_connection", spy)
    try:
        q = DNSRecord.question("a.example")
        with pytest.raises(expected):
            await asyncio.wait_for(UdpUpstream([(HOST, port)])._tcp(HOST, port, q), 0.5)
        assert len(opened) == 1
        assert opened[0].is_closing()  # the socket was closed although the exchange failed
    finally:
        for w in opened:
            with contextlib.suppress(Exception):
                w.close()
        fake.close()


async def test_f2_3_status_reports_closed_listener() -> None:
    srv = make_server()
    assert srv.status() == (False, False)  # before start
    await srv.start()
    try:
        assert srv.status() == (True, True)
        srv.udp.close()  # closed "from outside"
        assert srv.status() == (False, True)
        srv.tcp.close()
        assert srv.status() == (False, False)
    finally:
        await srv.aclose()
