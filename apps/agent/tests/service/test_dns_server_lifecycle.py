"""Owner: SV-Client — F2.3 (DnsServer lifecycle: no leaked sockets or tasks, T-005).

All tests use port 0 (the OS picks a free port) or a port the test just learned,
so they never touch port 53 and never collide with each other.
"""

import asyncio
import contextlib
import errno
import socket
import sys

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
    """Bind a plain TCP socket: it fails while a LISTENING socket still holds the port.

    On Linux/macOS a connection left in TIME_WAIT (for example from an earlier test whose client happened to use
    this number) must not count as "port busy", so SO_REUSEADDR is set, exactly as asyncio does for the server.
    On Windows that option means something else (it would allow stealing a live port), so it is not set there.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if sys.platform != "win32":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, port))


def tcp_port_is_free(port: int) -> bool:
    try:
        assert_tcp_port_free(port)
    except OSError:
        return False
    return True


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
    # The OS chose this number for UDP only, and the server's TCP bind is faked above, so a TCP socket
    # holding it now belongs to somebody else (seen once on a busy machine).
    tcp_was_free = tcp_port_is_free(port)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert_udp_port_free(port)
    if tcp_was_free:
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


def count_attempts(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Record one entry per bind attempt, including attempts that fail at the UDP step.

    Owner: SV-Client · Task: T-107
    """
    real_open = DnsServer._open
    attempts: list[int] = []

    async def counted(self: DnsServer) -> None:
        attempts.append(1)
        await real_open(self)

    monkeypatch.setattr(DnsServer, "_open", counted)
    return attempts


@pytest.mark.parametrize("code", [errno.EADDRINUSE, errno.EACCES])
async def test_f2_3_port_zero_start_retries_when_tcp_cannot_use_the_udp_number(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """With port 0 the OS picks the UDP port and TCP must reuse that number.

    The number can be unusable for TCP: a leftover connection in TIME_WAIT gives "address in use", and Windows
    answers "access denied" (error 10013) for a number it reserved for TCP. Both made starts fail at random. A
    server that was asked for "any port" must simply try another one.
    """
    real_start_server = asyncio.start_server
    calls: list[int] = []

    async def flaky_start_server(*args, **kwargs):
        calls.append(1)
        if len(calls) <= 2:  # the first two numbers are unusable for TCP
            raise OSError(code, "simulated: TCP cannot use this port")
        return await real_start_server(*args, **kwargs)

    monkeypatch.setattr(asyncio, "start_server", flaky_start_server)
    srv = make_server(0)
    await srv.start()
    try:
        # Two injected failures, then real binds: Windows may also refuse a number for TCP for real,
        # and every such refusal costs one more attempt within the overall limit.
        assert 3 <= len(calls) <= DnsServer._PORT_ZERO_TRIES + DnsServer._RANDOM_PORT_TRIES
        assert srv.port != 0 and srv.status() == (True, True)
    finally:
        await srv.aclose()
    assert_udp_port_free(srv.port)  # nothing from the failed attempts was left open


async def test_f2_3_port_zero_start_gives_up_after_bounded_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    """The retry is bounded: a permanently broken TCP stack must fail the start, not loop for ever."""

    async def always_busy(*args, **kwargs):
        raise OSError(errno.EADDRINUSE, "simulated: TCP port busy")

    monkeypatch.setattr(asyncio, "start_server", always_busy)
    attempts = count_attempts(monkeypatch)
    srv = make_server(0)
    with pytest.raises(OSError):
        await srv.start()
    assert len(attempts) == DnsServer._PORT_ZERO_TRIES + DnsServer._RANDOM_PORT_TRIES
    assert srv.status() == (False, False)
    assert srv.port == 0  # a later start() asks for "any port" again


async def test_t107_port_zero_start_steps_out_of_a_reserved_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows hands out ephemeral numbers in sequence, so every OS-picked number can fall in one reserved block.

    Seen on the Windows CI runner: five OS-picked UDP numbers in a row (49833-49837) were all refused for TCP
    with WinError 10013, and the start failed. Random numbers from a wide range below the Windows ephemeral
    range step out of such a block. The fake refuses TCP for the OS-pick attempts by their order, not by port
    range: Linux hands out numbers from 32768, which overlaps the random range.
    """
    real_start_server = asyncio.start_server
    attempts = count_attempts(monkeypatch)

    async def reserved_for_os_picks(*args, **kwargs):
        if len(attempts) <= DnsServer._PORT_ZERO_TRIES:
            raise OSError(errno.EACCES, "simulated: WinError 10013, number reserved for TCP")
        return await real_start_server(*args, **kwargs)

    monkeypatch.setattr(asyncio, "start_server", reserved_for_os_picks)
    srv = make_server(0)
    await srv.start()
    try:
        low, high = DnsServer._RANDOM_PORT_RANGE
        assert len(attempts) > DnsServer._PORT_ZERO_TRIES  # the OS picks were all tried first
        assert low <= srv.port < high
        assert srv.status() == (True, True)
    finally:
        await srv.aclose()
    assert_udp_port_free(srv.port)


async def test_f2_3_fixed_port_start_does_not_retry(busy_tcp_port: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """A caller that asked for a specific port must get that port or an error, never a different port."""
    real_start_server = asyncio.start_server
    calls: list[int] = []

    async def counting(*args, **kwargs):
        calls.append(1)
        return await real_start_server(*args, **kwargs)

    monkeypatch.setattr(asyncio, "start_server", counting)
    with pytest.raises(OSError):
        await make_server(busy_tcp_port).start()
    assert len(calls) <= 1  # at most the one TCP attempt (the UDP bind can fail first); never a second port


class _SpyWriter:
    """Stands in for an asyncio StreamWriter: remembers that it was closed."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


async def test_f2_3_client_accepted_just_before_aclose_is_turned_away() -> None:
    """A connection the kernel accepted right before aclose() reaches the handler only AFTER aclose() finished.

    That late handler must close the connection at once instead of serving it for ever (the listener it came from
    no longer exists). This is the race that made `stop()` tests fail about once in fifty runs.
    """
    srv = make_server()
    await srv.start()
    await srv.aclose()
    writer = _SpyWriter()
    reader = asyncio.StreamReader()  # never receives data: a served connection would wait for ever
    await asyncio.wait_for(srv._on_tcp_client(reader, writer), 1)  # type: ignore[arg-type]
    assert writer.closed
    assert not srv._tasks and not srv._writers
