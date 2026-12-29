"""Owner: SV-Client — F2.3, F2.5, F2.6 (DnsGuard pipeline and DnsServer hardening, T-005).

Socket tests use port 0 so the OS picks a free port and the tests can run independently.
"""

import asyncio
import contextlib
import errno
import logging
import socket
import struct
import time
from collections.abc import Awaitable, Callable, Iterator
from unittest.mock import AsyncMock, Mock

import dns.asyncquery
import dns.message
import pytest
from dnslib import EDNS0, QTYPE, RCODE, RR, TXT, A, DNSHeader, DNSLabel, DNSQuestion, DNSRecord
from ogk_agent.modules.dns_guard.pipeline import (
    AlwaysAllowFilter,
    CacheFilter,
    Ctx,
    DnsServer,
    DohCanaryFilter,
    Pipeline,
    SafeSearchFilter,
    UdpUpstream,
    ValidateFilter,
    Verdict,
)
from ogk_agent.platform.fake.udp_socket import FakeUdpTuner

HOST = "127.0.0.1"


async def _answer(ctx: Ctx) -> DNSRecord:
    return ctx.req.reply()


def make_server(terminal=_answer, filters=None) -> DnsServer:
    return DnsServer(Pipeline(filters or [], terminal), HOST, 0)


async def wait_until(predicate, limit: float = 2.0) -> None:
    deadline = asyncio.get_running_loop().time() + limit
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.01)


def header_only_packet() -> bytes:
    """A DNS packet with a header and ZERO questions (what a port scanner or a broken client may send)."""
    return DNSRecord(DNSHeader(id=0x1234, rd=1)).pack()


async def udp_raw(port: int, payload: bytes) -> bytes | None:
    """Send raw bytes over UDP; return the reply or None when nothing comes back within 0.5 s."""
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        await loop.sock_sendto(s, payload, (HOST, port))
        try:
            data, _ = await asyncio.wait_for(loop.sock_recvfrom(s, 65535), 0.5)
        except TimeoutError:
            return None
        return data


async def tcp_raw(port: int, payload: bytes) -> bytes | None:
    """Send one length-prefixed frame over TCP; return the reply body, or None if the server hung up."""
    rd, wr = await asyncio.open_connection(HOST, port)
    try:
        wr.write(struct.pack("!H", len(payload)) + payload)
        await wr.drain()
        try:
            n = struct.unpack("!H", await asyncio.wait_for(rd.readexactly(2), 2))[0]
        except asyncio.IncompleteReadError:
            return None
        return await rd.readexactly(n)
    finally:
        wr.close()


# ---------------------------------------------------------------- item 1: no question -> FORMERR


@pytest.mark.parametrize("transport", ["udp", "tcp"])
async def test_f2_3_query_without_question_gets_formerr(transport: str) -> None:
    srv = make_server(filters=[ValidateFilter()])
    await srv.start()
    try:
        send = udp_raw if transport == "udp" else tcp_raw
        data = await send(srv.port, header_only_packet())
        assert data is not None, "the server must answer, not stay silent"
        reply = DNSRecord.parse(data)
        assert reply.header.rcode == RCODE.FORMERR
        assert reply.header.id == 0x1234
    finally:
        await srv.aclose()


async def test_f2_3_pipeline_rejects_a_query_without_question_even_without_validate_filter() -> None:
    """dnslib hands out a fake '.' question for an empty packet; the pipeline itself must not trust that."""

    async def must_not_run(ctx: Ctx) -> DNSRecord:
        raise AssertionError("an empty query must never reach the terminal")

    r = await Pipeline([], must_not_run).run(DNSRecord.parse(header_only_packet()))
    assert r.header.rcode == RCODE.FORMERR


# ---------------------------------------------------------------- item 2: failures answer SERVFAIL, never log


async def _boom(ctx: Ctx) -> DNSRecord:
    raise OSError("simulated: network is down")


@pytest.mark.parametrize("transport", ["udp", "tcp"])
async def test_f2_3_pipeline_failure_answers_servfail(transport: str) -> None:
    srv = make_server(terminal=_boom)
    await srv.start()
    try:
        q = dns.message.make_query("a.example", "A")
        f = dns.asyncquery.udp if transport == "udp" else dns.asyncquery.tcp
        r = await f(q, HOST, port=srv.port, timeout=2)
        assert r.rcode() == RCODE.SERVFAIL
    finally:
        await srv.aclose()


async def test_f2_3_tcp_connection_survives_a_failed_query() -> None:
    srv = make_server(terminal=_boom)
    await srv.start()
    try:
        rd, wr = await asyncio.open_connection(HOST, srv.port)
        for _ in range(2):  # the second query proves the connection was kept
            b = DNSRecord.question("a.example").pack()
            wr.write(struct.pack("!H", len(b)) + b)
            n = struct.unpack("!H", await asyncio.wait_for(rd.readexactly(2), 2))[0]
            assert DNSRecord.parse(await rd.readexactly(n)).header.rcode == RCODE.SERVFAIL
        wr.close()
    finally:
        await srv.aclose()


async def test_f2_3_garbage_tcp_frame_closes_quietly(caplog: pytest.LogCaptureFixture) -> None:
    seen: list[dict] = []
    asyncio.get_running_loop().set_exception_handler(lambda loop, ctx: seen.append(ctx))
    srv = make_server()
    await srv.start()
    try:
        with caplog.at_level(logging.DEBUG):
            assert await tcp_raw(srv.port, b"\x01\x02\x03\x04\x05") is None  # connection closed, no reply
            await asyncio.sleep(0.1)  # give asyncio time to report an unhandled handler error
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert not seen, "an unhandled exception reached the event loop"
    finally:
        await srv.aclose()


# ---------------------------------------------------------------- item 3: cache generation


async def test_f2_3_cleared_cache_is_not_refilled_by_an_old_query() -> None:
    cache = CacheFilter()
    gate = asyncio.Event()
    calls: list[int] = []

    async def nxt(ctx: Ctx) -> DNSRecord:
        calls.append(1)
        old = len(calls) == 1
        if old:
            await gate.wait()  # the first query stays in flight
        r = ctx.req.reply()
        r.add_answer(RR(ctx.qname, QTYPE.A, rdata=A("10.0.0.1" if old else "10.0.0.2"), ttl=120))
        return r

    def ctx() -> Ctx:
        return Ctx(DNSRecord.question("a.example"), "a.example.", "A", Verdict())

    old_task = asyncio.create_task(cache.handle(ctx(), nxt))
    await wait_until(lambda: len(calls) == 1)
    cache.clear()  # the parent changed the rules
    await cache.handle(ctx(), nxt)  # a NEW query fills the cache with the new answer
    gate.set()
    await old_task
    cached = DNSRecord.parse(next(iter(cache.c.values()))[1])
    assert str(cached.rr[0].rdata) == "10.0.0.2", "the old in-flight answer overwrote the new one"


# ---------------------------------------------------------------- item 4: SafeSearch never rewrites NT6 names


async def test_f2_3_safesearch_leaves_nt6_names_alone() -> None:
    async def resolve(c: Ctx) -> DNSRecord:
        raise AssertionError("SafeSearch must not resolve a substitute for an NT6 name")

    async def terminal(c: Ctx) -> DNSRecord:
        r = c.req.reply()
        r.add_answer(RR(c.qname, QTYPE.A, rdata=A("93.184.0.7"), ttl=60))
        return r

    p = Pipeline([AlwaysAllowFilter(["www.google.com"]), SafeSearchFilter(resolve)], terminal)
    r = await p.run(DNSRecord.question("www.google.com"))
    assert [QTYPE[x.rtype] for x in r.rr] == ["A"]  # no CNAME


# ---------------------------------------------------------------- item 5: EDNS hygiene and truncation limit


class RecordingUpstream:
    """Fake resolver on an ephemeral UDP port that remembers the OPT sizes it received."""

    def __init__(self) -> None:
        self.opt_sizes: list[int] = []
        self.port = 0

    async def start(self) -> None:
        outer = self

        class P(asyncio.DatagramProtocol):
            def connection_made(self, t) -> None:
                self.t = t

            def datagram_received(self, data, addr) -> None:
                q = DNSRecord.parse(data)
                outer.opt_sizes += [rr.rclass for rr in q.ar if rr.rtype == QTYPE.OPT]
                self.t.sendto(q.reply().pack(), addr)

        self.t, _ = await asyncio.get_running_loop().create_datagram_endpoint(P, local_addr=(HOST, 0))
        self.port = self.t.get_extra_info("sockname")[1]


async def test_f2_3_upstream_gets_exactly_one_opt_of_1232() -> None:
    up = RecordingUpstream()
    await up.start()
    try:
        q = DNSRecord.question("a.example")
        q.add_ar(EDNS0(udp_len=4096))  # the client's own size must never reach the resolver
        await UdpUpstream([(HOST, up.port)])(Ctx(q, "a.example.", "A", Verdict()))
        assert up.opt_sizes == [1232]
        up.opt_sizes.clear()
        await UdpUpstream([(HOST, up.port)])(Ctx(DNSRecord.question("a.example"), "a.example.", "A", Verdict()))
        assert up.opt_sizes == [1232]  # a client without OPT still gets exactly one
    finally:
        up.t.close()


class CapturingUpstream(RecordingUpstream):
    """Fake resolver that keeps every whole query it received (as parsed from the wire)."""

    def __init__(self) -> None:
        super().__init__()
        self.queries: list[DNSRecord] = []

    async def start(self) -> None:
        outer = self

        class P(asyncio.DatagramProtocol):
            def connection_made(self, t) -> None:
                self.t = t

            def datagram_received(self, data, addr) -> None:
                q = DNSRecord.parse(data)
                outer.queries.append(q)
                self.t.sendto(q.reply().pack(), addr)

        self.t, _ = await asyncio.get_running_loop().create_datagram_endpoint(P, local_addr=(HOST, 0))
        self.port = self.t.get_extra_info("sockname")[1]


async def test_t064_udp_upstream_query_is_rebuilt_from_the_question_only() -> None:
    up = CapturingUpstream()
    await up.start()
    try:
        q = DNSRecord.question("a.example")
        q.header.rd = 0
        q.add_auth(RR("evil.example", QTYPE.TXT, rdata=TXT("secret"), ttl=1))
        q.add_ar(RR("extra.example", QTYPE.A, rdata=A("192.0.2.9"), ttl=1))
        q.add_ar(EDNS0(udp_len=4096, flags="do"))
        reply = await UdpUpstream([(HOST, up.port)])(Ctx(q, "a.example.", "A", Verdict()))
    finally:
        up.t.close()
    (wire,) = up.queries
    assert len(wire.questions) == 1 and str(wire.q.qname) == "a.example."
    assert wire.auth == []  # nothing from the client's authority section reaches a resolver
    assert [rr.rtype for rr in wire.ar] == [QTYPE.OPT]  # only our own OPT
    assert wire.ar[0].rclass == 1232
    assert wire.header.rd == 0  # the one header bit that is copied from the client
    assert reply.header.id == q.header.id  # the client still gets its own id back
    assert len(q.auth) == 1 and len(q.ar) == 2  # and its request object was not modified


@pytest.mark.parametrize("tcp_reply", ["wrong_id", "wrong_name", "missing_question", "matching_question"])
async def test_f2_3_upstream_tcp_fallback_matches_question(tcp_reply: str, monkeypatch: pytest.MonkeyPatch) -> None:
    udp_queries: list[DNSRecord] = []

    def udp_reply(query: DNSRecord) -> DNSRecord:
        udp_queries.append(query)
        response = query.reply()
        response.header.tc = int(len(udp_queries) == 1)
        return response

    async def tcp_answer(host: str, port: int, query: DNSRecord, listed: object = None) -> DNSRecord:
        response = query.reply()
        if tcp_reply == "wrong_id":
            response.header.id ^= 1
        elif tcp_reply == "wrong_name":
            response.questions = DNSRecord.question("other.example").questions
        elif tcp_reply == "missing_question":
            response.questions.clear()
        return response

    upstream = UdpUpstream([(HOST, 53)])
    stub_upstream_udp(monkeypatch, udp_reply)
    monkeypatch.setattr(upstream, "_tcp", tcp_answer)
    query = DNSRecord.question(".")  # dnslib also returns "." when the question is missing.
    response = await upstream(Ctx(query, ".", "A", Verdict()))
    assert len(udp_queries) == (1 if tcp_reply == "matching_question" else 2)
    assert response.header.id == query.header.id
    assert response.header.rcode == RCODE.NOERROR
    assert response.questions == query.questions
    assert not response.rr  # An empty answer section is valid.


def stub_upstream_udp(monkeypatch: pytest.MonkeyPatch, reply: Callable[[DNSRecord], DNSRecord]) -> None:
    async def open_endpoint(
        factory: Callable[[], asyncio.DatagramProtocol],
        *,
        remote_addr: tuple[str, int],
    ) -> tuple[asyncio.DatagramTransport, asyncio.DatagramProtocol]:
        protocol = factory()
        transport = Mock(spec=asyncio.DatagramTransport)

        def sendto(payload: bytes) -> None:
            protocol.datagram_received(reply(DNSRecord.parse(payload)).pack(), remote_addr)

        transport.sendto.side_effect = sendto
        return transport, protocol

    monkeypatch.setattr(asyncio.get_running_loop(), "create_datagram_endpoint", open_endpoint)


def _big_answer(ctx: Ctx) -> DNSRecord:
    r = ctx.req.reply()
    for i in range(60):  # about 1 KB on the wire: over 512, under 1232
        r.add_answer(RR(ctx.qname, QTYPE.A, rdata=A(f"10.0.{i}.1"), ttl=60))
    return r


async def _big(ctx: Ctx) -> DNSRecord:
    return _big_answer(ctx)


async def test_f2_3_answer_over_512_is_truncated_for_a_client_without_opt() -> None:
    srv = make_server(terminal=_big)
    await srv.start()
    try:
        q = dns.message.make_query("a.example", "A", use_edns=False)
        r = await dns.asyncquery.udp(q, HOST, port=srv.port, timeout=2)
        assert r.flags & dns.flags.TC
        assert not r.answer
    finally:
        await srv.aclose()


async def _big_servfail(ctx: Ctx) -> DNSRecord:
    r = _big_answer(ctx)
    r.header.rcode = RCODE.SERVFAIL  # a genuine failure that is also too big for the client's UDP size
    return r


async def test_t064_truncated_reply_keeps_the_original_rcode() -> None:
    srv = make_server(terminal=_big_servfail)
    await srv.start()
    try:
        q = dns.message.make_query("a.example", "A", use_edns=False)
        r = await dns.asyncquery.udp(q, HOST, port=srv.port, timeout=2)
        assert r.flags & dns.flags.TC
        assert r.rcode() == dns.rcode.SERVFAIL  # TC is added, the failure is not turned into NOERROR
        assert not r.answer
    finally:
        await srv.aclose()


async def test_f2_3_answer_under_1232_is_whole_for_a_client_with_opt() -> None:
    srv = make_server(terminal=_big)
    await srv.start()
    try:
        q = dns.message.make_query("a.example", "A", use_edns=0, payload=4096)
        r = await dns.asyncquery.udp(q, HOST, port=srv.port, timeout=2)
        assert not r.flags & dns.flags.TC
        assert len(r.answer[0]) == 60
    finally:
        await srv.aclose()


def test_f2_3_udp_limit_follows_the_client_opt_and_never_drops_below_512() -> None:
    plain = DNSRecord.question("a.example")
    assert DnsServer._udp_limit(plain) == 512
    for advertised, expected in [(4096, 1232), (1000, 1000), (100, 512)]:
        q = DNSRecord.question("a.example")
        q.add_ar(EDNS0(udp_len=advertised))
        assert DnsServer._udp_limit(q) == expected


# ---------------------------------------------------------------- item 6: upstream TCP deadline


async def test_f2_3_upstream_tcp_exchange_has_an_overall_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    async def never_answer(rd: asyncio.StreamReader, wr: asyncio.StreamWriter) -> None:
        await rd.read()  # accepts, reads, and stays silent

    fake = await asyncio.start_server(never_answer, HOST, 0)
    port = fake.sockets[0].getsockname()[1]
    monkeypatch.setattr(UdpUpstream, "TCP_TIMEOUT", 0.2)
    try:
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(UdpUpstream([(HOST, port)])._tcp(HOST, port, DNSRecord.question("a.example")), 2.5)
        assert time.monotonic() - start < 1.0  # the class deadline fired, not the 2.5 s safety net
    finally:
        fake.close()


# ---------------------------------------------------------------- item 7: TCP idle timeout and client cap


async def test_f2_3_idle_tcp_client_is_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(DnsServer, "TCP_IDLE_SECONDS", 0.2)
    srv = make_server()
    await srv.start()
    try:
        rd, wr = await asyncio.open_connection(HOST, srv.port)
        start = time.monotonic()
        assert await asyncio.wait_for(rd.read(), 2) == b""  # the server hung up
        assert time.monotonic() - start < 1.5
        await wait_until(lambda: not srv._writers)
        wr.close()
    finally:
        await srv.aclose()


async def test_f2_3_tcp_clients_beyond_the_cap_are_turned_away(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(DnsServer, "MAX_TCP_CLIENTS", 2)
    srv = make_server()
    await srv.start()
    held = []
    try:
        for _ in range(2):
            held.append(await asyncio.open_connection(HOST, srv.port))
        await wait_until(lambda: len(srv._writers) == 2)
        rd3, wr3 = await asyncio.open_connection(HOST, srv.port)
        assert await asyncio.wait_for(rd3.read(), 2) == b""  # closed at once
        wr3.close()
        # The two admitted clients still work.
        rd1, wr1 = held[0]
        b = DNSRecord.question("a.example").pack()
        wr1.write(struct.pack("!H", len(b)) + b)
        n = struct.unpack("!H", await asyncio.wait_for(rd1.readexactly(2), 2))[0]
        assert DNSRecord.parse(await rd1.readexactly(n)).header.rcode == RCODE.NOERROR
    finally:
        for _, w in held:
            w.close()
        await srv.aclose()


async def flood_udp(srv: DnsServer, count: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """Send bursts and wait for each to arrive so the OS receive buffer does not hide a server drop."""
    received = 0
    datagram_received = DnsServer._Udp.datagram_received

    def count_datagram(protocol: DnsServer._Udp, data: bytes, addr: tuple[str, int]) -> None:
        nonlocal received
        datagram_received(protocol, data, addr)
        received += 1

    monkeypatch.setattr(DnsServer._Udp, "datagram_received", count_datagram)
    payload = DNSRecord.question("flood.example").pack()
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.setblocking(False)
        for offset in range(0, count, 8):
            burst = min(8, count - offset)
            for _ in range(burst):
                await loop.sock_sendto(client, payload, (HOST, srv.port))
            await wait_until(lambda expected=offset + burst: received == expected)


async def test_f2_3_udp_protocol_drops_packet_without_creating_a_handler() -> None:
    release = asyncio.Event()

    async def slow_upstream(ctx: Ctx) -> DNSRecord:
        await release.wait()
        return ctx.req.reply()

    srv = make_server(slow_upstream)
    protocol = DnsServer._Udp(srv)
    transport = Mock(spec=asyncio.DatagramTransport)
    transport.is_closing.return_value = False
    protocol.connection_made(transport)
    query = DNSRecord.question("a.example")
    packet = query.pack()
    addr = (HOST, 10053)
    try:
        # Fill every slot before the event loop starts any of the handlers.
        for _ in range(257):
            protocol.datagram_received(packet, addr)
        assert len(srv._tasks) == 256
        task = next(iter(srv._tasks))
        task.cancel()
        await wait_until(lambda: len(srv._tasks) == 255)
        protocol.datagram_received(packet, addr)
        assert len(srv._tasks) == 256
        release.set()
        await wait_until(lambda: not srv._tasks)
        assert transport.sendto.call_count == 256
    finally:
        await srv.aclose()


async def test_f2_3_udp_slots_are_free_after_a_stop_that_leaves_a_stuck_handler() -> None:
    """A handler that ignores cancellation must not occupy a slot of the next run."""
    release = asyncio.Event()
    started = asyncio.Event()

    async def stubborn_upstream(ctx: Ctx) -> DNSRecord:
        started.set()
        while not release.is_set():
            with contextlib.suppress(asyncio.CancelledError):  # refuses to stop, on purpose
                await release.wait()
        return ctx.req.reply()

    srv = make_server(stubborn_upstream)
    protocol = DnsServer._Udp(srv)
    protocol.connection_made(Mock(spec=asyncio.DatagramTransport))
    protocol.datagram_received(DNSRecord.question("a.example").pack(), (HOST, 10053))
    stuck = list(srv._udp_tasks)
    await started.wait()
    try:
        with pytest.raises(TimeoutError):
            await srv.aclose(timeout=0.05)
        assert not srv._udp_tasks
    finally:
        release.set()
        await asyncio.wait(stuck)


@pytest.mark.parametrize("cancel_handlers", [False, True])
async def test_f2_3_udp_handlers_are_capped_and_slots_reopen(
    cancel_handlers: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    cap = 256
    release = asyncio.Event()

    async def slow_upstream(ctx: Ctx) -> DNSRecord:
        await release.wait()
        return ctx.req.reply()

    srv = make_server(slow_upstream)
    await srv.start()
    try:
        _, writer = await asyncio.open_connection(HOST, srv.port)
        try:
            await wait_until(lambda: len(srv._tasks) == 1)
            tcp_tasks = set(srv._tasks)
            await flood_udp(srv, cap + 64, monkeypatch)
            udp_tasks = srv._tasks - tcp_tasks
            # Every admitted UDP task is still waiting, so this is the peak count.
            assert len(udp_tasks) == cap
            if cancel_handlers:
                for task in udp_tasks:
                    task.cancel()
            release.set()
            await wait_until(lambda: srv._tasks == tcp_tasks)
            query = DNSRecord.question("after-flood.example")
            reply = await udp_raw(srv.port, query.pack())
            assert reply is not None
            response = DNSRecord.parse(reply)
            assert response.header.id == query.header.id
            assert response.questions == query.questions
        finally:
            writer.close()
    finally:
        await srv.aclose()


# ---------------------------------------------------------------- a client that vanishes must not stop the listener


async def test_f2_3_udp_listener_survives_clients_that_vanish() -> None:
    """Windows reports "port unreachable" to the sender of the late answer; reading must go on."""
    release = asyncio.Event()

    async def upstream(ctx: Ctx) -> DNSRecord:
        if ctx.qname.startswith("gone"):
            await release.wait()
        return ctx.req.reply()

    srv = make_server(upstream)
    await srv.start()
    try:
        for _ in range(20):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:  # closed before the answer
                client.sendto(DNSRecord.question("gone.example").pack(), (HOST, srv.port))
        await wait_until(lambda: len(srv._udp_tasks) == 20)
        release.set()
        await wait_until(lambda: not srv._udp_tasks)
        await asyncio.sleep(0.2)  # the "unreachable" messages arrive after the answers left
        query = DNSRecord.question("still-here.example")
        reply = await udp_raw(srv.port, query.pack())
        assert reply is not None
        assert DNSRecord.parse(reply).header.id == query.header.id
    finally:
        await srv.aclose()


async def test_f2_3_udp_socket_is_prepared_once_per_start() -> None:
    tuner = FakeUdpTuner()
    srv = DnsServer(Pipeline([], _answer), HOST, 0, udp_tuner=tuner)
    await srv.start()
    try:
        assert srv.udp is not None
        # One call per bind attempt: a port-0 start may retry, and the live socket is the one prepared last.
        assert tuner.filenos[-1] == srv.udp.get_extra_info("socket").fileno()
        assert len(tuner.filenos) <= DnsServer._PORT_ZERO_TRIES + DnsServer._RANDOM_PORT_TRIES
    finally:
        await srv.aclose()


async def test_f2_3_start_fails_cleanly_when_the_udp_socket_cannot_be_prepared() -> None:
    def refuse(fileno: int) -> None:
        raise OSError("udp_option_failed")

    srv = DnsServer(Pipeline([], _answer), HOST, 0, udp_tuner=refuse)
    with pytest.raises(OSError, match="udp_option_failed"):
        await srv.start()
    assert srv.udp is None and srv.tcp is None


# ---------------------------------------------------------------- item 8: start() cannot lose the listening socket


def assert_ports_free(port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.bind((HOST, port))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind((HOST, port))


async def test_f2_3_cancel_while_tcp_starts_serving_releases_both_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    async def slow_start_serving(self) -> None:
        await asyncio.sleep(3600)

    monkeypatch.setattr(asyncio.Server, "start_serving", slow_start_serving)
    srv = make_server()
    task = asyncio.create_task(srv.start())
    await wait_until(lambda: srv.tcp is not None, 2)
    port = srv.port
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert_ports_free(port)


async def test_f2_3_failed_port_zero_start_forgets_the_port(monkeypatch: pytest.MonkeyPatch) -> None:
    async def always_fail(*args, **kwargs):
        raise OSError("simulated: TCP cannot start")

    monkeypatch.setattr(asyncio, "start_server", always_fail)
    srv = make_server()
    with pytest.raises(OSError):
        await srv.start()
    assert srv.port == 0  # a later start asks the OS for any port again


# ---------------------------------------------------------------- item 9: aclose has ONE deadline and never stalls


async def test_f2_3_aclose_reports_handlers_that_ignore_cancellation() -> None:
    release = asyncio.Event()

    async def stubborn(ctx: Ctx) -> DNSRecord:
        while not release.is_set():  # swallows every cancel until released
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.sleep(0.05)
        return ctx.req.reply()

    srv = make_server(terminal=stubborn)
    await srv.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.sendto(DNSRecord.question("a.example").pack(), (HOST, srv.port))
            await wait_until(lambda: len(srv._tasks) == 1)
            with pytest.raises(TimeoutError):
                await srv.aclose(timeout=0.2)
        assert srv.status() == (False, False)  # the object is back in the not-started state
        assert not srv._tasks and not srv._writers
    finally:
        release.set()
        await asyncio.sleep(0.2)


async def test_f2_3_aclose_does_not_wait_for_a_client_that_stopped_reading() -> None:
    answer = _big_answer(Ctx(DNSRecord.question("x.example"), "x.example.", "A", Verdict()))
    answer.rr = answer.rr * 60  # about 60 KB: close to the biggest TCP answer

    async def huge(ctx: Ctx) -> DNSRecord:
        r = ctx.req.reply()
        r.rr = list(answer.rr)
        return r

    srv = make_server(terminal=huge)
    await srv.start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # tiny window: the server's buffer fills up
        sock.connect((HOST, srv.port))
        b = DNSRecord.question("a.example").pack()
        sock.sendall((struct.pack("!H", len(b)) + b) * 300)  # many queries, answers are never read
        await wait_until(lambda: any(w.transport.get_write_buffer_size() > 0 for w in srv._writers), 5)
        start = time.monotonic()
        await asyncio.wait_for(srv.aclose(timeout=3.0), 5)
        assert time.monotonic() - start < 1.5, "aclose waited for a client that never reads"
    finally:
        sock.close()
        await srv.aclose()


# ---------------------------------------------------------------- item 10: handler waits for its connection to close


class _WaitSpyWriter:
    """A StreamWriter stand-in that records close() and wait_closed()."""

    def __init__(self) -> None:
        self.closed = False
        self.waited = False

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        self.waited = True


async def test_f2_3_tcp_handler_waits_for_its_connection_to_close() -> None:
    srv = make_server()
    await srv.start()
    try:
        writer = _WaitSpyWriter()
        reader = asyncio.StreamReader()
        reader.feed_eof()  # the client left at once
        await asyncio.wait_for(srv._on_tcp_client(reader, writer), 1)  # type: ignore[arg-type]
        assert writer.closed and writer.waited
    finally:
        await srv.aclose()


# ---------------------------------------------------------------- item 11: status() checks the socket itself


class _DeadListener:
    """Claims to be serving, but its socket was closed behind the server's back."""

    def __init__(self) -> None:
        self._s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._s.close()  # fileno() is now -1

    def is_serving(self) -> bool:
        return True

    @property
    def sockets(self) -> tuple[socket.socket, ...]:
        return (self._s,)


async def test_f2_3_status_notices_a_listener_whose_socket_is_closed() -> None:
    srv = make_server()
    await srv.start()
    real = srv.tcp
    try:
        assert srv.status() == (True, True)
        srv.tcp = _DeadListener()  # type: ignore[assignment]
        assert srv.status() == (True, False)
    finally:
        srv.tcp = real
        await srv.aclose()


# ---------------------------------------------------------------- item 12: DoH canary is case-insensitive


async def test_f2_3_doh_canary_ignores_letter_case() -> None:
    """Mixed-case queries for the DoH canary must still get NXDOMAIN."""

    async def must_not_run(ctx: Ctx) -> DNSRecord:
        raise AssertionError("a mixed-case DoH canary query must not reach the upstream")

    pipeline = Pipeline([DohCanaryFilter()], must_not_run)
    reply = await pipeline.run(DNSRecord.question("Use-Application-DNS.Net"))
    assert reply.header.rcode == RCODE.NXDOMAIN


# ---------------------------------------------------------------- item 13: upstream failover on broken resolvers


async def _start_udp_responder(
    respond: Callable[[bytes], bytes], port: int = 0
) -> tuple[asyncio.DatagramTransport, int]:
    """Open a real loopback UDP socket on `port` (0 = OS picks) that answers each datagram with `respond(data)`."""

    class _Proto(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            self.transport.sendto(respond(data), addr)

    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(_Proto, local_addr=(HOST, port))
    return transport, transport.get_extra_info("sockname")[1]


async def _start_tcp_and_udp_on_one_port(
    candidates: Callable[[], Iterator[int]],
    tcp_handler: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]],
    respond: Callable[[bytes], bytes],
) -> tuple[asyncio.Server, asyncio.DatagramTransport, int]:
    """Open a TCP listener and a UDP responder on the same loopback number, as one resolver serves both.

    Windows reserves some numbers for one protocol only and answers "access denied" (error 10013)
    for the other, so a number UDP cannot use is replaced by the next candidate (see `port_candidates`).
    """
    last_error: OSError | None = None
    for candidate in candidates():
        try:
            tcp = await asyncio.start_server(tcp_handler, HOST, candidate)
        except OSError as error:
            if error.errno not in (errno.EADDRINUSE, errno.EACCES):
                raise
            last_error = error
            continue
        port = tcp.sockets[0].getsockname()[1]
        try:
            udp, _ = await _start_udp_responder(respond, port)
        except BaseException as error:  # also a cancellation: the listener must not be left open
            tcp.close()
            await tcp.wait_closed()
            if not (isinstance(error, OSError) and error.errno in (errno.EADDRINUSE, errno.EACCES)):
                raise
            last_error = error
            continue
        return tcp, udp, port
    pytest.fail(f"no port number that both TCP and UDP can use (last error: {last_error})")


def _ok_udp_reply(data: bytes) -> bytes:
    """Build a valid A-record reply so tests can verify the backup resolver answered."""
    q = DNSRecord.parse(data)
    r = q.reply()
    r.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("93.184.0.7"), ttl=60))
    return r.pack()


def _truncated_udp_reply(data: bytes) -> bytes:
    """Return a reply with TC=1 so UdpUpstream falls back to TCP."""
    r = DNSRecord.parse(data).reply()
    r.header.tc = 1
    return r.pack()


async def _cut_short_tcp_handler(rd: asyncio.StreamReader, wr: asyncio.StreamWriter) -> None:
    """Read the query, advertise 100 bytes, send only 3, and hang up."""
    try:
        n = struct.unpack("!H", await rd.readexactly(2))[0]
        await rd.readexactly(n)
        wr.write(b"\x00\x64abc")
        await wr.drain()
    finally:
        wr.close()
        with contextlib.suppress(Exception):
            await wr.wait_closed()


async def test_f2_3_upstream_fails_over_after_malformed_udp_reply() -> None:
    """A malformed packet from the first resolver must fail over to the second resolver."""
    bad, bad_port = await _start_udp_responder(lambda _data: b"\x01\x02\x03")
    good, good_port = await _start_udp_responder(_ok_udp_reply)
    try:
        q = DNSRecord.question("a.example")
        upstream = UdpUpstream([(HOST, bad_port), (HOST, good_port)], timeout=0.2)
        reply = await upstream(Ctx(q, "a.example.", "A", Verdict()))
        assert reply.header.rcode == RCODE.NOERROR
        assert reply.header.id == q.header.id
        assert str(reply.rr[0].rdata) == "93.184.0.7"
    finally:
        bad.close()
        good.close()


async def test_f2_3_upstream_fails_over_when_tcp_fallback_is_refused() -> None:
    """A TC=1 reply whose TCP port is closed must fail over to the second resolver."""
    bad, bad_port = await _start_udp_responder(_truncated_udp_reply)
    good, good_port = await _start_udp_responder(_ok_udp_reply)
    try:
        q = DNSRecord.question("a.example")
        upstream = UdpUpstream([(HOST, bad_port), (HOST, good_port)], timeout=0.2)
        reply = await upstream(Ctx(q, "a.example.", "A", Verdict()))
        assert reply.header.rcode == RCODE.NOERROR
        assert reply.header.id == q.header.id
        assert str(reply.rr[0].rdata) == "93.184.0.7"
    finally:
        bad.close()
        good.close()


async def test_f2_3_upstream_fails_over_when_tcp_reply_is_cut_short(
    port_candidates_factory: Callable[[], Iterator[int]],
) -> None:
    """A truncated TCP fallback reply (EOF mid-frame) must fail over to the second resolver."""
    bad_tcp, bad_udp, bad_port = await _start_tcp_and_udp_on_one_port(
        port_candidates_factory, _cut_short_tcp_handler, _truncated_udp_reply
    )
    good, good_port = await _start_udp_responder(_ok_udp_reply)
    try:
        q = DNSRecord.question("a.example")
        upstream = UdpUpstream([(HOST, bad_port), (HOST, good_port)], timeout=0.2)
        reply = await upstream(Ctx(q, "a.example.", "A", Verdict()))
        assert reply.header.rcode == RCODE.NOERROR
        assert reply.header.id == q.header.id
        assert str(reply.rr[0].rdata) == "93.184.0.7"
    finally:
        bad_udp.close()
        good.close()
        bad_tcp.close()
        await bad_tcp.wait_closed()


async def test_f2_3_upstream_returns_servfail_when_all_resolvers_are_broken() -> None:
    """When every configured resolver fails, UdpUpstream answers SERVFAIL."""
    bad1, bad1_port = await _start_udp_responder(lambda _data: b"\x01\x02\x03")
    bad2, bad2_port = await _start_udp_responder(_truncated_udp_reply)
    try:
        q = DNSRecord.question("a.example")
        upstream = UdpUpstream([(HOST, bad1_port), (HOST, bad2_port)], timeout=0.2)
        reply = await upstream(Ctx(q, "a.example.", "A", Verdict()))
        assert reply.header.rcode == RCODE.SERVFAIL
        assert reply.header.id == q.header.id
    finally:
        bad1.close()
        bad2.close()


# ---------------------------------------------------------------- item 14: slow TCP reader must not hold a slot


async def test_f2_3_slow_tcp_reader_is_dropped_and_frees_slot(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A TCP client that never reads must be aborted after TCP_IDLE_SECONDS so its slot is freed."""
    monkeypatch.setattr(DnsServer, "TCP_IDLE_SECONDS", 0.2)
    answer = _big_answer(Ctx(DNSRecord.question("x.example"), "x.example.", "A", Verdict()))
    answer.rr = answer.rr * 60  # about 60 KB per answer so the write buffer fills quickly

    async def huge(ctx: Ctx) -> DNSRecord:
        r = ctx.req.reply()
        r.rr = list(answer.rr)
        return r

    loop = asyncio.get_running_loop()
    seen: list[dict] = []
    prev_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    srv = make_server(terminal=huge)
    await srv.start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with caplog.at_level(logging.DEBUG):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # tiny receive window stalls drain()
            sock.connect((HOST, srv.port))
            b = DNSRecord.question("a.example").pack()
            sock.sendall((struct.pack("!H", len(b)) + b) * 300)
            await wait_until(lambda: any(w.transport.get_write_buffer_size() > 0 for w in srv._writers), 5)
            stalled = [w.transport for w in srv._writers]
            await wait_until(lambda: not srv._writers, 3)
            await wait_until(lambda: all(is_socket_closed(t) for t in stalled), 2)
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert not seen, "an unhandled exception reached the event loop"
    finally:
        loop.set_exception_handler(prev_handler)
        sock.close()
        await srv.aclose()


def is_socket_closed(transport: asyncio.BaseTransport) -> bool:
    return transport.get_extra_info("socket").fileno() == -1


async def test_f2_3_unread_output_below_the_write_mark_does_not_leave_a_socket_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`drain()` returns at once while little is queued; closing then waits for a reader that never reads."""

    async def returns_at_once(writer: asyncio.StreamWriter) -> None:
        return None

    monkeypatch.setattr(asyncio.StreamWriter, "drain", returns_at_once)
    monkeypatch.setattr(DnsServer, "TCP_IDLE_SECONDS", 0.2)
    monkeypatch.setattr(DnsServer, "_CLOSE_WAIT", 0.2)

    async def large(ctx: Ctx) -> DNSRecord:
        r = ctx.req.reply()
        r.rr = list(_big_answer(ctx).rr) * 60
        return r

    srv = make_server(terminal=large)
    await srv.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            client.connect((HOST, srv.port))
            frame = DNSRecord.question("a.example").pack()
            client.sendall((struct.pack("!H", len(frame)) + frame) * 100)
            await wait_until(lambda: any(w.transport.get_write_buffer_size() > 0 for w in srv._writers), 5)
            stalled = [w.transport for w in srv._writers]
            await wait_until(lambda: not srv._writers, 3)
            await wait_until(lambda: all(is_socket_closed(t) for t in stalled), 2)
    finally:
        await srv.aclose()


async def test_f2_3_sync_close_drops_accepted_tcp_clients() -> None:
    """A client connected before close() must not keep getting answers from a stopped server."""
    srv = make_server()
    await srv.start()
    try:
        reader, writer = await asyncio.open_connection(HOST, srv.port)
        try:
            await wait_until(lambda: len(srv._writers) == 1)
            srv.close()
            async with asyncio.timeout(2):
                with contextlib.suppress(ConnectionError):
                    assert await reader.read(100) == b""
        finally:
            writer.close()
    finally:
        await srv.aclose()


async def test_f2_3_upstream_fails_over_when_a_record_cannot_be_decoded() -> None:
    """The parser raises UnicodeDecodeError, not DNSError, for a CAA record with invalid text."""

    def unreadable(data: bytes) -> bytes:
        head = DNSRecord.question("a.example")
        head.header.id, head.header.qr = DNSRecord.parse(data).header.id, 1
        body = bytearray(head.pack())
        body[6:8] = struct.pack("!H", 1)  # announce one answer
        rdata = b"\x00\x05issue\xff\xfe"
        return bytes(body) + b"\xc0\x0c" + struct.pack("!HHIH", 257, 1, 60, len(rdata)) + rdata

    bad, bad_port = await _start_udp_responder(unreadable)
    good, good_port = await _start_udp_responder(_ok_udp_reply)
    try:
        q = DNSRecord.question("a.example")
        upstream = UdpUpstream([(HOST, bad_port), (HOST, good_port)], timeout=0.2)
        reply = await upstream(Ctx(q, "a.example.", "A", Verdict()))
        assert reply.header.rcode == RCODE.NOERROR
        assert str(reply.rr[0].rdata) == "93.184.0.7"
    finally:
        bad.close()
        good.close()


# ---------------------------------------------------------------- item 15: sync close and late UDP answers


async def test_f2_3_sync_close_marks_server_not_running() -> None:
    """Synchronous close() must clear _running so late TCP clients are turned away."""
    srv = make_server()
    await srv.start()
    try:
        assert srv._running is True
        srv.close()
        assert srv._running is False
    finally:
        await srv.aclose()


async def test_f2_3_udp_handler_skips_send_when_transport_is_closing() -> None:
    """A UDP handler that finishes after the transport started closing must not call sendto()."""
    release = asyncio.Event()
    started = asyncio.Event()

    async def slow_upstream(ctx: Ctx) -> DNSRecord:
        started.set()
        await release.wait()
        return ctx.req.reply()

    srv = make_server(slow_upstream)
    transport = Mock(spec=asyncio.DatagramTransport)
    transport.is_closing.return_value = False
    task = asyncio.create_task(srv._handle_udp(transport, DNSRecord.question("a.example").pack(), (HOST, 10053)))
    await started.wait()
    transport.is_closing.return_value = True  # the listener closed while the query was in flight
    release.set()
    await task
    transport.sendto.assert_not_called()


# ---------------------------------------------------------------- T-064: NT6 and the cache use wire labels, not text


def _dotted_label_query(qclass: int = 1) -> DNSRecord:
    """A query whose FIRST wire label is the 12 bytes `evil.nt6host` (a dot inside one label), then `example`.

    dnslib prints that dot like a separator, so as text it looks like the two labels `evil` + `nt6host`.
    """

    return DNSRecord(q=DNSQuestion(DNSLabel([b"evil.nt6host", b"example"]), QTYPE.A, qclass))


async def _reason_seen_by_terminal(allowlist: list[str], req: DNSRecord) -> str:
    seen: list[str] = []

    async def terminal(c: Ctx) -> DNSRecord:
        seen.append(c.verdict.reason)
        return c.req.reply()

    await Pipeline([AlwaysAllowFilter(allowlist)], terminal).run(req)
    return seen[0]


def test_t064_ctx_labels_come_from_the_wire_name_in_lower_case() -> None:
    ctx = Ctx(DNSRecord.question("WWW.Example.COM"), "WWW.Example.COM.", "A", Verdict())
    assert ctx.labels == (b"www", b"example", b"com")
    assert _dotted_label_query().q.qname.label == (b"evil.nt6host", b"example")
    assert Ctx(_dotted_label_query(), "x.", "A", Verdict()).labels == (b"evil.nt6host", b"example")


async def test_t064_a_dot_inside_one_wire_label_is_not_an_nt6_name() -> None:
    req = _dotted_label_query()
    assert str(req.q.qname).startswith("evil.nt6host.")  # the text looks like a sub-domain of nt6host.example
    assert await _reason_seen_by_terminal(["nt6host.example"], req) == ""


@pytest.mark.parametrize("name", ["nt6host.example", "api.nt6host.example", "A.B.NT6Host.Example."])
async def test_t064_real_nt6_names_still_match_exactly_and_as_subdomains(name: str) -> None:
    assert await _reason_seen_by_terminal(["nt6host.example"], DNSRecord.question(name)) == "nt6"


@pytest.mark.parametrize("name", ["xnt6host.example", "nt6host.example.test", "example", "host.example"])
async def test_t064_names_that_only_look_similar_are_not_nt6(name: str) -> None:
    assert await _reason_seen_by_terminal(["nt6host.example"], DNSRecord.question(name)) == ""


async def test_t064_allowlist_entry_spelling_is_normalised_and_broken_entries_are_ignored() -> None:
    allow = ["NT6Host.Example.", "", ".", "a..b"]
    assert await _reason_seen_by_terminal(allow, DNSRecord.question("api.nt6host.example")) == "nt6"
    assert await _reason_seen_by_terminal(allow, DNSRecord.question("anything.example")) == ""


async def test_t064_a_dollar_label_in_an_allowlist_entry_does_not_exempt_its_whole_parent() -> None:
    # "$" must be an ordinary label, not an internal marker: "$.example" names ONE host, not all of *.example.
    assert await _reason_seen_by_terminal(["$.example"], DNSRecord.question("other.example")) == ""
    assert await _reason_seen_by_terminal(["$.example"], DNSRecord.question("$.example")) == "nt6"


async def test_t064_same_name_with_another_qclass_does_not_hit_the_cache() -> None:

    calls: list[int] = []

    async def nxt(c: Ctx) -> DNSRecord:
        calls.append(c.req.q.qclass)
        r = c.req.reply()
        r.add_answer(RR(c.qname, QTYPE.A, rdata=A("10.0.0.1"), ttl=120))
        return r

    cache = CacheFilter()

    def ctx(qclass: int) -> Ctx:
        req = DNSRecord(q=DNSQuestion("a.example", QTYPE.A, qclass))
        return Ctx(req, "a.example.", "A", Verdict())

    await cache.handle(ctx(1), nxt)
    await cache.handle(ctx(1), nxt)
    assert calls == [1]  # same class: served from the cache
    await cache.handle(ctx(3), nxt)
    assert calls == [1, 3]  # CHAOS class is another question: the upstream is asked again


async def test_t064_cache_does_not_share_an_entry_between_different_wire_names_with_the_same_text() -> None:
    calls: list[tuple[bytes, ...]] = []

    async def nxt(c: Ctx) -> DNSRecord:
        calls.append(c.labels)
        return c.req.reply()

    cache = CacheFilter()
    for req in (DNSRecord.question("evil.nt6host.example"), _dotted_label_query()):
        await cache.handle(Ctx(req, str(req.q.qname), "A", Verdict()), nxt)
    assert len(calls) == 2


# ---------------------------------------------------------------- T-064 round 4: exact-only hosts (the OGK server)


async def _reason_seen_by_terminal_with(allow: AlwaysAllowFilter, name: str) -> str:
    seen: list[str] = []

    async def terminal(c: Ctx) -> DNSRecord:
        seen.append(c.verdict.reason)
        return c.req.reply()

    await Pipeline([allow], terminal).run(DNSRecord.question(name))
    return seen[0]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("ogk.school.example", "nt6"),  # the exact host
        ("OGK.School.Example.", "nt6"),  # same name, other spelling
        ("x.ogk.school.example", ""),  # a sub-domain of the host is NOT the host
        ("games.school.example", ""),  # a sibling is not the host
        ("school.example", ""),  # a parent is not the host
    ],
)
async def test_t064_an_exact_host_matches_only_that_exact_name(name: str, expected: str) -> None:
    reason = await _reason_seen_by_terminal_with(AlwaysAllowFilter([], exact_hosts=["ogk.school.example"]), name)
    assert reason == expected


async def test_t064_file_entries_keep_their_suffix_rule_next_to_exact_hosts() -> None:
    allow = AlwaysAllowFilter(["help.test"], exact_hosts=["ogk.school.example"])
    assert await _reason_seen_by_terminal_with(allow, "api.help.test") == "nt6"
    assert await _reason_seen_by_terminal_with(allow, "ogk.school.example") == "nt6"
    assert await _reason_seen_by_terminal_with(allow, "x.ogk.school.example") == ""


# ---------------------------------------------------------------- T-064 round 4: recheck across awaits and replies


def _stub_udp_endpoint(
    monkeypatch: pytest.MonkeyPatch,
    *,
    on_open: Callable[[], None] | None = None,
    on_send: Callable[[], None] | None = None,
    answer: Callable[[DNSRecord], DNSRecord] | None = None,
) -> Mock:
    """Replace the UDP socket opening. `on_open` runs during the open (an await), `on_send` when a datagram leaves."""
    transport = Mock(spec=asyncio.DatagramTransport)

    async def open_endpoint(
        factory: Callable[[], asyncio.DatagramProtocol], *, remote_addr: tuple[str, int]
    ) -> tuple[asyncio.DatagramTransport, asyncio.DatagramProtocol]:
        protocol = factory()
        if on_open is not None:
            on_open()

        def sendto(payload: bytes) -> None:
            if on_send is not None:
                on_send()
            if answer is not None:
                protocol.datagram_received(answer(DNSRecord.parse(payload)).pack(), remote_addr)

        transport.sendto.side_effect = sendto
        return transport, protocol

    monkeypatch.setattr(asyncio.get_running_loop(), "create_datagram_endpoint", open_endpoint)
    return transport


def _ctx_for(name: str = "a.example") -> Ctx:
    return Ctx(DNSRecord.question(name), name + ".", "A", Verdict())


async def test_t064_udp_address_removed_while_the_socket_opens_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    listed = {"yes": True}
    transport = _stub_udp_endpoint(monkeypatch, on_open=lambda: listed.update(yes=False))
    reply = await UdpUpstream([]).query_server(HOST, 53, _ctx_for(), lambda _a: listed["yes"])
    assert reply is None
    transport.sendto.assert_not_called()  # the check ran again right before sendto
    transport.close.assert_called()  # and the socket was still closed


async def test_t064_udp_reply_from_an_address_that_left_the_list_is_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    listed = {"yes": True}
    _stub_udp_endpoint(monkeypatch, on_send=lambda: listed.update(yes=False), answer=lambda q: q.reply())
    reply = await UdpUpstream([], timeout=0.05).query_server(HOST, 53, _ctx_for(), lambda _a: listed["yes"])
    assert reply is None  # a good reply, but from a resolver that is no longer an upstream


def _stub_tcp(monkeypatch: pytest.MonkeyPatch, *, on_connect: Callable[[], None], on_drain: Callable[[], None]) -> Mock:
    writer = Mock()
    writer.wait_closed = AsyncMock()

    async def drain() -> None:
        on_drain()

    writer.drain = drain

    async def open_connection(host: str, port: int) -> tuple[asyncio.StreamReader, Mock]:
        on_connect()
        reader = asyncio.StreamReader()

        def write(framed: bytes) -> None:  # answer the query that was really written, with the same ID
            wire = DNSRecord.parse(framed[2:]).reply().pack()
            reader.feed_data(struct.pack("!H", len(wire)) + wire)

        writer.write.side_effect = write
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", open_connection)
    return writer


def _truncated_udp(monkeypatch: pytest.MonkeyPatch) -> None:
    def truncated(query: DNSRecord) -> DNSRecord:
        response = query.reply()
        response.header.tc = 1
        return response

    _stub_udp_endpoint(monkeypatch, answer=truncated)


async def test_t064_tcp_address_removed_while_connecting_writes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    listed = {"yes": True}
    _truncated_udp(monkeypatch)
    writer = _stub_tcp(monkeypatch, on_connect=lambda: listed.update(yes=False), on_drain=lambda: None)
    reply = await UdpUpstream([], timeout=0.05).query_server(HOST, 53, _ctx_for(), lambda _a: listed["yes"])
    assert reply is None
    writer.write.assert_not_called()  # the check ran again right before write
    writer.close.assert_called()


async def test_t064_tcp_reply_from_an_address_that_left_the_list_is_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    listed = {"yes": True}
    _truncated_udp(monkeypatch)
    _stub_tcp(monkeypatch, on_connect=lambda: None, on_drain=lambda: listed.update(yes=False))
    reply = await UdpUpstream([], timeout=0.05).query_server(HOST, 53, _ctx_for(), lambda _a: listed["yes"])
    assert reply is None


# ---------------------------------------------------------------- T-064 round 4: clear-text reply validation


def _mutate_qtype(r: DNSRecord) -> None:
    asked = r.questions[0]  # `reply()` shares the question object with the query: replace it, never edit it
    r.questions[0] = DNSQuestion(asked.qname, QTYPE.AAAA, asked.qclass)


def _mutate_qclass(r: DNSRecord) -> None:
    asked = r.questions[0]
    r.questions[0] = DNSQuestion(asked.qname, asked.qtype, 3)


def _mutate_qr(r: DNSRecord) -> None:
    r.header.qr = 0


def _mutate_two_questions(r: DNSRecord) -> None:
    r.add_question(DNSQuestion("b.example", QTYPE.A))


def _mutate_upper_case(r: DNSRecord) -> None:
    asked = r.questions[0]
    r.questions[0] = DNSQuestion(DNSLabel("A.EXAMPLE."), asked.qtype, asked.qclass)


@pytest.mark.parametrize(
    ("mutate", "accepted"),
    [
        (_mutate_qtype, False),
        (_mutate_qclass, False),
        (_mutate_qr, False),
        (_mutate_two_questions, False),
        (_mutate_upper_case, True),  # a resolver may change the case of the name: still the same question
    ],
)
async def test_t064_udp_reply_must_be_a_response_to_exactly_the_question_sent(
    monkeypatch: pytest.MonkeyPatch, mutate: Callable[[DNSRecord], None], accepted: bool
) -> None:
    def answer(query: DNSRecord) -> DNSRecord:
        response = query.reply()
        mutate(response)
        return response

    _stub_udp_endpoint(monkeypatch, answer=answer)
    reply = await UdpUpstream([], timeout=0.05).query_server(HOST, 53, _ctx_for(), None)
    assert (reply is not None) is accepted


@pytest.mark.parametrize("mutate", [_mutate_qtype, _mutate_qclass, _mutate_qr, _mutate_two_questions])
async def test_t064_tcp_reply_must_be_a_response_to_exactly_the_question_sent(
    monkeypatch: pytest.MonkeyPatch, mutate: Callable[[DNSRecord], None]
) -> None:
    _truncated_udp(monkeypatch)

    async def tcp_answer(self: UdpUpstream, host: str, port: int, query: DNSRecord, listed: object = None) -> DNSRecord:
        response = query.reply()
        mutate(response)
        return response

    monkeypatch.setattr(UdpUpstream, "_tcp", tcp_answer)
    assert await UdpUpstream([], timeout=0.05).query_server(HOST, 53, _ctx_for(), None) is None


# ---------------------------------------------------------------- T-064 round 4: the CD bit survives


async def test_t064_udp_upstream_query_keeps_the_clients_cd_and_rd_bits() -> None:
    up = CapturingUpstream()
    await up.start()
    try:
        for cd, rd in ((1, 1), (0, 1), (1, 0), (0, 0)):
            q = DNSRecord.question("a.example")
            q.header.cd, q.header.rd = cd, rd
            await UdpUpstream([(HOST, up.port)])(Ctx(q, "a.example.", "A", Verdict()))
    finally:
        up.t.close()
    assert [(w.header.cd, w.header.rd) for w in up.queries] == [(1, 1), (0, 1), (1, 0), (0, 0)]


async def test_t064_cache_does_not_share_an_entry_between_checking_disabled_and_normal_queries() -> None:
    calls: list[int] = []

    async def nxt(c: Ctx) -> DNSRecord:
        calls.append(c.req.header.cd)
        return c.req.reply()

    cache = CacheFilter()

    def ctx(cd: int) -> Ctx:
        req = DNSRecord.question("a.example")
        req.header.cd = cd
        return Ctx(req, "a.example.", "A", Verdict())

    await cache.handle(ctx(0), nxt)
    await cache.handle(ctx(0), nxt)
    assert calls == [0]  # same needs: served from the cache
    await cache.handle(ctx(1), nxt)
    assert calls == [0, 1]  # a client that turned validation off must not get (or fill) the validated answer


async def test_f2_3_a_proxy_that_puts_the_opt_record_among_the_answers_is_asked_again_without_it() -> None:
    """T-116: VMware's NAT proxy inserts the OPT before the answers but still counts only the answers."""
    queries: list[DNSRecord] = []

    class Proxy(asyncio.DatagramProtocol):
        def connection_made(self, transport) -> None:
            self.transport = transport

        def datagram_received(self, data, addr) -> None:
            query = DNSRecord.parse(data)
            queries.append(query)
            head = DNSRecord(DNSHeader(id=query.header.id, qr=1), q=query.q).pack()
            opt = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x05\x00\x00" * len(query.ar)
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04" + bytes([192, 0, 2, 7])
            self.transport.sendto(head[:6] + b"\x00\x01" + head[8:] + opt + answer, addr)

    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Proxy, local_addr=(HOST, 0))
    try:
        port = transport.get_extra_info("sockname")[1]
        asked = DNSRecord.question("a.example")
        reply = await UdpUpstream([(HOST, port)])(Ctx(asked, "a.example.", "A", Verdict()))
    finally:
        transport.close()
    assert [str(rr.rdata) for rr in reply.rr] == ["192.0.2.7"]
    assert reply.header.id == asked.header.id
    assert [len(query.ar) for query in queries] == [1, 0]
    assert queries[0].header.id != queries[1].header.id
