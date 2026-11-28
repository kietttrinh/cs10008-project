"""Owner: SV-Client — F2.3 (DnsGuard as a Module: lifecycle, health, hot rules, T-005).

The guard is wired to a tiny in-memory upstream, so no fake DNS socket is needed.
Every test uses port 0 (the OS picks one) or a port the test just found free, so
nothing here ever binds port 53 and tests never collide with each other.
"""

import asyncio
import contextlib
import errno
import socket
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import dns.asyncquery
import dns.message
import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSQuestion, DNSRecord
from ogk_agent.modules.base import AgentContext, HealthReport
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Ctx, DnsFilter, DnsServer, Next
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.domain_matcher import SuffixTrie

HOST = "127.0.0.1"
ALLOW = ("93.184.0.7", 120)  # (address, ttl) of the in-memory upstream's answer
BLOCK = ("0.0.0.0", 60)  # the sinkhole answer we expect (not a bind address)


# ---------------------------------------------------------------- helpers


def make_ctx(tmp_path: Path) -> AgentContext:
    clock = FakeClock()
    return AgentContext(clock=clock, trusted_time=TrustedTime(clock), data_dir=tmp_path)


class Upstream:
    """In-memory resolver. While `gate` is set, queries wait there (to pause them mid-flight)."""

    def __init__(self) -> None:
        self.gate: asyncio.Event | None = None
        self.entered = asyncio.Event()

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        if self.gate is not None:
            self.entered.set()
            await self.gate.wait()
        r = ctx.req.reply()
        r.add_answer(RR(ctx.qname, QTYPE.A, rdata=A("93.184.0.7"), ttl=120))
        return r


class GateFilter(DnsFilter):
    """Extra filter that pauses every query until `gate` is set."""

    def __init__(self) -> None:
        self.gate = asyncio.Event()
        self.entered = asyncio.Event()

    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord:
        self.entered.set()
        await self.gate.wait()
        return await nxt(ctx)


class RecordFilter(DnsFilter):
    """Extra filter that remembers (qname, verdict reason) of every query that reaches it."""

    def __init__(self) -> None:
        self.seen: list[tuple[str, str]] = []

    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord:
        self.seen.append((ctx.qname, ctx.verdict.reason))
        return await nxt(ctx)


def block_rules(*names: str) -> SuffixTrie:
    rules = SuffixTrie()
    for name in names:
        rules.add(name, {"verdict": "block", "category": "games", "set_by": "parent"})
    return rules


def make_guard(tmp_path: Path, upstream: Upstream | None = None, **kwargs) -> DnsGuard:
    # An explicit free port instead of port 0: with port 0 the OS picks the UDP port first
    # and TCP must then take the same number, which fails when an earlier test connection
    # left that number in TIME_WAIT. free_port() skips such ports.
    kwargs.setdefault("listen", ((HOST, free_port()),))
    return DnsGuard(EventBus(), make_ctx(tmp_path), upstream=upstream or Upstream(), **kwargs)


@contextlib.asynccontextmanager
async def running(guard: DnsGuard) -> AsyncIterator[int]:
    """Start the guard, yield its real port, always stop it."""
    await guard.start()
    try:
        yield guard.endpoints()[0][1]
    finally:
        await guard.stop()


async def ask(port: int, name: str, *, tcp: bool = False) -> dns.message.Message:
    query = dns.message.make_query(name, "A")
    send = dns.asyncquery.tcp if tcp else dns.asyncquery.udp
    return await send(query, HOST, port=port, timeout=5)


def answer_of(msg: dns.message.Message) -> tuple[str, int]:
    """The full answer as (address, ttl); also proves there is exactly one record."""
    assert msg.rcode() == 0
    assert len(msg.answer) == 1 and len(msg.answer[0]) == 1
    return str(msg.answer[0][0].address), msg.answer[0].ttl


async def wait_until(predicate, limit: float = 2.0) -> None:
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


def assert_both_free(port: int) -> None:
    assert_udp_port_free(port)
    assert_tcp_port_free(port)


def udp_port_is_free(port: int) -> bool:
    try:
        assert_udp_port_free(port)
    except OSError:
        return False
    return True


def free_port() -> int:
    """A port that is free for BOTH TCP and UDP right now (a DNS server needs both)."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind((HOST, 0))
            port = tcp.getsockname()[1]
            if udp_port_is_free(port):
                return port


@pytest.fixture
def busy_tcp_port() -> Iterator[int]:
    """A TCP port held by a plain socket, to make the guard's TCP bind fail."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, 0))
    s.listen()
    try:
        yield s.getsockname()[1]
    finally:
        s.close()


def fail_start_for(monkeypatch: pytest.MonkeyPatch, host: str, code: int) -> None:
    """Make DnsServer.start raise OSError(code) for `host` only (simulates a missing IPv6 stack)."""
    original = DnsServer.start

    async def start(self: DnsServer) -> None:
        if self.host == host:
            raise OSError(code, "simulated")
        await original(self)

    monkeypatch.setattr(DnsServer, "start", start)


# ---------------------------------------------------------------- lifecycle


async def test_f2_3_guard_is_a_module_named_dns_guard(tmp_path: Path) -> None:
    assert make_guard(tmp_path).name == "dns_guard"


async def test_f2_3_guard_serves_udp_and_tcp(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    async with running(guard) as port:
        assert port != 0  # the real port, not the requested 0
        assert answer_of(await ask(port, "a.example")) == ALLOW
        assert answer_of(await ask(port, "a.example", tcp=True)) == ALLOW


async def test_f2_3_stop_frees_both_ports_at_once(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    await guard.start()
    port = guard.endpoints()[0][1]
    assert answer_of(await ask(port, "a.example")) == ALLOW
    await guard.stop()
    # Plain sockets without SO_REUSEADDR must be able to take both ports. (No TCP
    # connection was made: a closed TCP connection can leave the port in TIME_WAIT
    # for a while, which is an OS rule and not a leak of ours.)
    assert_both_free(port)


async def test_f2_3_stop_is_idempotent_and_start_is_not_repeatable(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    await guard.stop()  # before start: nothing to do, no error
    await guard.start()
    with pytest.raises(RuntimeError):
        await guard.start()
    await guard.stop()
    await guard.stop()  # twice: still fine


async def test_f2_3_failed_tcp_bind_releases_udp_port(tmp_path: Path, busy_tcp_port: int) -> None:
    guard = make_guard(tmp_path, listen=((HOST, busy_tcp_port),))
    with pytest.raises(OSError):
        await guard.start()
    assert_udp_port_free(busy_tcp_port)  # the UDP socket opened first was rolled back
    assert guard.endpoints() == []
    await guard.stop()  # safe after a failed start


async def test_f2_3_cancelled_start_releases_sockets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def hang(*args, **kwargs):  # stands in for a slow TCP bind
        await asyncio.sleep(3600)

    monkeypatch.setattr(asyncio, "start_server", hang)
    port = free_port()
    guard = make_guard(tmp_path, listen=((HOST, port),))
    task = asyncio.create_task(guard.start())
    await wait_until(lambda: not udp_port_is_free(port))  # UDP is bound, TCP is "slow"
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert_both_free(port)


async def test_f2_3_failure_of_second_server_closes_the_first(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = DnsServer.start
    calls: list[int] = []

    async def start(self: DnsServer) -> None:
        calls.append(self.port)
        if len(calls) == 2:
            raise asyncio.CancelledError  # the second listener is cancelled mid-start
        await original(self)

    monkeypatch.setattr(DnsServer, "start", start)
    first, second = free_port(), free_port()
    guard = make_guard(tmp_path, listen=((HOST, first), (HOST, second)))
    with pytest.raises(asyncio.CancelledError):
        await guard.start()
    assert_both_free(first)  # the guard that had started was torn down again
    assert guard.endpoints() == []


# ---------------------------------------------------------------- health


async def test_f2_3_health_before_start_and_after_stop(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    assert await guard.health() == HealthReport(False, "not_serving", "not_started")
    async with running(guard):
        assert await guard.health() == HealthReport(True, "ok", "")
    assert (await guard.health()).ok is False


async def test_f2_3_health_reports_closed_udp_transport(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    async with running(guard):
        guard._servers[0].udp.close()  # type: ignore[union-attr]
        assert await guard.health() == HealthReport(False, "not_serving", "udp4")


async def test_f2_3_health_reports_closed_tcp_server(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    async with running(guard):
        guard._servers[0].tcp.close()  # type: ignore[union-attr]
        assert await guard.health() == HealthReport(False, "not_serving", "tcp4")


# ---------------------------------------------------------------- IPv6 and loopback


@pytest.mark.parametrize("code", [errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL])
async def test_f2_3_ipv6_really_absent_is_tolerated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    fail_start_for(monkeypatch, "::1", code)
    guard = make_guard(tmp_path, listen=((HOST, free_port()), ("::1", 0)))
    async with running(guard) as port:
        assert len(guard.endpoints()) == 1
        assert answer_of(await ask(port, "a.example")) == ALLOW
        assert await guard.health() == HealthReport(True, "ok", "ipv6_unavailable")


async def test_f2_3_ipv6_port_in_use_fails_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fail_start_for(monkeypatch, "::1", errno.EADDRINUSE)
    port = free_port()
    guard = make_guard(tmp_path, listen=((HOST, port), ("::1", 0)))
    with pytest.raises(OSError) as info:
        await guard.start()
    assert info.value.errno == errno.EADDRINUSE
    assert_both_free(port)  # the IPv4 listener was rolled back
    assert guard.endpoints() == []


async def test_f2_3_ipv4_failure_is_never_tolerated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fail_start_for(monkeypatch, HOST, errno.EAFNOSUPPORT)
    guard = make_guard(tmp_path)
    with pytest.raises(OSError):
        await guard.start()


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.5", "example.test"])
def test_f2_3_guard_rejects_non_loopback_bind(tmp_path: Path, host: str) -> None:
    with pytest.raises(ValueError, match="loopback"):
        make_guard(tmp_path, listen=((host, 53),))


# ---------------------------------------------------------------- hot rules


async def test_f2_3_apply_rules_blocks_next_query_and_clears_cache(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    async with running(guard) as port:
        assert answer_of(await ask(port, "a.example")) == ALLOW
        assert guard._cache.c  # the old answer is cached
        guard.apply_rules(block_rules("a.example"))
        assert guard._cache.c == {}  # cleared by the swap, not by luck
        assert answer_of(await ask(port, "a.example")) == BLOCK
        assert answer_of(await ask(port, "sub.a.example", tcp=True)) == BLOCK  # subdomains too
        guard.apply_rules(SuffixTrie())  # the parent lifts the block again
        assert answer_of(await ask(port, "a.example")) == ALLOW


async def test_f2_3_apply_rules_replaces_the_trie_instead_of_editing_it(tmp_path: Path) -> None:
    old, new = block_rules("a.example"), SuffixTrie()
    guard = make_guard(tmp_path, rules=old)
    guard.apply_rules(new)
    assert guard._policy.rules is new  # one reference swap
    # A query that is still using the old trie must find it whole, not half edited.
    assert old.longest_match("a.example.") is not None


async def test_f2_3_apply_rules_is_atomic_for_inflight_query(tmp_path: Path) -> None:
    up = Upstream()
    guard = make_guard(tmp_path, upstream=up)
    async with running(guard) as port:
        up.gate = asyncio.Event()
        paused = asyncio.create_task(ask(port, "a.example"))
        await asyncio.wait_for(up.entered.wait(), 2)  # it already passed the policy filter
        guard.apply_rules(block_rules("a.example"))
        up.gate.set()
        assert answer_of(await paused) == ALLOW  # one whole OLD verdict, not a mix
        up.gate = None
        assert answer_of(await ask(port, "a.example")) == BLOCK  # the next query sees the new rules


async def test_f2_3_apply_rules_applies_to_query_paused_before_policy(tmp_path: Path) -> None:
    gate = GateFilter()
    guard = make_guard(tmp_path, extra_filters=[gate])
    async with running(guard) as port:
        paused = asyncio.create_task(ask(port, "a.example"))
        await asyncio.wait_for(gate.entered.wait(), 2)  # waiting BEFORE the policy filter
        guard.apply_rules(block_rules("a.example"))
        gate.gate.set()
        assert answer_of(await paused) == BLOCK  # the policy filter reads the rules when it runs


async def test_f2_3_nt6_allowlist_wins_over_block_rule(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, rules=block_rules("ogk.lan"), allowlist=["ogk.lan"])
    async with running(guard) as port:
        assert answer_of(await ask(port, "ogk.lan")) == ALLOW
        guard.apply_rules(block_rules("ogk.lan", "other.example"))
        assert answer_of(await ask(port, "ogk.lan")) == ALLOW  # still exempt after the swap
        assert answer_of(await ask(port, "other.example")) == BLOCK


async def test_f2_3_extra_filters_run_after_validation_and_nt6(tmp_path: Path) -> None:
    seen = RecordFilter()
    guard = make_guard(tmp_path, extra_filters=[seen], allowlist=["ogk.lan"])
    async with running(guard) as port:
        await ask(port, "ogk.lan")
        await ask(port, "a.example")
        # A query with TWO questions is malformed: ValidateFilter must answer FORMERR first.
        bad = DNSRecord.question("a.example")
        bad.add_question(DNSQuestion("b.example"))
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            await loop.sock_sendto(sock, bad.pack(), (HOST, port))
            wire, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), 5)
        assert DNSRecord.parse(wire).header.rcode == RCODE.FORMERR
    assert seen.seen == [("ogk.lan.", "nt6"), ("a.example.", "")]  # NT6 set before; the bad query never arrived


# ---------------------------------------------------------------- shutdown and stress


async def test_f2_3_stop_drains_handler_tasks_with_idle_tcp_client(tmp_path: Path) -> None:
    before = asyncio.all_tasks()
    guard = make_guard(tmp_path)
    await guard.start()
    port = guard.endpoints()[0][1]
    await ask(port, "a.example")
    await ask(port, "a.example", tcp=True)
    rd, wr = await asyncio.open_connection(HOST, port)  # connects and then says nothing
    await wait_until(lambda: bool(guard._servers[0]._writers))
    await asyncio.wait_for(guard.stop(), 5)  # must not wait for the idle client
    assert asyncio.all_tasks() - before == set()  # no handler task left behind
    assert await asyncio.wait_for(rd.read(), 2) == b""  # the idle client was disconnected
    wr.close()
    assert_udp_port_free(port)
    # The server closed the idle connection first, so the OS keeps the TCP port in
    # TIME_WAIT: a plain socket may not bind it yet, but a restarted guard (which
    # sets SO_REUSEADDR, as every server does) must come back on it at once.
    again = make_guard(tmp_path, listen=((HOST, port),))
    async with running(again):
        assert answer_of(await ask(port, "a.example", tcp=True)) == ALLOW


async def test_f2_3_restart_storm_never_hits_address_in_use(tmp_path: Path) -> None:
    port = free_port()
    guard = make_guard(tmp_path, listen=((HOST, port),))
    for _ in range(20):
        await guard.start()
        assert answer_of(await ask(port, "a.example")) == ALLOW
        await guard.stop()


async def test_f2_3_queries_during_rule_flips_get_whole_answers(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    blocking = block_rules("a.example")

    async def flip() -> None:
        for i in range(8):
            await asyncio.sleep(0.005)
            guard.apply_rules(blocking if i % 2 == 0 else SuffixTrie())

    async with running(guard) as port:
        results = await asyncio.gather(flip(), *(ask(port, "a.example") for _ in range(200)))
    answers = {answer_of(msg) for msg in results[1:]}  # type: ignore[arg-type]
    assert answers <= {ALLOW, BLOCK}  # never a half-and-half answer
