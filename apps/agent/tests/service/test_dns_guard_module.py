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
import dns.rdatatype
import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSQuestion, DNSRecord
from ogk_agent.modules.base import AgentContext, HealthReport
from ogk_agent.modules.dns_guard import module as guard_module
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Ctx, DnsFilter, DnsServer, Next, SafeSearchFilter, Verdict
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
        self.calls: list[str] = []

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        self.calls.append(ctx.qname)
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


class NxdomainFilter(DnsFilter):
    """Extra filter that answers NXDOMAIN for every name (a stand-in for an over-eager filter)."""

    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord:
        r = ctx.req.reply()
        r.header.rcode = RCODE.NXDOMAIN
        return r


class ResetVerdictFilter(DnsFilter):
    """Extra filter that wipes the verdict (it would erase the NT6 mark if it were allowed to run)."""

    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord:
        ctx.verdict = Verdict()
        return await nxt(ctx)


def has_cname(msg: dns.message.Message) -> bool:
    return any(rrset.rdtype == dns.rdatatype.CNAME for rrset in msg.answer)


def ipv6_loopback_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
    except OSError:
        return False
    return True


def free_port_v6() -> int:
    """A port that is free for TCP and UDP on ::1 right now."""
    while True:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp:
            tcp.bind(("::1", 0))
            port = tcp.getsockname()[1]
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp:
                    udp.bind(("::1", port))
            except OSError:
                continue
            return port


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


async def test_f2_3_extra_filters_skip_nt6_and_run_after_validation(tmp_path: Path) -> None:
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
    # The NT6 name never reaches an extra filter, and the malformed query never arrived.
    assert seen.seen == [("a.example.", "")]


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


# ---------------------------------------------------------------- review fixes (T-005)


async def test_f2_3_block_rule_beats_safe_search_rewrite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A parent blocks the whole site; its "www." name must be blocked too, not answered
    # with a SafeSearch CNAME before the policy filter ever sees it.
    monkeypatch.setitem(SafeSearchFilter.MAP, "www.video.example.test", "restrict.video.example.test")
    monkeypatch.setitem(SafeSearchFilter.MAP, "www.other.example.test", "restrict.other.example.test")
    monkeypatch.setitem(SafeSearchFilter.MAP, "www.nt6.example.test", "restrict.nt6.example.test")
    guard = make_guard(tmp_path, rules=block_rules("video.example.test"), allowlist=["nt6.example.test"])
    async with running(guard) as port:
        blocked = await ask(port, "www.video.example.test")
        assert answer_of(blocked) == BLOCK and not has_cname(blocked)
        assert has_cname(await ask(port, "www.other.example.test"))  # not blocked: still rewritten
        nt6 = await ask(port, "www.nt6.example.test")
        assert not has_cname(nt6) and answer_of(nt6) == ALLOW  # NT6 names are never rewritten


async def test_f2_3_extra_filter_cannot_block_an_nt6_name(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, extra_filters=[NxdomainFilter()], allowlist=["ogk.lan"])
    async with running(guard) as port:
        assert answer_of(await ask(port, "ogk.lan")) == ALLOW  # the extra filter is skipped
        assert (await ask(port, "a.example")).rcode() == RCODE.NXDOMAIN  # but it still works for others


async def test_f2_3_extra_filter_cannot_erase_the_nt6_mark(tmp_path: Path) -> None:
    guard = make_guard(
        tmp_path, rules=block_rules("ogk.lan"), extra_filters=[ResetVerdictFilter()], allowlist=["ogk.lan"]
    )
    async with running(guard) as port:
        assert answer_of(await ask(port, "ogk.lan")) == ALLOW


async def test_f2_3_late_old_answer_does_not_refill_the_cache_after_apply_rules(tmp_path: Path) -> None:
    calls: list[str] = []
    first_entered, release_first = asyncio.Event(), asyncio.Event()

    async def upstream(ctx: Ctx) -> DNSRecord:
        calls.append(ctx.qname)
        address = f"10.0.0.{len(calls)}"
        if len(calls) == 1:  # only the first query is paused
            first_entered.set()
            await release_first.wait()
        r = ctx.req.reply()
        r.add_answer(RR(ctx.qname, QTYPE.A, rdata=A(address), ttl=120))
        return r

    guard = make_guard(tmp_path, upstream=upstream)  # type: ignore[arg-type]
    async with running(guard) as port:
        old = asyncio.create_task(ask(port, "a.example"))
        await asyncio.wait_for(first_entered.wait(), 2)
        guard.apply_rules(SuffixTrie())  # rules changed while the old query is in flight
        assert answer_of(await ask(port, "a.example"))[0] == "10.0.0.2"  # fills the cache
        release_first.set()
        assert answer_of(await old)[0] == "10.0.0.1"
        cached = DNSRecord.parse(next(iter(guard._cache.c.values()))[1])
        assert str(cached.rr[0].rdata) == "10.0.0.2"  # the late OLD answer did not overwrite it


async def test_f2_3_stop_waits_for_a_start_in_progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = DnsServer.start
    entered, release = asyncio.Event(), asyncio.Event()
    first, second = free_port(), free_port()

    async def start(self: DnsServer) -> None:
        if self.port == second:
            entered.set()
            await release.wait()
        await original(self)

    monkeypatch.setattr(DnsServer, "start", start)
    guard = make_guard(tmp_path, listen=((HOST, first), (HOST, second)))
    starting = asyncio.create_task(guard.start())
    await asyncio.wait_for(entered.wait(), 2)
    stopping = asyncio.create_task(guard.stop())
    await asyncio.sleep(0.05)
    assert not stopping.done()  # stop() must wait, not return while start() is half done
    release.set()
    await starting
    await asyncio.wait_for(stopping, 5)
    assert guard.endpoints() == []
    assert_both_free(first)
    assert_both_free(second)


async def test_f2_3_start_waits_for_a_stop_in_progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = DnsServer.aclose
    entered, release = asyncio.Event(), asyncio.Event()

    async def slow_aclose(self: DnsServer, timeout: float = 3.0) -> None:  # noqa: ASYNC109 - mirrors DnsServer.aclose
        entered.set()
        await release.wait()
        await original(self, timeout)

    port = free_port()
    guard = make_guard(tmp_path, listen=((HOST, port),))
    await guard.start()
    monkeypatch.setattr(DnsServer, "aclose", slow_aclose)
    stopping = asyncio.create_task(guard.stop())
    await asyncio.wait_for(entered.wait(), 2)
    starting = asyncio.create_task(guard.start())
    await asyncio.sleep(0.05)
    assert not starting.done()  # the ports are still held: start() must wait
    release.set()
    await asyncio.wait_for(stopping, 5)
    await asyncio.wait_for(starting, 5)  # same ports, no "address in use"
    assert answer_of(await ask(port, "a.example")) == ALLOW
    monkeypatch.undo()
    await guard.stop()


@pytest.mark.parametrize("delay", [0.0, 0.05])
async def test_f2_3_cancelled_stop_still_closes_every_server(tmp_path: Path, delay: float) -> None:
    if not ipv6_loopback_available():
        pytest.skip("::1 cannot be bound on this machine")
    v4, v6 = free_port(), free_port_v6()
    guard = make_guard(tmp_path, listen=((HOST, v4), ("::1", v6)))
    await guard.start()
    stopping = asyncio.create_task(guard.stop())
    await asyncio.sleep(delay)  # 0: cancel before the closers even started; 0.05: during/after
    stopping.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await stopping
    assert_both_free(v4)
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6:
        s6.bind(("::1", v6))
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u6:
        u6.bind(("::1", v6))
    assert guard.endpoints() == []


async def test_f2_3_stop_reports_a_close_timeout_after_closing_everything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = DnsServer.aclose
    first, second = free_port(), free_port()

    async def aclose(self: DnsServer, timeout: float = 3.0) -> None:  # noqa: ASYNC109 - mirrors DnsServer.aclose
        await original(self, timeout)
        if self.port == first:
            raise TimeoutError("simulated slow close")

    guard = make_guard(tmp_path, listen=((HOST, first), (HOST, second)))
    await guard.start()
    monkeypatch.setattr(DnsServer, "aclose", aclose)
    with pytest.raises(TimeoutError):
        await guard.stop()
    assert_both_free(first)
    assert_both_free(second)  # the failure of one server did not stop the others from closing
    assert guard.endpoints() == []


@pytest.mark.parametrize("listen", [(), (("::1", 0),), (("::1", 0), ("::1", 1))])
def test_f2_3_guard_requires_an_ipv4_loopback_listener(tmp_path: Path, listen: tuple) -> None:
    with pytest.raises(ValueError, match="IPv4"):
        make_guard(tmp_path, listen=listen)


async def test_f2_3_start_fails_when_no_listener_was_started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Defensive check: pretend every address is IPv6 and every start says "no IPv6 here".
    monkeypatch.setattr(guard_module, "_is_ipv6", lambda host: True)
    fail_start_for(monkeypatch, HOST, errno.EAFNOSUPPORT)
    guard = make_guard(tmp_path)
    with pytest.raises(RuntimeError, match="no listener"):
        await guard.start()
    assert guard.endpoints() == []


async def test_f2_3_really_busy_ipv6_port_fails_start_and_frees_ipv4(tmp_path: Path) -> None:
    if not ipv6_loopback_available():
        pytest.skip("::1 cannot be bound on this machine")
    v4 = free_port()
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as holder:
        holder.bind(("::1", 0))
        holder.listen()
        v6 = holder.getsockname()[1]  # a port that is really in use on [::1]
        guard = make_guard(tmp_path, listen=((HOST, v4), ("::1", v6)))
        with pytest.raises(OSError) as info:
            await guard.start()
        assert info.value.errno == errno.EADDRINUSE  # the errno survives asyncio's wrapping
    assert_both_free(v4)  # the IPv4 listener was rolled back
    assert guard.endpoints() == []


# ---------------------------------------------------------------- DoH host names (T-052)

DOH_HOST = "resolver.test"


async def run_query(guard: DnsGuard, name: str, qtype: str = "A") -> list[str]:
    """Send one query through the whole filter chain without a socket; return the answer data."""
    reply = await guard._pipeline.run(DNSRecord.question(name, qtype))
    assert reply.header.rcode == RCODE.NOERROR
    return [str(record.rdata) for record in reply.rr]


async def test_f2_6_doh_hosts_blocked(tmp_path: Path) -> None:
    blocks: list[tuple[str, Verdict]] = []
    guard = make_guard(
        tmp_path, doh_hosts=[DOH_HOST, "other.test"], on_block=lambda name, verdict: blocks.append((name, verdict))
    )
    assert await run_query(guard, DOH_HOST) == [BLOCK[0]]
    assert await run_query(guard, "Mozilla.RESOLVER.test") == [BLOCK[0]]  # sub-domains, any letter case
    assert await run_query(guard, "other.test", "AAAA") == ["::"]
    assert await run_query(guard, "test") == [ALLOW[0]]  # the parent domain is not blocked
    assert await run_query(guard, "notresolver.test") == [ALLOW[0]]  # a label boundary is required
    expected = Verdict(True, "domain_blocked", "OGK")  # NT4: a reason and who set it
    assert blocks == [
        ("resolver.test.", expected),
        ("Mozilla.RESOLVER.test.", expected),
        ("other.test.", expected),
    ]


async def test_f2_6_doh_host_filter_never_touches_an_nt6_name(tmp_path: Path) -> None:
    blocks: list[Verdict] = []
    guard = make_guard(
        tmp_path, doh_hosts=[DOH_HOST], allowlist=[DOH_HOST], on_block=lambda _name, verdict: blocks.append(verdict)
    )
    assert await run_query(guard, DOH_HOST) == [ALLOW[0]]
    assert blocks == []


async def test_f2_6_parent_allow_rule_cannot_reopen_a_doh_host(tmp_path: Path) -> None:
    blocks: list[Verdict] = []
    rules = SuffixTrie()
    rules.add(DOH_HOST, {"verdict": "allow", "category": "tools", "set_by": "parent"})
    guard = make_guard(
        tmp_path, doh_hosts=[DOH_HOST], rules=rules, on_block=lambda _name, verdict: blocks.append(verdict)
    )
    assert await run_query(guard, DOH_HOST) == [BLOCK[0]]
    guard.apply_rules(rules)  # a later policy swap does not remove the filter either
    assert await run_query(guard, DOH_HOST) == [BLOCK[0]]
    # When a parent policy rule ALSO blocks the DoH host, DohHostFilter still runs before
    # PolicyFilter, so the verdict handed to on_block is attributed to "OGK", not "parent".
    guard.apply_rules(block_rules(DOH_HOST))
    assert await run_query(guard, DOH_HOST) == [BLOCK[0]]
    assert [verdict.set_by for verdict in blocks] == ["OGK", "OGK", "OGK"]


async def test_f2_6_forwarder_mode_does_not_block_doh_hosts(tmp_path: Path) -> None:
    """Spec decision 2: without the tray (NT1) the guard only forwards, and gate switches clear the cache."""
    upstream = Upstream()
    blocks: list[Verdict] = []
    guard = make_guard(
        tmp_path, upstream=upstream, doh_hosts=[DOH_HOST], on_block=lambda _name, verdict: blocks.append(verdict)
    )
    # Warm the cache with an ordinary name while the gate is open, then close the gate:
    # the next lookup must hit the upstream again rather than serving the cached answer.
    assert await run_query(guard, "a.example") == [ALLOW[0]]
    assert await run_query(guard, "a.example") == [ALLOW[0]]  # served from cache while open
    assert upstream.calls == ["a.example."]
    # DoH host: blocked while the gate is open, forwarded when the gate closes, blocked again when it reopens.
    assert await run_query(guard, DOH_HOST) == [BLOCK[0]]
    assert len(blocks) == 1
    guard.set_enforcing(False)
    assert await run_query(guard, "a.example") == [ALLOW[0]]
    assert upstream.calls == ["a.example.", "a.example."]  # fresh upstream lookup after closing the gate
    assert await run_query(guard, DOH_HOST) == [ALLOW[0]]
    assert upstream.calls == ["a.example.", "a.example.", "resolver.test."]
    assert len(blocks) == 1
    guard.set_enforcing(True)
    assert await run_query(guard, DOH_HOST) == [BLOCK[0]]  # blocked again when the gate reopens
    assert len(blocks) == 2
    assert upstream.calls == ["a.example.", "a.example.", "resolver.test."]


async def test_f2_6_no_doh_hosts_by_default(tmp_path: Path) -> None:
    assert await run_query(make_guard(tmp_path), DOH_HOST) == [ALLOW[0]]


async def test_f2_6_doh_canary_matches_any_letter_case(tmp_path: Path) -> None:
    """DNS names are case-insensitive: a mixed-case canary query must still get NXDOMAIN."""
    guard = make_guard(tmp_path)
    reply = await guard._pipeline.run(DNSRecord.question("Use-Application-DNS.NET."))
    assert reply.header.rcode == RCODE.NXDOMAIN
