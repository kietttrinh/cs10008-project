"""Owner: SV-Client — F2.3, F2.6 (T-092): the DNS suite against the REAL DnsGuard pipeline.

`test_dns_suite.py` checks the scoring rules with a fake resolver. This file checks that the
scoring and the guard agree with each other: a deterministic in-memory upstream answers like the
public internet does (NXDOMAIN for every reserved name, a real address for everything else), the
guard listens on a free loopback port, and the suite queries it over real UDP.

* Empty policy: nothing is filtered, so none of the 30 to-block rows may score. This is the case
  that the old suite got wrong (NXDOMAIN counted as blocked, so it reported 25 of 30 with no rules).
* Demo policy: the rules from `--print-sign-args` plus the DoH host list give 30/30, no false
  positive and no unresolvable allow row.
* NT6: an allowlisted name under a blocked parent is forwarded to the upstream, not sinkholed.
* The command itself: `main([...])` run over UDP against the guard returns 0 with the demo policy and 1 with
  an empty one, and prints the matching RESULT line. SafeSearch needs no extra fixture: the guard rewrites
  the four search hosts itself and asks this upstream for the target name, which is not a reserved name and
  therefore gets a real address.

Nothing here binds port 53.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from devkit.dns_suite import (
    STRICT_BLOCK_DENOMINATOR,
    SuiteStats,
    _evaluate_domains,
    _load_rows,
    _make_udp_resolver,
    _sign_args,
    main,
)
from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Ctx
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.domain_matcher import SuffixTrie

HOST = "127.0.0.1"
ROOT = Path(__file__).resolve().parents[4]
TEST_DOMAINS_CSV = ROOT / "data" / "test_domains.csv"
# Names that do not exist on the public internet: reserved test suffixes and the fictional school domain.
RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".lan", ".example.edu.vn")


class InternetLikeUpstream:
    """Answers as the public DNS does: NXDOMAIN for reserved names, a documentation address otherwise."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        name = ctx.qname.rstrip(".").lower()
        self.calls.append(name)
        reply = ctx.req.reply()
        if name.endswith(RESERVED_SUFFIXES):
            reply.header.rcode = RCODE.NXDOMAIN
        elif QTYPE[ctx.req.q.qtype] == "A":
            reply.add_answer(RR(ctx.qname, QTYPE.A, rdata=A("93.184.0.7"), ttl=120))
        elif QTYPE[ctx.req.q.qtype] == "AAAA":
            reply.add_answer(RR(ctx.qname, QTYPE.AAAA, rdata=AAAA("2001:db8::7"), ttl=120))
        return reply


def _free_port() -> int:
    """A port that is free for both TCP and UDP right now (the guard serves both)."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind((HOST, 0))
            port = tcp.getsockname()[1]
        with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((HOST, port))
            return port


def _block_rules(*names: str) -> SuffixTrie:
    rules = SuffixTrie()
    for name in names:
        rules.add(name, {"verdict": "block", "category": "games", "set_by": "parent"})
    return rules


def _guard(tmp_path: Path, upstream: InternetLikeUpstream, **kwargs: object) -> DnsGuard:
    clock = FakeClock()
    ctx = AgentContext(clock=clock, trusted_time=TrustedTime(clock), data_dir=tmp_path)
    return DnsGuard(EventBus(), ctx, upstream=upstream, listen=((HOST, _free_port()),), **kwargs)  # type: ignore[arg-type]


@contextlib.asynccontextmanager
async def _running(guard: DnsGuard) -> AsyncIterator[int]:
    await guard.start()
    try:
        yield guard.endpoints()[0][1]
    finally:
        await guard.stop()


async def _run_suite(port: int) -> SuiteStats:
    """Run the suite's blocking UDP client in a thread so that the guard can answer on this loop."""
    rows = _load_rows(TEST_DOMAINS_CSV)
    resolver = _make_udp_resolver(HOST, port, 5.0)
    return await asyncio.to_thread(_evaluate_domains, rows, resolver)


def _doh_hosts() -> list[str]:
    return [r["domain"].strip() for r in _load_rows(TEST_DOMAINS_CSV) if r["group"].strip() == "doh"]


async def test_t092_integration_empty_policy_scores_nothing(tmp_path: Path) -> None:
    """With no rules the upstream's NXDOMAIN must not be credited to the filter."""
    upstream = InternetLikeUpstream()
    async with _running(_guard(tmp_path, upstream)) as port:
        stats = await _run_suite(port)
    assert stats.strict_ok_blocked == 0
    assert stats.ok_blocked == 0
    assert len(stats.not_blocked) == STRICT_BLOCK_DENOMINATOR
    assert stats.no_answer == 0
    assert {"blocked-1.example", "dns.google"} <= set(upstream.calls), "the upstream, not the guard, answered"


async def test_t092_integration_demo_policy_blocks_all_thirty(tmp_path: Path) -> None:
    """The rules that `--print-sign-args` prints, plus the DoH list, give 30/30 and no data problem."""
    signed, _omitted = _sign_args(_load_rows(TEST_DOMAINS_CSV))
    upstream = InternetLikeUpstream()
    guard = _guard(tmp_path, upstream, rules=_block_rules(*signed), doh_hosts=_doh_hosts())
    async with _running(guard) as port:
        stats = await _run_suite(port)
    assert stats.strict_ok_blocked == STRICT_BLOCK_DENOMINATOR
    assert (stats.doh_blocked, stats.doh_total) == (5, 5)
    assert stats.false_positives == []
    assert stats.unresolvable == [], "an allow row that does not exist upstream cannot show 0/20 education blocked"
    assert stats.no_answer == 0


async def test_t092_integration_subdomain_is_covered_by_the_signed_parent(tmp_path: Path) -> None:
    """`sub.blocked-1.example` is not signed on its own: the parent rule has to catch it."""
    signed, omitted = _sign_args(_load_rows(TEST_DOMAINS_CSV))
    assert "sub.blocked-1.example" not in signed
    assert any(domain == "sub.blocked-1.example" for domain, _why in omitted)
    guard = _guard(tmp_path, InternetLikeUpstream(), rules=_block_rules(*signed), doh_hosts=_doh_hosts())
    async with _running(guard) as port:
        stats = await _run_suite(port)
    assert stats.group_blocked["simulated"] == stats.group_totals["simulated"]


async def test_t092_integration_nt6_name_under_a_blocked_parent_is_forwarded(tmp_path: Path) -> None:
    """NT6 wins over a conflicting parent block: the query reaches the upstream and is not sinkholed."""
    upstream = InternetLikeUpstream()
    guard = _guard(tmp_path, upstream, rules=_block_rules("blocked-1.example"), allowlist=["ok.blocked-1.example"])
    async with _running(guard) as port:
        resolver = _make_udp_resolver(HOST, port, 5.0)
        nt6 = await asyncio.to_thread(resolver, "ok.blocked-1.example", "A")
        blocked = await asyncio.to_thread(resolver, "other.blocked-1.example", "A")
    assert nt6.rcode == "NXDOMAIN", "forwarded: the upstream answered, not the filter"
    assert "ok.blocked-1.example" in upstream.calls
    assert blocked.a == ("0.0.0.0",)
    assert "other.blocked-1.example" not in upstream.calls


async def _run_main(port: int) -> int:
    """Run the real command line against the guard; it blocks on UDP, so it runs in a thread."""
    argv = ["--csv", str(TEST_DOMAINS_CSV), "--server", HOST, "--port", str(port), "--timeout", "5"]
    return await asyncio.to_thread(main, argv)


async def test_t092_integration_main_exits_0_with_the_demo_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The whole command (data check, 120 queries, SafeSearch, RESULT line) passes against the real guard."""
    signed, _omitted = _sign_args(_load_rows(TEST_DOMAINS_CSV))
    guard = _guard(tmp_path, InternetLikeUpstream(), rules=_block_rules(*signed), doh_hosts=_doh_hosts())
    async with _running(guard) as port:
        code = await _run_main(port)
    out = capsys.readouterr().out
    assert code == 0, out
    assert out.splitlines()[-1] == "RESULT: PASS"
    assert out.count("  PASS ") == 4, "all four SafeSearch hosts passed through the guard"


async def test_t092_integration_main_exits_1_like_the_real_no_policy_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The negative baseline of the Windows runbook: the real DoH host list, but the gate is closed.

    With no policy the agent forwards only (`set_enforcing(False)`): no rules, no DoH list, no SafeSearch
    rewrite, whatever list the guard was built with. The suite must fail on this, and it must say why.
    """
    guard = _guard(tmp_path, InternetLikeUpstream(), doh_hosts=_doh_hosts())
    guard.set_enforcing(False)
    async with _running(guard) as port:
        code = await _run_main(port)
    out = capsys.readouterr().out
    assert code == 1
    assert out.splitlines()[-1].startswith("RESULT: FAIL (")
    assert "Not blocked: 30" in out, "the five DoH hosts are not sinkholed either while the gate is closed"
    assert "DoH hosts blocked: 0/5" in out
    assert "FAIL www.google.com" in out, "forwarding only: no SafeSearch CNAME"
