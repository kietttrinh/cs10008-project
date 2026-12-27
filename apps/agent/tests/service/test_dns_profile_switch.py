"""DNS follows the child at the console and never leaks one child's answers to the next.

Owner: SV-Client · Task: T-084
"""

import asyncio
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Ctx
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import ActiveProfileChanged, BudgetsChanged, PolicyActivated
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.policy import DomainRule, Policy, Verdict, safe_default_policy

AN, MINH = "child-an", "child-minh"


class Dns:
    """A guard without sockets, an upstream a test can hold back, and a resolver-cache flush."""

    def __init__(self, flush_failures: int = 0) -> None:
        self.clock = FakeClock()
        self.bus = EventBus()
        self.release = asyncio.Event()
        self.release.set()
        self.waiting = asyncio.Event()
        self.flushes = 0
        self.failures = flush_failures
        self.blocked: list[str] = []
        ctx = AgentContext(self.clock, TrustedTime(self.clock), Path("unused"))
        self.guard = DnsGuard(
            self.bus,
            ctx,
            upstream=self.upstream,
            on_block=lambda name, _verdict: self.blocked.append(name),
            allowlist=["help.test"],
            flush_resolver=self.flush,
            flush_retry_delays=(0.01,),
        )

    async def upstream(self, ctx: Ctx) -> DNSRecord:
        self.waiting.set()
        await self.release.wait()
        reply = ctx.req.reply()
        reply.add_answer(RR(ctx.qname, QTYPE.A, rdata=A("192.0.2.7"), ttl=60))
        return reply

    def flush(self) -> None:
        self.flushes += 1
        if self.failures:
            self.failures -= 1
            raise OSError("flush_failed")

    async def rcode(self, name: str) -> tuple[int, str]:
        reply = await self.guard._pipeline.run(DNSRecord.question(name))
        return reply.header.rcode, str(reply.rr[0].rdata) if reply.rr else ""

    async def activate(self, child_id: str, version: int, *blocked: str) -> None:
        now: datetime = self.clock.wall()
        rules = tuple(DomainRule("web-rule", "games", Verdict.BLOCK, "Parent", name) for name in blocked)
        policy: Policy = replace(safe_default_policy(child_id=child_id, now=now), version=version, domain_rules=rules)
        await self.bus.publish(PolicyActivated(policy))

    async def switch(self, child_id: str | None) -> None:
        await self.bus.publish(ActiveProfileChanged(child_id, True))


async def test_dns_profile_switch_lower_version() -> None:
    dns = Dns()
    await dns.switch(AN)
    await dns.activate(AN, 10, "an.test")
    assert (await dns.rcode("an.test"))[1] != "192.0.2.7"
    await dns.switch(MINH)
    await dns.activate(MINH, 2, "minh.test")
    assert dns.guard.attribution[0] == MINH
    assert (await dns.rcode("an.test"))[1] == "192.0.2.7"
    assert (await dns.rcode("minh.test"))[1] != "192.0.2.7"
    await dns.activate(AN, 11, "an.test")  # a late announcement of An
    await dns.bus.publish(BudgetsChanged(frozenset({"games"}), child_id=AN))
    assert (await dns.rcode("an.test"))[1] == "192.0.2.7"
    assert dns.guard._exhausted == frozenset()


async def test_dns_passthrough_has_no_filters_and_no_events() -> None:
    dns = Dns()
    await dns.switch(AN)
    await dns.activate(AN, 10, "an.test")
    await dns.switch(None)
    dns.blocked.clear()
    assert (await dns.rcode("an.test"))[1] == "192.0.2.7"
    dns.guard.set_enforcing(True)  # an open tray gate alone must not filter the parent
    assert (await dns.rcode("an.test"))[1] == "192.0.2.7"
    assert (await dns.rcode("use-application-dns.net"))[1] == "192.0.2.7"
    assert dns.blocked == []


async def test_dns_stale_reply_discarded_after_switch() -> None:
    dns = Dns()
    await dns.switch(AN)
    await dns.activate(AN, 10)
    dns.release.clear()
    query = asyncio.create_task(dns.rcode("slow.test"))
    await dns.waiting.wait()
    await dns.switch(MINH)
    await dns.activate(MINH, 2)
    dns.release.set()
    assert (await query)[0] == RCODE.SERVFAIL
    assert dns.guard._cache.c == {}


async def test_dns_help_names_are_answered_across_a_switch() -> None:
    dns = Dns()
    await dns.switch(AN)
    dns.release.clear()
    query = asyncio.create_task(dns.rcode("help.test"))
    await dns.waiting.wait()
    await dns.switch(MINH)
    dns.release.set()
    assert (await query)[0] == RCODE.NOERROR


async def test_the_resolver_cache_is_flushed_on_a_switch_and_retried() -> None:
    dns = Dns(flush_failures=2)
    await dns.switch(AN)
    for _ in range(100):
        if dns.flushes >= 3:
            break
        await asyncio.sleep(0.01)
    assert dns.flushes == 3
    await dns.switch(AN)  # the same child: nothing to flush
    await asyncio.sleep(0.05)
    assert dns.flushes == 3
    await dns.guard.stop()
