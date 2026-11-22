"""Owner: SV-Client — F2.3, F2.5, F2.6."""

import asyncio

import dns.asyncquery
import dns.message
import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from ogk_agent.modules.dns_guard.pipeline import (
    AlwaysAllowFilter,
    CacheFilter,
    Ctx,
    DnsServer,
    DohCanaryFilter,
    Pipeline,
    PolicyFilter,
    SafeSearchFilter,
    UdpUpstream,
    ValidateFilter,
    Verdict,
)
from ogk_core.domain.domain_matcher import SuffixTrie


class FakeUpstream:  # fake authoritative server returning 93.184.0.x for every name
    async def start(self, port):
        loop = asyncio.get_running_loop()

        class P(asyncio.DatagramProtocol):
            def connection_made(s, t):
                s.t = t

            def datagram_received(s, data, addr):
                q = DNSRecord.parse(data)
                r = q.reply()
                if QTYPE[q.q.qtype] == "A":
                    r.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("93.184.0.7"), ttl=120))
                s.t.sendto(r.pack(), addr)

        self.t, _ = await loop.create_datagram_endpoint(P, local_addr=("127.0.0.1", port))


@pytest.mark.asyncio
async def test_pipeline_end_to_end():
    up = FakeUpstream()
    await up.start(15353)
    blocks = []
    rules = SuffixTrie()
    rules.add("example-game.test", {"verdict": "block", "category": "games", "set_by": "Mẹ"})
    rules.add("school.example-game.test", {"verdict": "allow", "category": "education", "set_by": "Mẹ"})
    upstream = UdpUpstream([("127.0.0.1", 15353)])
    p = Pipeline(
        [
            ValidateFilter(),
            AlwaysAllowFilter(["ogk.lan", "111.example"]),
            DohCanaryFilter(),
            SafeSearchFilter(upstream),
            PolicyFilter(rules, lambda q, v: blocks.append((q, v))),
            CacheFilter(),
        ],
        upstream,
    )
    srv = DnsServer(p, "127.0.0.1", 15354)
    await srv.start()

    async def ask(name, t="A", tcp=False):
        q = dns.message.make_query(name, t)
        f = dns.asyncquery.tcp if tcp else dns.asyncquery.udp
        return await f(q, "127.0.0.1", port=15354, timeout=2)

    r = await ask("a.b.example-game.test")
    assert r.answer[0][0].address == "0.0.0.0" and r.answer[0].ttl == 60
    assert blocks and blocks[0][1].set_by == "Mẹ"
    r = await ask("school.example-game.test")
    assert r.answer[0][0].address == "93.184.0.7"  # the more specific rule wins
    r = await ask("www.example.com")
    assert r.answer[0][0].address == "93.184.0.7"
    r = await ask("www.example.com", tcp=True)
    assert r.answer[0][0].address == "93.184.0.7"  # TCP 53
    r = await ask("use-application-dns.net")
    assert r.rcode() == 3
    r = await ask("www.google.com")
    assert "forcesafesearch.google.com" in r.to_text()
    r = await ask("x.example-game.test", "AAAA")
    assert r.answer[0][0].address == "::"
    srv.close()
    up.t.close()


@pytest.mark.asyncio
async def test_upstream_timeout_falls_back_to_next_resolver():
    up = FakeUpstream()
    await up.start(15363)
    dead = ("127.0.0.1", 15399)  # nobody listening → packet lost
    upstream = UdpUpstream([dead, ("127.0.0.1", 15363)], timeout=0.1)
    q = DNSRecord.question("www.example.com", "A")
    r = await upstream(Ctx(q, "www.example.com.", "A", Verdict()))
    assert str(r.rr[0].rdata) == "93.184.0.7"
    r2 = await UdpUpstream([dead], timeout=0.05)(Ctx(q, "www.example.com.", "A", Verdict()))
    assert r2.header.rcode == RCODE.SERVFAIL
    up.t.close()
