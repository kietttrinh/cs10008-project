"""Reference DnsGuard: DNS-filtering forwarder on UDP+TCP, Chain of Responsibility pipeline."""
from __future__ import annotations
import asyncio, secrets, struct, time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Awaitable, Callable
from dnslib import DNSRecord, RR, QTYPE, RCODE, A, AAAA, CNAME, EDNS0

@dataclass
class Verdict:
    blocked: bool = False
    reason: str = ""
    set_by: str = ""

@dataclass
class Ctx:
    req: DNSRecord
    qname: str
    qtype: str
    verdict: Verdict

Next = Callable[[Ctx], Awaitable[DNSRecord]]

class DnsFilter(ABC):
    @abstractmethod
    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord: ...

class SuffixTrie:
    def __init__(self): self.root: dict = {}
    def add(self, domain: str, value) -> None:
        n = self.root
        for l in reversed(domain.lower().rstrip(".").split(".")): n = n.setdefault(l, {})
        n["$"] = value
    def longest_match(self, q: str):
        n, best = self.root, None
        for l in reversed(q.lower().rstrip(".").split(".")):
            n = n.get(l)
            if n is None: break
            best = n.get("$", best)
        return best

def blocked_reply(req: DNSRecord, ttl: int = 60) -> DNSRecord:
    r = req.reply(); r.header.aa = 0; r.header.ra = 1
    qn, qt = str(req.q.qname), QTYPE[req.q.qtype]
    if qt == "A": r.add_answer(RR(qn, QTYPE.A, rdata=A("0.0.0.0"), ttl=ttl))
    elif qt == "AAAA": r.add_answer(RR(qn, QTYPE.AAAA, rdata=AAAA("::"), ttl=ttl))
    return r                                    # other types: NOERROR/NODATA

class ValidateFilter(DnsFilter):
    async def handle(self, ctx, nxt):
        if len(ctx.req.questions) != 1 or len(ctx.qname) > 253:
            r = ctx.req.reply(); r.header.rcode = RCODE.FORMERR; return r
        return await nxt(ctx)

class AlwaysAllowFilter(DnsFilter):            # NT6 + the OGK server name
    def __init__(self, domains): self.t = SuffixTrie(); [self.t.add(d, True) for d in domains]
    async def handle(self, ctx, nxt):
        if self.t.longest_match(ctx.qname): ctx.verdict = Verdict(False, "nt6")
        return await nxt(ctx)

class DohCanaryFilter(DnsFilter):
    async def handle(self, ctx, nxt):
        if ctx.verdict.reason != "nt6" and ctx.qname.rstrip(".") == "use-application-dns.net":
            r = ctx.req.reply(); r.header.rcode = RCODE.NXDOMAIN; return r
        return await nxt(ctx)

class SafeSearchFilter(DnsFilter):
    MAP = {"www.google.com": "forcesafesearch.google.com", "www.google.com.vn": "forcesafesearch.google.com",
           "www.bing.com": "strict.bing.com", "www.youtube.com": "restrict.youtube.com",
           "m.youtube.com": "restrict.youtube.com", "duckduckgo.com": "safe.duckduckgo.com"}
    def __init__(self, resolve: Next): self.resolve = resolve
    async def handle(self, ctx, nxt):
        target = self.MAP.get(ctx.qname.rstrip(".").lower())
        if not target or ctx.qtype not in ("A", "AAAA"): return await nxt(ctx)
        sub = DNSRecord.question(target, ctx.qtype)
        up = await self.resolve(Ctx(sub, target + ".", ctx.qtype, Verdict()))
        r = ctx.req.reply(); r.header.aa = 0; r.header.ra = 1
        r.add_answer(RR(ctx.qname, QTYPE.CNAME, rdata=CNAME(target), ttl=300))
        for rr in up.rr: r.add_answer(rr)
        return r

class PolicyFilter(DnsFilter):
    def __init__(self, rules: SuffixTrie, on_block: Callable[[str, Verdict], None]):
        self.rules, self.on_block = rules, on_block
    async def handle(self, ctx, nxt):
        if ctx.verdict.reason == "nt6": return await nxt(ctx)
        rule = self.rules.longest_match(ctx.qname)
        if rule and rule["verdict"] == "block":
            ctx.verdict = Verdict(True, rule["category"], rule["set_by"])
            self.on_block(ctx.qname, ctx.verdict)
            return blocked_reply(ctx.req)
        return await nxt(ctx)

class CacheFilter(DnsFilter):
    def __init__(self, max_items=5000, max_ttl=3600): self.c: dict = {}; self.max_items, self.max_ttl = max_items, max_ttl
    async def handle(self, ctx, nxt):
        key = (ctx.qname.lower(), ctx.qtype); now = time.monotonic()
        hit = self.c.get(key)
        if hit and hit[0] > now:
            r = DNSRecord.parse(hit[1]); r.header.id = ctx.req.header.id; return r
        resp = await nxt(ctx)
        ttls = [rr.ttl for rr in resp.rr] or [30]
        if resp.header.rcode in (RCODE.NOERROR, RCODE.NXDOMAIN):
            if len(self.c) >= self.max_items: self.c.pop(next(iter(self.c)))
            self.c[key] = (now + min(min(ttls), self.max_ttl), resp.pack())
        return resp

class UdpUpstream:
    """Queries the upstream with a new socket each time (random source port) + random ID; TC=1 → TCP."""
    def __init__(self, servers: list[tuple[str, int]], timeout: float = 0.8):
        self.servers, self.timeout = servers, timeout
    async def __call__(self, ctx: Ctx) -> DNSRecord:
        q = DNSRecord.parse(ctx.req.pack()); q.header.id = secrets.randbits(16)
        q.add_ar(EDNS0(udp_len=1232)) if not q.ar else None
        loop = asyncio.get_running_loop()
        for host, port in self.servers:
            for attempt in range(2):
                fut = loop.create_future()
                class P(asyncio.DatagramProtocol):
                    def datagram_received(s, data, addr):
                        if not fut.done(): fut.set_result(data)
                tr, _ = await loop.create_datagram_endpoint(P, remote_addr=(host, port))
                try:
                    tr.sendto(q.pack())
                    data = await asyncio.wait_for(fut, self.timeout * (2 ** attempt))
                except TimeoutError:
                    continue                                     # packet lost → retry, then the next resolver
                finally:
                    tr.close()
                r = DNSRecord.parse(data)
                if r.header.id != q.header.id or r.q.qname != q.q.qname: continue   # anti-spoofing
                if r.header.tc: r = await self._tcp(host, port, q)
                r.header.id = ctx.req.header.id
                return r
        r = ctx.req.reply(); r.header.rcode = RCODE.SERVFAIL; return r
    async def _tcp(self, host, port, q) -> DNSRecord:
        rd, wr = await asyncio.wait_for(asyncio.open_connection(host, port), 2)
        b = q.pack(); wr.write(struct.pack("!H", len(b)) + b); await wr.drain()
        n = struct.unpack("!H", await rd.readexactly(2))[0]; data = await rd.readexactly(n)
        wr.close(); return DNSRecord.parse(data)

class Pipeline:
    def __init__(self, filters: list[DnsFilter], terminal: Next): self.filters, self.terminal = filters, terminal
    async def run(self, req: DNSRecord) -> DNSRecord:
        ctx = Ctx(req, str(req.q.qname), QTYPE[req.q.qtype], Verdict())
        async def call(i: int, c: Ctx) -> DNSRecord:
            if i == len(self.filters): return await self.terminal(c)
            return await self.filters[i].handle(c, lambda c2: call(i + 1, c2))
        return await call(0, ctx)

class DnsServer:
    def __init__(self, pipeline: Pipeline, host="127.0.0.1", port=53): self.p, self.host, self.port = pipeline, host, port
    async def start(self):
        loop = asyncio.get_running_loop(); srv = self
        class Udp(asyncio.DatagramProtocol):
            def connection_made(s, t): s.t = t
            def datagram_received(s, data, addr): asyncio.ensure_future(s._h(data, addr))
            async def _h(s, data, addr):
                try: req = DNSRecord.parse(data)
                except Exception: return                      # garbage → ignore
                resp = (await srv.p.run(req)).pack()
                if len(resp) > 1232:                          # too large for UDP → truncate, set TC
                    r = req.reply(); r.header.tc = 1; resp = r.pack()
                s.t.sendto(resp, addr)
        self.udp, _ = await loop.create_datagram_endpoint(Udp, local_addr=(self.host, self.port))
        async def tcp(rd, wr):
            try:
                while True:
                    n = struct.unpack("!H", await rd.readexactly(2))[0]
                    resp = (await self.p.run(DNSRecord.parse(await rd.readexactly(n)))).pack()
                    wr.write(struct.pack("!H", len(resp)) + resp); await wr.drain()
            except (asyncio.IncompleteReadError, ConnectionError): pass
            finally: wr.close()
        self.tcp = await asyncio.start_server(tcp, self.host, self.port)
    def close(self): self.udp.close(); self.tcp.close()
