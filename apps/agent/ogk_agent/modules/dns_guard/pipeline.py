"""DnsGuard: web-filtering DNS forwarder on UDP+TCP :53, Chain of Responsibility pipeline (F2.3, F2.5, F2.6).

Owner: SV-Client. Design: docs/02 §4.4, network analysis: docs/03 §5.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import secrets
import struct
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import ClassVar

import structlog
from dnslib import AAAA, CLASS, CNAME, EDNS0, OPCODE, QTYPE, RCODE, RR, A, DNSError, DNSHeader, DNSQuestion, DNSRecord
from ogk_core.domain.domain_matcher import SuffixTrie

from ogk_agent.platform.windows.udp_socket import ignore_port_unreachable

log = structlog.get_logger()


@dataclass
class Verdict:
    blocked: bool = False
    reason: str = ""
    set_by: str = ""
    # Keep the enforcement decision comparable even when its reporting metadata differs.
    rule_suffix: str = field(default="", compare=False)
    category: str = field(default="uncategorized", compare=False)


@dataclass
class Ctx:
    """One query travelling through the filters.

    `qname` is the TEXT of the name, good for logs and simple suffix rules. `labels` is the name as it is on the
    wire: lower-cased label bytes. Two different wire names can print the same text (dnslib prints a dot INSIDE a
    label like a separator), so anything that grants a privilege (the NT6 allowlist) or shares an answer (the cache)
    must compare `labels`, not `qname`. `labels` is filled from the request when it is not given.

    Owner: SV-Client · Task: T-064
    """

    req: DNSRecord
    qname: str
    qtype: str
    verdict: Verdict
    labels: tuple[bytes, ...] = field(default=())
    synthetic_block: bool = False
    # Opaque ticket from `Pipeline.admit`, taken when the query ARRIVED. `None` means "do not report this query".
    admission: object | None = None

    def __post_init__(self) -> None:
        if not self.labels:
            self.labels = tuple(label.lower() for label in self.req.q.qname.label)


Next = Callable[[Ctx], Awaitable[DNSRecord]]
# (name, type, blocked, nt6, admission ticket). The ticket is whatever the admit callable returned at arrival.
QueryObserver = Callable[[str, str, bool, bool, object | None], None]
# Called once when a query arrives; returns a ticket if reporting may count it, else None.
QueryAdmit = Callable[[], object | None]


# "No ticket was given": `resolve` then takes one itself. Not `None`, because `None` already means "do not count".
_UNSET: object = object()


class DnsFilter(ABC):
    @abstractmethod
    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord: ...


def blocked_reply(req: DNSRecord, ttl: int = 60) -> DNSRecord:
    r = req.reply()
    r.header.aa = 0
    r.header.ra = 1
    qn, qt = str(req.q.qname), QTYPE[req.q.qtype]
    if qt == "A":
        r.add_answer(RR(qn, QTYPE.A, rdata=A("0.0.0.0"), ttl=ttl))  # noqa: S104 — returned A record, not a bind
    elif qt == "AAAA":
        r.add_answer(RR(qn, QTYPE.AAAA, rdata=AAAA("::"), ttl=ttl))
    return r  # other types: NOERROR/NODATA


class ValidateFilter(DnsFilter):
    async def handle(self, ctx, nxt):
        # `qr == 1` means the packet claims to be an answer, not a question: refuse it before any later filter can
        # block, cache or forward it (and before a blocked_domain event could be written for it).
        if len(ctx.req.questions) != 1 or len(ctx.qname) > 253 or ctx.req.header.qr == 1:
            r = ctx.req.reply()
            r.header.rcode = RCODE.FORMERR
            return r
        return await nxt(ctx)


class AlwaysAllowFilter(DnsFilter):
    """Marks the NT6 names (the OGK server and the emergency domains) so no later filter touches them.

    The match is done on wire LABELS (whole labels), never on the printed text. Example: a query with TWO labels,
    the first being the 12 bytes `evil.nt6host` and the second `example`, prints as `evil.nt6host.example`, which
    looks like a sub-domain of `nt6host.example` (three labels). Comparing label bytes tells them apart, so the
    first name can never be treated as NT6 (and, in `strict` DoT mode, be sent in clear text).

    Two kinds of entries:
    - `domains` (the NT6 file): the name itself AND every sub-domain of it;
    - `exact_hosts` (the OGK server named in the config): that ONE name only. A sub-domain or a sibling of the
      server is not the server, so it must not get the clear-text fallback.

    Owner: SV-Client · Task: T-064
    """

    def __init__(self, domains: Iterable[str], exact_hosts: Iterable[str] = ()) -> None:
        # One tuple of label bytes per entry. A plain set (no marker key inside a tree) keeps every label an
        # ordinary value: a label is arbitrary bytes, so no byte string may be reserved as a special marker.
        self._entries = self._label_sets(domains)
        self._exact = self._label_sets(exact_hosts)

    @staticmethod
    def _label_sets(names: Iterable[str]) -> set[tuple[bytes, ...]]:
        """Turn names into label tuples; an empty name or an empty label (`a..b`) names nothing and is ignored."""
        result: set[tuple[bytes, ...]] = set()
        for name in names:
            parts = name.lower().rstrip(".").split(".")
            if all(parts):
                result.add(tuple(part.encode("utf-8") for part in parts))
        return result

    def _allowed(self, labels: tuple[bytes, ...]) -> bool:
        """True for an exact host, or for an entry name or anything below it (the LAST labels equal the entry's)."""
        if labels in self._exact:
            return True
        return any(labels[start:] in self._entries for start in range(len(labels)))

    async def handle(self, ctx, nxt):
        if self._allowed(ctx.labels):
            ctx.verdict = Verdict(False, "nt6")
        return await nxt(ctx)


class DohCanaryFilter(DnsFilter):
    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord:
        # DNS names are case-insensitive: compare in lower case so a mixed-case canary query cannot bypass NXDOMAIN.
        if ctx.verdict.reason != "nt6" and ctx.qname.rstrip(".").lower() == "use-application-dns.net":
            r = ctx.req.reply()
            r.header.rcode = RCODE.NXDOMAIN
            ctx.synthetic_block = True  # The canary reply is local and should never count as a site visit.
            return r
        return await nxt(ctx)


class DohHostFilter(DnsFilter):
    """Sinkholes the host names of known DNS-over-HTTPS providers and their sub-domains (F2.6).

    A browser first resolves its DoH server's name through this proxy; without an address it
    cannot open the encrypted side channel. The list is separate from the parent's rules, so
    an "allow" rule cannot open it again. NT6 names are left alone.

    Owner: SV-Client · Task: T-052
    """

    def __init__(self, hosts: Iterable[str], on_block: Callable[[str, Verdict], None]) -> None:
        self.hosts = SuffixTrie()
        for host in hosts:
            self.hosts.add(host, True)
        self.on_block = on_block

    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord:
        if ctx.verdict.reason == "nt6":
            return await nxt(ctx)
        match = self.hosts.longest_match_with_suffix(ctx.qname)
        if match is None:
            return await nxt(ctx)
        ctx.verdict = Verdict(True, "domain_blocked", "OGK", rule_suffix=match[0])
        self.on_block(ctx.qname, ctx.verdict)
        return blocked_reply(ctx.req)


class SafeSearchFilter(DnsFilter):
    """Rewrites known search/video host names to their "restricted mode" CNAME target (F2.5).

    If the lookup of the target fails, that failure (SERVFAIL, NXDOMAIN, ...) is returned unchanged.

    Owner: SV-Client · Task: T-064 (failure handling)
    """

    MAP: ClassVar[dict[str, str]] = {
        "www.google.com": "forcesafesearch.google.com",
        "www.google.com.vn": "forcesafesearch.google.com",
        "www.bing.com": "strict.bing.com",
        "www.youtube.com": "restrict.youtube.com",
        "m.youtube.com": "restrict.youtube.com",
        "duckduckgo.com": "safe.duckduckgo.com",
    }

    def __init__(self, resolve: Next):
        self.resolve = resolve

    async def handle(self, ctx, nxt):
        if ctx.verdict.reason == "nt6":  # an NT6 name is never rewritten, even if it is in the map
            return await nxt(ctx)
        target = self.MAP.get(ctx.qname.rstrip(".").lower())
        if not target or ctx.qtype not in ("A", "AAAA"):
            return await nxt(ctx)
        sub = DNSRecord.question(target, ctx.qtype)
        up = await self.resolve(Ctx(sub, target + ".", ctx.qtype, Verdict()))
        r = ctx.req.reply()
        r.header.aa = 0
        r.header.ra = 1
        if up.header.rcode != RCODE.NOERROR:
            # The lookup of the safe target failed (SERVFAIL, NXDOMAIN, ...). Pass the failure on as it is: a CNAME
            # without an address would look like success and hide that the resolver could not be reached.
            r.header.rcode = up.header.rcode
            return r
        r.add_answer(RR(ctx.qname, QTYPE.CNAME, rdata=CNAME(target), ttl=300))
        for rr in up.rr:
            r.add_answer(rr)
        return r


class PolicyFilter(DnsFilter):
    def __init__(self, rules: SuffixTrie, on_block: Callable[[str, Verdict], None]) -> None:
        self.rules, self.on_block = rules, on_block

    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord:
        if ctx.verdict.reason == "nt6":
            return await nxt(ctx)
        match = self.rules.longest_match_with_suffix(ctx.qname)
        if match is None:
            return await nxt(ctx)
        suffix, rule = match
        if rule and rule["verdict"] == "block":
            ctx.verdict = Verdict(
                True,
                rule.get("reason_code", rule["category"]),
                rule["set_by"],
                rule_suffix=suffix,
                category=rule["category"],
            )
            self.on_block(ctx.qname, ctx.verdict)
            return blocked_reply(ctx.req)
        return await nxt(ctx)


class CacheFilter(DnsFilter):
    """Remembers answers until their TTL ends.

    `generation` counts how often the cache was cleared. A query that started before a clear() (for example before
    the parent changed the rules) must not write its old answer afterwards, so handle() stores an answer only if the
    generation did not change while it waited for the upstream.

    Owner: SV-Client · Task: T-005
    """

    def __init__(self, max_items=5000, max_ttl=3600):
        self.c: dict = {}
        self.generation = 0
        self.max_items, self.max_ttl = max_items, max_ttl

    def clear(self) -> None:
        """Forget every answer and invalidate queries that are still in flight."""
        self.c.clear()
        self.generation += 1

    async def handle(self, ctx, nxt):
        # Wire labels, type, class AND the CD bit: the same name in another class is another question, two wire
        # names that merely print alike must not share an answer, and a client that turned DNSSEC checking off (CD)
        # must not get, or fill, an entry that was made for a client that wants it.
        key = (ctx.labels, ctx.qtype, ctx.req.q.qclass, ctx.req.header.cd)
        now = time.monotonic()
        hit = self.c.get(key)
        if hit and hit[0] > now:
            r = DNSRecord.parse(hit[1])
            r.header.id = ctx.req.header.id
            return r
        generation = self.generation
        resp = await nxt(ctx)
        ttls = [rr.ttl for rr in resp.rr] or [30]
        if generation == self.generation and resp.header.rcode in (RCODE.NOERROR, RCODE.NXDOMAIN):
            if len(self.c) >= self.max_items:
                self.c.pop(next(iter(self.c)))
            self.c[key] = (now + min(min(ttls), self.max_ttl), resp.pack())
        return resp


def _always_listed(_host: str) -> bool:
    return True


class _Collector(asyncio.DatagramProtocol):
    """Receives exactly 1 UDP response for 1 query (one socket per query → random source port)."""

    def __init__(self, fut: asyncio.Future[bytes]) -> None:
        self.fut = fut

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.fut.done():
            self.fut.set_result(data)


class UdpUpstream:
    """Queries the upstream with a new socket each time (random source port) + random ID; TC=1 → TCP."""

    TCP_TIMEOUT = 2.0  # seconds for the WHOLE TCP fallback (connect, send, read)

    def __init__(self, servers: list[tuple[str, int]], timeout: float = 0.8, *, recheck_servers: bool = False):
        """`recheck_servers`: walk a snapshot of the list but skip a server that has left it meanwhile.

        Off by default so the plain (DoT off) upstream behaves exactly as before. The fail-closed NT6 fallback turns
        it on: a resolver that disappeared after a roam must not receive clear text any more.
        """
        self.servers, self.timeout = servers, timeout
        self._recheck = recheck_servers

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        """Ask every configured server in order; the first reply wins, SERVFAIL when all of them failed."""
        for host, port in list(self.servers):  # a copy: the adapter pass may replace the list while we wait
            if self._recheck and (host, port) not in self.servers:
                continue  # this server left the list since the walk began
            reply = await self.query_server(host, port, ctx, self._listed_check(port) if self._recheck else None)
            if reply is not None:
                return reply
        r = ctx.req.reply()
        r.header.rcode = RCODE.SERVFAIL
        return r

    def _listed_check(self, port: int) -> Callable[[str], bool]:
        """A callback that reads the CURRENT list each time it is called (not a copy)."""
        return lambda host: (host, port) in self.servers

    async def query_server(
        self, host: str, port: int, ctx: Ctx, still_listed: Callable[[str], bool] | None = None
    ) -> DNSRecord | None:
        """Ask ONE server (two attempts, the second with a longer timeout); None when every attempt failed.

        Public so that a wrapper which chooses the server itself (the DNS-over-TLS policy) can reuse the same
        clear-text rules: fresh random ID, EDNS hygiene, TC=1 -> TCP, and the client's ID put back on the reply.

        `still_listed(host)` is asked before every UDP attempt and before the TCP fallback. When it says no, the
        resolver is not an upstream any more (the PC roamed): we stop at once and return None, so no packet goes
        to port 53 of an address the caller already dropped. None (the default) means "always listed".

        Owner: SV-Client · Task: T-064
        """
        listed = still_listed if still_listed is not None else _always_listed
        q = self._build_query(ctx.req)
        for attempt in range(2):
            if not listed(host):
                return None
            reply = await self._try_once(host, port, q, attempt, listed)
            if reply is not None:
                reply.header.id = ctx.req.header.id
                return reply
        return None

    @staticmethod
    def _build_query(req: DNSRecord) -> DNSRecord:
        """Build the upstream query from the client's QUESTION only, as a new message.

        Nothing else is forwarded: the client's authority and additional records never reach a resolver (they
        would travel in clear text, also on the NT6 fallback), and its own OPT is replaced by ours (its size is for
        the client, not for us; we advertise 1232). Only the RD and CD bits come from the client's header (CD
        "checking disabled" changes what a validating resolver may answer, so it must survive), the ID is fresh.
        A new object also keeps the client's request unchanged.
        """
        asked = req.q
        query = DNSRecord(
            DNSHeader(id=secrets.randbits(16), rd=req.header.rd, cd=req.header.cd),
            q=DNSQuestion(asked.qname, asked.qtype, asked.qclass),
        )
        query.add_ar(EDNS0(udp_len=1232))
        return query

    @staticmethod
    def _without_edns(query: DNSRecord) -> DNSRecord:
        """The same question and flags under a fresh ID, without the OPT record."""
        header = DNSHeader(id=secrets.randbits(16), rd=query.header.rd, cd=query.header.cd)
        return DNSRecord(header, q=query.q)

    async def _try_once(
        self, host: str, port: int, q: DNSRecord, attempt: int, listed: Callable[[str], bool]
    ) -> DNSRecord | None:
        """Run one UDP attempt (plus TCP fallback on TC=1); return None on any network or format error.

        `listed` is asked again after every step that waits (opening the socket or connection, receiving): the
        resolver may have left the list during that wait, and then nothing may be sent to it and nothing from it
        may be used.
        """
        try:
            data = await self._udp_exchange(host, port, q, attempt, listed)
            if data is None or not listed(host):
                return None
            r = DNSRecord.parse(data)
            if not self._matches_query(r, q):
                return None
            if r.header.tc:
                if not listed(host):
                    return None  # the address left the list while we waited: no TCP connection to it
                r = await self._tcp(host, port, q, listed)
                if not listed(host) or not self._matches_query(r, q):
                    return None
            if q.ar and any(rr.rtype == QTYPE.OPT for rr in r.rr):
                # The DNS proxy of VMware's NAT copies our OPT record into the answers, which pushes the last real
                # answer out of the message: a name would resolve to nothing (T-116). Ask it once more without EDNS.
                return await self._try_once(host, port, self._without_edns(q), attempt, listed)
            return r
        except (OSError, EOFError, DNSError, ValueError):
            # Network, timeout, short TCP read, or a packet the parser cannot read (dnslib raises UnicodeDecodeError,
            # a ValueError, for some records): the caller retries or moves to the next resolver.
            return None

    async def _udp_exchange(
        self, host: str, port: int, q: DNSRecord, attempt: int, listed: Callable[[str], bool]
    ) -> bytes | None:
        """Send the query on a new socket and return the first datagram; None when the address left the list."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        tr, _ = await loop.create_datagram_endpoint(lambda: _Collector(fut), remote_addr=(host, port))
        try:
            if not listed(host):
                return None  # opening the socket waited; the resolver may have left the list meanwhile
            tr.sendto(q.pack())
            return await asyncio.wait_for(fut, self.timeout * (2**attempt))
        finally:
            tr.close()

    @staticmethod
    def _matches_query(reply: DNSRecord, query: DNSRecord) -> bool:
        """True only for a RESPONSE to exactly the one question we sent: ID, QR, one question, same name/type/class.

        The question list is checked on its own because dnslib supplies a default name when it is empty. Names are
        compared as lower-cased wire labels (a resolver may change the case, not the name).
        """
        if reply.header.qr != 1 or reply.header.id != query.header.id or len(reply.questions) != 1:
            return False
        got, sent = reply.q, query.q
        same_name = tuple(label.lower() for label in got.qname.label) == tuple(
            label.lower() for label in sent.qname.label
        )
        return same_name and got.qtype == sent.qtype and got.qclass == sent.qclass

    async def _tcp(
        self, host: str, port: int, q: DNSRecord, listed: Callable[[str], bool] = _always_listed
    ) -> DNSRecord:
        wr: asyncio.StreamWriter | None = None
        try:
            # One deadline for the whole exchange: a resolver that accepts and then stays silent must not hold us.
            async with asyncio.timeout(self.TCP_TIMEOUT):
                rd, wr = await asyncio.open_connection(host, port)
                if not listed(host):
                    raise ConnectionAbortedError  # connecting waited; the resolver left the list: write nothing
                b = q.pack()
                wr.write(struct.pack("!H", len(b)) + b)
                await wr.drain()
                n = struct.unpack("!H", await rd.readexactly(2))[0]
                data = await rd.readexactly(n)
        finally:
            # Close on success, on error and on cancellation: otherwise a flaky
            # upstream would leak one socket per failed query.
            if wr is not None:
                wr.close()
                with contextlib.suppress(Exception):
                    await wr.wait_closed()
        return DNSRecord.parse(data)


class Pipeline:
    def __init__(self, filters: list[DnsFilter], terminal: Next) -> None:
        self.filters, self.terminal = filters, terminal
        self.observer: QueryObserver | None = None
        self.admit: QueryAdmit | None = None

    def _active_filters(self) -> list[DnsFilter]:
        return self.filters

    async def run(self, req: DNSRecord) -> DNSRecord:
        """Return the reply for callers that do not send it over a transport."""
        reply, _ = await self.resolve(req)
        return reply

    async def resolve(self, req: DNSRecord, admission: object = _UNSET) -> tuple[DNSRecord, Ctx | None]:
        """Keep the filter context until the transport has sent the finished reply.

        `admission` is a ticket the listener already took when the datagram arrived. Without it the ticket is taken
        here, at the start of the handling.
        """
        if not req.questions:
            # dnslib invents a "." question for an empty packet, so check the real list ourselves.
            r = req.reply()
            r.header.rcode = RCODE.FORMERR
            return r, None
        ctx = Ctx(req, str(req.q.qname), QTYPE[req.q.qtype], Verdict())
        ctx.admission = (
            self.admit_on_arrival() if admission is _UNSET else admission
        )  # before any await: the filters may take a long time to answer
        filters = self._active_filters()

        async def call(i: int, c: Ctx) -> DNSRecord:
            if i == len(filters):
                return await self.terminal(c)
            return await filters[i].handle(c, lambda c2: call(i + 1, c2))

        return await call(0, ctx), ctx

    def admit_on_arrival(self) -> object | None:
        """Ask reporting whether this query may count, at the moment it arrives, never later.

        Why at arrival: a slow upstream can answer after the screen was unlocked or the data was purged. Judging
        only when the reply is sent would let a lookup made on a locked screen be counted.
        """
        if self.admit is None:
            return None
        try:
            return self.admit()
        except Exception:
            log.warning("dns_usage_admit_failed")
            return None

    def observe_sent_reply(self, ctx: Ctx | None, packet: bytes) -> None:
        """Check reporting metadata only after transport has sent the reply."""
        if ctx is None or self.observer is None:
            return
        try:
            rcode = packet[3] & 0x0F  # The low bits of this wire header byte hold the response code.
            if _ordinary_question(ctx, rcode):
                self.observer(
                    ctx.qname,
                    ctx.qtype,
                    ctx.verdict.blocked or ctx.synthetic_block,
                    ctx.verdict.reason == "nt6",
                    ctx.admission,
                )
        except (Exception, asyncio.CancelledError):
            log.warning("dns_usage_observe_failed")


def _ordinary_question(ctx: Ctx, rcode: int) -> bool:
    # A literal dot inside a wire label looks like a separator in dnslib's printed name.
    # Reject such labels so a crafted query cannot be recorded under an unrelated site.
    return (
        len(ctx.req.questions) == 1
        and ctx.req.header.qr == 0  # a packet that is itself a response is not a question
        and ctx.req.header.opcode == OPCODE.QUERY
        and ctx.req.q.qclass == CLASS.IN
        and rcode != RCODE.FORMERR
        and all(label.isascii() and b"." not in label for label in ctx.labels)
    )


class DnsServer:
    """UDP + TCP listener on one address that feeds queries into a Pipeline.

    Lifecycle rules (so a Supervisor can restart it safely):
    - start() either fully succeeds or leaves nothing open (also when cancelled);
    - aclose() waits until the sockets are really gone and every handler task has
      ended, so the same port can be bound again immediately;
    - every handler task belongs to ONE server instance (no module-level state), so
      stopping one server never cancels another one's work.

    Owner: SV-Client · Task: T-005
    """

    class _Udp(asyncio.DatagramProtocol):
        """Passes datagrams to the server and reports when the socket is really closed."""

        def __init__(self, server: DnsServer) -> None:
            self.server = server
            self.transport: asyncio.DatagramTransport | None = None
            # Completed in connection_lost(): only then is the OS socket released.
            self.closed: asyncio.Future[None] = asyncio.get_running_loop().create_future()

        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            if self.transport is not None:
                self.server._start_udp_handler(self.transport, data, addr)

        def connection_lost(self, exc: Exception | None) -> None:
            if not self.closed.done():
                self.closed.set_result(None)

    _PORT_ZERO_TRIES = 5  # numbers the OS picks for "any port" before random numbers are tried
    # Windows hands out ephemeral numbers in sequence and reserves whole blocks of them for TCP or for UDP, so every
    # OS pick can land in one block (WinError 10013 on CI, T-107). Random numbers from a wide range below the
    # ephemeral range step out of any such block. Only "any port" (tests) uses this; the service asks for 53.
    _RANDOM_PORT_TRIES = 50
    _RANDOM_PORT_RANGE = (20_000, 48_000)
    TCP_IDLE_SECONDS = 10.0  # a TCP client that sends nothing for this long is dropped
    MAX_TCP_CLIENTS = 64  # more simultaneous TCP clients than this are closed at once
    # Every UDP query is one task and, on a cache miss, one upstream socket. Without a ceiling any local program
    # could flood loopback :53 until the service runs out of memory and sockets.
    MAX_UDP_IN_FLIGHT = 256
    _CLOSE_WAIT = 1.0  # how long a handler waits for its own connection to finish closing
    _UDP_MIN = 512  # classic DNS size limit for a client that did not announce EDNS
    _UDP_MAX = 1232  # our ceiling: avoids IP fragmentation on a typical 1280-byte path

    def __init__(
        self,
        pipeline: Pipeline,
        host: str = "127.0.0.1",
        port: int = 53,
        udp_tuner: Callable[[int], None] = ignore_port_unreachable,
    ) -> None:
        self.p, self.host, self.port = pipeline, host, port
        self._tune_udp = udp_tuner  # called with the UDP socket's file number after every bind
        self.udp: asyncio.DatagramTransport | None = None
        self.tcp: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()  # UDP and TCP handler tasks of THIS server
        self._udp_tasks: set[asyncio.Task[None]] = set()
        self._writers: set[asyncio.StreamWriter] = set()  # open TCP client connections
        self._udp_closed: asyncio.Future[None] | None = None
        # True only while the listeners are open. A TCP client that the kernel accepted just before aclose() reaches
        # its handler AFTER aclose() finished; the handler checks this flag and turns that client away.
        self._running = False

    async def start(self) -> None:
        """Open UDP then TCP on the same port; on any failure close what was opened.

        Asked for port 0 ("any free port"), the OS picks the UDP number and TCP must reuse it. That number can be
        unusable for TCP (a leftover connection in TIME_WAIT, or on Windows a number reserved for TCP), so
        `_PORT_ZERO_TRIES` OS picks are tried, then `_RANDOM_PORT_TRIES` random numbers. A specific port is never
        replaced: the caller gets it or an error.

        Owner: SV-Client · Tasks: T-005, T-107
        """
        if self.udp is not None or self.tcp is not None:
            raise RuntimeError("DnsServer is already started")
        any_port = self.port == 0
        candidates = self._any_port_candidates() if any_port else [self.port]
        try:
            for attempt, candidate in enumerate(candidates):
                self.port = candidate
                try:
                    await self._open()
                    return
                except OSError as exc:
                    unusable = exc.errno in (errno.EADDRINUSE, errno.EACCES)  # Windows says EACCES if reserved
                    if not any_port or not unusable or attempt == len(candidates) - 1:
                        raise
        except BaseException:
            if any_port:
                self.port = 0  # a later start() on this object must ask for "any port" again
            raise

    @classmethod
    def _any_port_candidates(cls) -> list[int]:
        """Port numbers to try for "any port": 0 (the OS picks) a few times, then random numbers.

        Owner: SV-Client · Task: T-107
        """
        low, high = cls._RANDOM_PORT_RANGE
        return [0] * cls._PORT_ZERO_TRIES + [low + secrets.randbelow(high - low) for _ in range(cls._RANDOM_PORT_TRIES)]

    async def _open(self) -> None:
        """One attempt: UDP, then TCP on the same port. Any failure (even a cancel) closes what was opened."""
        try:
            proto = DnsServer._Udp(self)
            loop = asyncio.get_running_loop()
            self.udp, _ = await loop.create_datagram_endpoint(lambda: proto, local_addr=(self.host, self.port))
            self._udp_closed = proto.closed
            self._tune_udp(self.udp.get_extra_info("socket").fileno())
            if self.port == 0:  # let TCP reuse the port the OS gave to UDP
                self.port = self.udp.get_extra_info("sockname")[1]
            # Bind first, serve second: if the task is cancelled between the two steps, self.tcp is already set and
            # the rollback below can close the listening socket (it would be lost if we only got it after serving).
            self.tcp = await asyncio.start_server(self._on_tcp_client, self.host, self.port, start_serving=False)
            await self.tcp.start_serving()
            self._running = True
        except BaseException:  # BaseException on purpose: a cancelled start must clean up too
            with contextlib.suppress(Exception):  # the ORIGINAL start error must stay visible
                await self.aclose()
            raise

    def _start_udp_handler(self, transport: asyncio.DatagramTransport, data: bytes, addr: tuple[str, int]) -> None:
        """Handle one datagram as a task this server remembers; drop it when the UDP slots are full.

        Owner: SV-Client · Task: T-005
        """
        if len(self._udp_tasks) >= self.MAX_UDP_IN_FLIGHT:
            return  # Clients can retry. A reply would add work during a flood.
        # The ticket is taken now, in the receive callback: `create_task` only schedules the handler for a later
        # turn of the loop, and a lock or a purge in that gap must still count against this datagram.
        task = asyncio.create_task(self._handle_udp(transport, data, addr, self.p.admit_on_arrival()))
        self._tasks.add(task)
        self._udp_tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        task.add_done_callback(self._udp_tasks.discard)

    @classmethod
    def _udp_limit(cls, req: DNSRecord) -> int:
        """Largest UDP answer this client can take: 512 without EDNS, else its OPT size capped at 1232 (min 512)."""
        sizes = [rr.rclass for rr in req.ar if rr.rtype == QTYPE.OPT]
        if not sizes:
            return cls._UDP_MIN
        return max(cls._UDP_MIN, min(sizes[0], cls._UDP_MAX))

    async def _answer(self, req: DNSRecord, admission: object = _UNSET) -> tuple[bytes, Ctx | None]:
        """Run the pipeline; any failure becomes a SERVFAIL (a silent drop makes the client wait for a timeout).

        Nothing is logged here on purpose: the error text could contain the queried name.
        """
        try:
            reply, ctx = await self.p.resolve(req, admission)
            return reply.pack(), ctx
        except Exception:
            r = req.reply()
            r.header.rcode = RCODE.SERVFAIL
            return r.pack(), None

    async def _handle_udp(
        self, transport: asyncio.DatagramTransport, data: bytes, addr: tuple[str, int], admission: object = _UNSET
    ) -> None:
        try:
            req = DNSRecord.parse(data)
        except Exception:
            return  # garbage → ignore
        resp, ctx = await self._answer(req, admission)
        if len(resp) > self._udp_limit(req):  # too large for this client → truncate, set TC (client retries on TCP)
            r = req.reply()
            r.header.tc = 1
            # Keep the answer's own rcode (low 4 bits of header byte 3): a genuine SERVFAIL must not look like a
            # normal "no data" NOERROR just because it was also too big for this client.
            r.header.rcode = resp[3] & 0x0F
            resp = r.pack()
        if not transport.is_closing():  # skip late replies once the listener has been closed
            transport.sendto(resp, addr)
            self.p.observe_sent_reply(ctx, resp)

    async def _read_frame(self, rd: asyncio.StreamReader) -> bytes:
        """Read one length-prefixed DNS message; every wait is bounded so an idle client cannot hold a slot."""
        async with asyncio.timeout(self.TCP_IDLE_SECONDS):
            n = struct.unpack("!H", await rd.readexactly(2))[0]
            return await rd.readexactly(n)

    async def _on_tcp_client(self, rd: asyncio.StreamReader, wr: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if not self._running or len(self._writers) >= self.MAX_TCP_CLIENTS:
            wr.close()  # shutting down, or too many clients: turn this one away
            return
        if task is not None:
            self._tasks.add(task)
        self._writers.add(wr)
        try:
            while True:
                try:
                    req = DNSRecord.parse(await self._read_frame(rd))
                except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
                    return  # client left or went idle
                except Exception:
                    return  # unparsable frame: close this connection quietly, nothing is logged
                resp, ctx = await self._answer(req)
                wr.write(struct.pack("!H", len(resp)) + resp)
                try:
                    # Bound the write flush so a client that never reads cannot hold a TCP slot forever.
                    async with asyncio.timeout(self.TCP_IDLE_SECONDS):
                        await wr.drain()
                except TimeoutError:
                    wr.transport.abort()  # drop unread buffered data immediately; normal close() would wait
                    return
                self.p.observe_sent_reply(ctx, resp)
        except ConnectionError:
            pass
        finally:
            try:
                await self._release_writer(wr)
            finally:
                if task is not None:
                    self._tasks.discard(task)

    async def _release_writer(self, wr: asyncio.StreamWriter) -> None:
        """Close one client connection for certain, then free its slot.

        `close()` first sends what is still queued, so a client that never reads would keep the socket and its
        buffer for ever. After `_CLOSE_WAIT` the connection is aborted, which drops the queued bytes.

        Owner: SV-Client · Task: T-005
        """
        wr.close()
        closed = False
        try:
            with contextlib.suppress(Exception):  # TimeoutError is an Exception: the close is stuck
                async with asyncio.timeout(self._CLOSE_WAIT):
                    await wr.wait_closed()
                closed = True
        finally:
            if not closed:
                wr.transport.abort()  # drop the queued bytes and release the socket
            self._writers.discard(wr)

    def status(self) -> tuple[bool, bool]:
        """(udp_ok, tcp_ok): is each listener really open right now? Used by health checks.

        Owner: SV-Client · Task: T-005
        """
        udp_ok = self.udp is not None and not self.udp.is_closing()
        tcp_ok = self.tcp is not None and self.tcp.is_serving() and self._tcp_sockets_open(self.tcp)
        return udp_ok, tcp_ok

    @staticmethod
    def _tcp_sockets_open(tcp: asyncio.Server) -> bool:
        """is_serving() can stay True after the socket was closed by someone else, so look at the sockets too."""
        socks = tcp.sockets
        return bool(socks) and all(sock.fileno() != -1 for sock in socks)

    async def aclose(self, timeout: float = 3.0) -> None:  # noqa: ASYNC109 — a shutdown budget, passed to wait_for
        """Stop for good and wait until sockets and handler tasks are gone. Safe to repeat.

        Order matters: Server.wait_closed() waits for every open TCP connection, so an
        idle client would block it forever. We therefore stop accepting first, then
        close the client connections and cancel the handlers, and only then wait.

        Owner: SV-Client · Task: T-005
        """
        self._running = False  # from now on late TCP clients are turned away
        expired = False
        try:
            udp, tcp, udp_closed = self.udp, self.tcp, self._udp_closed
            if udp is not None:
                udp.close()  # 1. stop accepting
            if tcp is not None:
                tcp.close()
            for wr in list(self._writers):  # 2. drop clients, cancel handlers
                wr.transport.abort()  # abort, not close(): close() first tries to flush data a stuck client never reads
            tasks = list(self._tasks)
            for task in tasks:
                task.cancel()
            try:
                async with asyncio.timeout(timeout):  # ONE deadline for steps 3 and 4: a bug must not hang the caller
                    if tasks:  # 3. let them finish (asyncio.wait, not gather: cancelling gather would wait for them)
                        await asyncio.wait(tasks)
                    waits: list[Awaitable[object]] = []
                    if udp_closed is not None:
                        waits.append(udp_closed)
                    if tcp is not None:
                        waits.append(tcp.wait_closed())
                    if waits:  # 4. sockets really released
                        await asyncio.gather(*waits)
            except TimeoutError:
                expired = True
        finally:  # 5. back to the "not started" state, whatever happened above
            self.udp = self.tcp = self._udp_closed = None
            self._tasks.clear()
            self._udp_tasks.clear()  # a stuck handler must not use up a slot after a restart
            self._writers.clear()
        if expired:  # report it AFTER the reset, so the object is reusable and the caller still learns of the leak
            raise TimeoutError("DnsServer sockets were not released in time")

    def close(self) -> None:
        """Synchronous, non-waiting close of the listeners (kept for simple callers; prefer aclose()).

        Owner: SV-Client · Task: T-005
        """
        self._running = False  # late TCP clients accepted just before close() must be turned away
        for wr in list(self._writers):
            wr.transport.abort()  # a client already connected must not keep querying a stopped server
        if self.udp is not None:
            self.udp.close()
        if self.tcp is not None:
            self.tcp.close()
