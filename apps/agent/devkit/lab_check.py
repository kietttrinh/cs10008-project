"""Check saved packet captures for the Wireshark labs L1-L3, L8, L9 and L2dot (F2.3, F2.5, F2.6, T-064).

The checker reads the plain text that `tshark -T fields` prints for a capture file and decides, per
lab, whether the facts the guide promises are really in the capture. It never opens a socket and
never captures anything itself, so a unit test can feed it hand-written text and it runs on any
machine without `tshark`.

Three outcomes exist, and the difference matters:
    PASS          every stated fact was found in the right packet (exit code 0).
    FAIL          the capture contradicts a stated fact (exit code 1).
    INCONCLUSIVE  the capture cannot prove or disprove it: empty, missing packets, maybe cached
                  (exit code 2). A missing packet is never a PASS.

Example:
    python apps/agent/devkit/lab_check.py l3 --loopback a.pcapng --upstream b.pcapng \
        --name www.google.com --target forcesafesearch.google.com

The `l2dot` check (T-064) grades one capture plus the lab DoT resolver's own log: the upstream
question must travel inside TLS to port 853 and never on port 53. A leak is a FAIL even when the
capture or the log is incomplete. PASS needs full frames (no snaplen cut), one single TCP
connection that shows the handshake and the ClientHello, a ClientHello without the server_name
extension, TLS application data from both sides (the query really flowed), no dropped packet, and
the resolver's own `QUERY dot <name> A` log line. ICMP errors are ignored for
ports, because they repeat the headers of the packet they quote.

Owner: SV-Client · Task: T-056
"""

from __future__ import annotations

import argparse
import ipaddress
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

# The `tshark -e` field names, in the exact column order the parsers expect. The CLI passes the
# same tuple to `tshark`, so the command and the parser can never drift apart.
DNS_FIELDS: tuple[str, ...] = (
    "frame.number",
    "ip.src",
    "ip.dst",
    "udp.srcport",
    "udp.dstport",
    "dns.id",
    "dns.flags.response",
    "dns.flags.recdesired",
    "dns.flags.recavail",
    "dns.flags.authoritative",
    "dns.flags.rcode",
    "dns.count.answers",
    "dns.qry.name",
    "dns.qry.type",
    "dns.resp.name",
    "dns.resp.type",
    "dns.resp.ttl",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
)
ARP_FIELDS: tuple[str, ...] = (
    "frame.number",
    "eth.dst",
    "arp.opcode",
    "arp.src.proto_ipv4",
    "arp.src.hw_mac",
    "arp.dst.proto_ipv4",
    "arp.dst.hw_mac",
)
TCP_FIELDS: tuple[str, ...] = (
    "frame.number",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
)
WIRE_FIELDS: tuple[str, ...] = (
    "frame.number",
    "frame.len",
    "frame.cap_len",
    "frame.drop_count",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.stream",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "icmp.type",
    "icmpv6.type",
    "tls.handshake.type",
    "tls.handshake.extension.type",
    "tls.record.content_type",
    "dns.qry.name",
)

QTYPE_A = 1
QTYPE_CNAME = 5
QTYPE_AAAA = 28
BLOCK_TTL = 60
DNS_PORT = 53
DOT_PORT = 853
TLS_CLIENT_HELLO = 1  # TLS handshake message type 1
TLS_EXT_SERVER_NAME = 0  # TLS extension type 0 = server_name (the SNI)
UDP_LOG_TYPES = frozenset({"A", "AAAA"})  # a clear-text query of either type is a violation
DOT_LOG_TYPES = frozenset({"A"})  # the guide resolves with `-Type A`, so only this proves the query
TLS_APPLICATION_DATA = 23  # TLS record content type 23 = application data (the encrypted DNS)
# curl exit 7 = "could not connect": a Windows outbound firewall block refuses connect() at once.
# Others prove nothing about the firewall: 2, 3 and 6 stop curl before connect(), and 28 (timeout)
# can also come after a successful connection, because --max-time covers the whole transfer.
CURL_CONNECT_REFUSED = 7
LOOPBACK = "127.0.0.1"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
UNSPECIFIED_IPV4 = "0.0.0.0"  # noqa: S104 - an ARP "no address yet" marker, nothing is bound
TSHARK_TIMEOUT_SEC = 60
WINDOWS_TSHARK = Path("C:/Program Files/Wireshark/tshark.exe")


class Outcome(Enum):
    """Result of one check. The value is the process exit code."""

    PASS = 0
    FAIL = 1
    INCONCLUSIVE = 2


@dataclass(frozen=True)
class Check:
    """One named verdict with a short human-readable reason.

    Owner: SV-Client · Task: T-056
    """

    name: str
    outcome: Outcome
    detail: str


def overall(checks: Sequence[Check]) -> Outcome:
    """Return the worst outcome (FAIL > INCONCLUSIVE > PASS); no checks at all is INCONCLUSIVE.

    Why: one contradicted fact must fail the whole lab, and "nothing was checked" must never look
    like success.
    """
    outcomes = {c.outcome for c in checks}
    if Outcome.FAIL in outcomes:
        return Outcome.FAIL
    if not outcomes or Outcome.INCONCLUSIVE in outcomes:
        return Outcome.INCONCLUSIVE
    return Outcome.PASS


def render(checks: Sequence[Check]) -> str:
    """Format checks as one `OUTCOME name: detail` line each."""
    return "\n".join(f"{c.outcome.name} {c.name}: {c.detail}" for c in checks)


# --------------------------------------------------------------------------- row types


@dataclass(frozen=True)
class Record:
    """One answer-section record: owner name, type, TTL and data (address or CNAME target)."""

    owner: str
    rtype: int
    ttl: int
    data: str


@dataclass(frozen=True)
class DnsRow:
    """One DNS packet.

    `answers` holds only the answer-section records (never authority or additional ones). It is
    None when the answer columns could not be lined up, and checks then refuse to decide.
    """

    frame: int
    src: str
    dst: str
    sport: int | None
    dport: int | None
    dns_id: str
    qr: bool
    rd: bool
    ra: bool
    aa: bool
    rcode: int | None
    qname: str
    qtype: int | None
    answers: tuple[Record, ...] | None


@dataclass(frozen=True)
class ArpRow:
    """One ARP packet."""

    frame: int
    eth_dst: str
    opcode: int | None
    src_ip: str
    src_mac: str
    dst_ip: str
    dst_mac: str


@dataclass(frozen=True)
class TcpRow:
    """One TCP packet, reduced to the fields a handshake check needs."""

    frame: int
    src: str
    dst: str
    sport: int | None
    dport: int | None
    syn: bool
    ack: bool


@dataclass(frozen=True)
class WireRow:
    """One packet of any kind, reduced to what the DoT wire check needs.

    `src` and `dst` hold the IPv4 address, or the IPv6 one when there is no IPv4 header.
    `transport` is "tcp", "udp" or "" (neither, or an ICMP error whose port, TLS and DNS cells
    describe the packet it QUOTES, not the packet itself), and `sport`/`dport`/`stream` belong to
    that transport. `truncated` means the capture kept fewer bytes than the frame had on the wire.
    `ext_types` are the TLS extension type numbers of a handshake message (0 is server_name) and
    `record_types` the content types of its TLS records (23 is application data). `dropped` is the
    number of packets the capture tool says it lost just before this one.
    """

    frame: int
    src: str
    dst: str
    transport: str
    sport: int | None
    dport: int | None
    stream: int | None
    syn: bool
    ack: bool
    truncated: bool
    dropped: int
    tls_types: tuple[int, ...]
    ext_types: tuple[int, ...]
    record_types: tuple[int, ...]
    qnames: tuple[str, ...]


@dataclass(frozen=True)
class Exchange:
    """A DNS query and the response that answers it."""

    query: DnsRow
    response: DnsRow


# --------------------------------------------------------------------------- parsing


def _cells(text: str, width: int) -> Iterator[list[str]]:
    """Yield the tab-separated cells of every line that has exactly `width` cells.

    Lines with another cell count are skipped (a truncated or garbled line must not be guessed
    at). Only the line break is stripped, never tabs, because blank cells are meaningful.
    """
    for line in text.splitlines():
        if not line.strip():
            continue
        cells = line.rstrip("\r\n").split("\t")
        if len(cells) == width:
            yield cells


def _flag(cell: str) -> bool:
    """Read a tshark boolean: newer versions print 1/0, some print True/False."""
    return cell.strip().lower() in {"1", "true"}


def _opt_int(cell: str) -> int | None:
    """Parse an optional integer cell; blank means absent."""
    cell = cell.strip()
    return int(cell) if cell else None


def _int_tuple(cell: str) -> tuple[int, ...]:
    """Parse a comma separated list of integers (blank gives an empty tuple)."""
    return tuple(int(part) for part in cell.split(",") if part.strip())


def _str_tuple(cell: str) -> tuple[str, ...]:
    """Parse a comma separated list of strings, lower-casing nothing."""
    return tuple(part.strip() for part in cell.split(",") if part.strip())


def _first_int(cell: str) -> int | None:
    """Return the first integer of a possibly multi-valued cell (a query repeated in a reply)."""
    values = _int_tuple(cell)
    return values[0] if values else None


def _answer_records(c: Sequence[str], is_response: bool) -> tuple[Record, ...] | None:
    """Build the answer-section records of one DNS row, or None if the columns do not line up.

    tshark lists every record (answers, then authority, then additional) in `dns.resp.name`,
    `dns.resp.type` and `dns.resp.ttl`, and the header cell `dns.count.answers` says how many of
    them are answers. We keep only that many, which drops the OPT record (type 41, no TTL) and any
    additional address. `dns.a`, `dns.aaaa` and `dns.cname` hold the data of the records of that
    type in order, so the first records of each type among the answers take the first values.
    """
    if not is_response:
        return ()
    if not c[11].strip():
        return None
    count = int(c[11])
    owners, types, ttls = _str_tuple(c[14]), _int_tuple(c[15]), _int_tuple(c[16])
    if min(len(owners), len(types), len(ttls)) < count:
        return None
    data = {QTYPE_A: list(_str_tuple(c[17])), QTYPE_AAAA: list(_str_tuple(c[18])), QTYPE_CNAME: list(_str_tuple(c[19]))}
    records: list[Record] = []
    for i in range(count):
        values = data.get(types[i])
        if values is not None and not values:
            return None  # the type says "address/target here" but the data column ran out
        records.append(Record(owners[i], types[i], ttls[i], values.pop(0) if values else ""))
    return tuple(records)


def _dns_row(c: Sequence[str]) -> DnsRow:
    """Convert one 20-cell line into a DnsRow (raises ValueError on a bad number)."""
    qr = _flag(c[6])
    return DnsRow(
        frame=int(c[0]),
        src=c[1].strip(),
        dst=c[2].strip(),
        sport=_opt_int(c[3]),
        dport=_opt_int(c[4]),
        dns_id=c[5].strip().lower(),
        qr=qr,
        rd=_flag(c[7]),
        ra=_flag(c[8]),
        aa=_flag(c[9]),
        rcode=_opt_int(c[10]),
        qname=c[12].split(",")[0].strip(),
        qtype=_first_int(c[13]),
        answers=_answer_records(c, qr),
    )


def parse_dns(text: str) -> list[DnsRow]:
    """Parse `DNS_FIELDS` rows. Malformed lines and packets that are not DNS are dropped."""
    rows: list[DnsRow] = []
    for c in _cells(text, len(DNS_FIELDS)):
        if not c[5].strip():
            continue  # no dns.id: this packet is not DNS (tshark prints a blank row for it)
        try:
            rows.append(_dns_row(c))
        except ValueError:
            continue
    return rows


def parse_arp(text: str) -> list[ArpRow]:
    """Parse `ARP_FIELDS` rows. Malformed lines and packets without an ARP opcode are dropped."""
    rows: list[ArpRow] = []
    for c in _cells(text, len(ARP_FIELDS)):
        if not c[2].strip():
            continue
        try:
            rows.append(
                ArpRow(
                    frame=int(c[0]),
                    eth_dst=c[1].strip().lower(),
                    opcode=_opt_int(c[2]),
                    src_ip=c[3].strip(),
                    src_mac=c[4].strip().lower(),
                    dst_ip=c[5].strip(),
                    dst_mac=c[6].strip().lower(),
                )
            )
        except ValueError:
            continue
    return rows


def parse_tcp(text: str) -> list[TcpRow]:
    """Parse `TCP_FIELDS` rows. Malformed lines and packets without TCP flags are dropped."""
    rows: list[TcpRow] = []
    for c in _cells(text, len(TCP_FIELDS)):
        if not c[5].strip() and not c[6].strip():
            continue
        try:
            rows.append(
                TcpRow(
                    frame=int(c[0]),
                    src=c[1].strip(),
                    dst=c[2].strip(),
                    sport=_opt_int(c[3]),
                    dport=_opt_int(c[4]),
                    syn=_flag(c[5]),
                    ack=_flag(c[6]),
                )
            )
        except ValueError:
            continue
    return rows


def _first(cell: str) -> str:
    """First element of a possibly comma separated cell (ICMP errors embed a second header)."""
    return cell.split(",")[0].strip()


def _wire_transport(c: Sequence[str]) -> tuple[str, str, str]:
    """Pick the transport of one wire row and return it with its (source, destination) port cells."""
    if _is_icmp(c):
        return "", "", ""  # ICMP error: the port cells belong to the quoted packet, ignore them
    if _first(c[9]) or _first(c[10]):
        return "tcp", _first(c[9]), _first(c[10])
    if _first(c[11]) or _first(c[12]):
        return "udp", _first(c[11]), _first(c[12])
    return "", "", ""


def _is_icmp(c: Sequence[str]) -> bool:
    """True when the packet is an ICMP or ICMPv6 message."""
    return bool(_first(c[15]) or _first(c[16]))


def _wire_row(c: Sequence[str]) -> WireRow:
    """Convert one 21-cell line into a WireRow (raises ValueError on a bad number).

    An ICMP error repeats the headers of the packet that caused it, so its flags, stream, TLS and
    DNS cells describe that other packet; they are blanked so they can never count as this packet's.
    """
    transport, sport, dport = _wire_transport(c)
    quoted = _is_icmp(c)
    wire_len, cap_len = _opt_int(_first(c[1])), _opt_int(_first(c[2]))
    return WireRow(
        frame=int(c[0]),
        src=_first(c[4]) or _first(c[6]),
        dst=_first(c[5]) or _first(c[7]),
        transport=transport,
        sport=_opt_int(sport),
        dport=_opt_int(dport),
        stream=None if quoted else _opt_int(_first(c[8])),
        syn=False if quoted else _flag(_first(c[13])),
        ack=False if quoted else _flag(_first(c[14])),
        truncated=wire_len is not None and cap_len is not None and cap_len < wire_len,
        dropped=_opt_int(_first(c[3])) or 0,
        tls_types=() if quoted else _int_tuple(c[17]),
        ext_types=() if quoted else _int_tuple(c[18]),
        record_types=() if quoted else _int_tuple(c[19]),
        qnames=() if quoted else _str_tuple(c[20]),
    )


def parse_wire(text: str) -> list[WireRow]:
    """Parse `WIRE_FIELDS` rows of a whole capture; a line without a numeric frame number is dropped.

    Why: the DoT check must look at every packet (port 53 can show up anywhere), not only at one
    protocol, so this parser keeps all packets and records which transport each one used. A garbled
    line is skipped rather than guessed at, because a guess could hide or invent a leak.

    Owner: SV-Client · Task: T-064
    """
    rows: list[WireRow] = []
    for c in _cells(text, len(WIRE_FIELDS)):
        try:
            rows.append(_wire_row(c))
        except ValueError:
            continue
    return rows


# --------------------------------------------------------------------------- DNS helpers


def _key(name: str) -> str:
    """One spelling per DNS name: lower case, no trailing root dot."""
    return name.rstrip(".").lower()


def _same_name(left: str, right: str) -> bool:
    """Compare DNS names case-insensitively and ignore a trailing root dot."""
    return _key(left) == _key(right)


def _is_loopback_ip(address: str) -> bool:
    """True for a parseable loopback address."""
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def _is_unspecified(address: str) -> bool:
    """True for 0.0.0.0 or :: (any spelling of the all-zero address)."""
    try:
        return ipaddress.ip_address(address).is_unspecified
    except ValueError:
        return False


def _is_match(query: DnsRow, response: DnsRow) -> bool:
    """Does `query` belong to `response`? Same UDP flow (endpoints swapped), ID, name and type.

    Rows without UDP ports (DNS over TCP) never match: two blank ports must not look equal.
    """
    ports = (query.sport, query.dport, response.sport, response.dport)
    return (
        None not in ports
        and not query.qr
        and query.frame < response.frame
        and query.dns_id == response.dns_id
        and _same_name(query.qname, response.qname)
        and query.qtype == response.qtype
        and (query.src, query.sport) == (response.dst, response.dport)
        and (query.dst, query.dport) == (response.src, response.sport)
    )


def pair_dns(rows: Sequence[DnsRow]) -> list[Exchange]:
    """Pair each response with the nearest earlier query of the same flow, ID, name and type.

    Why: a DNS ID is only 16 bits and a capture holds many names, so reading a TTL or a flag from
    "some response" proves nothing. A response with no matching query stays unpaired and is
    ignored by every check.
    """
    exchanges: list[Exchange] = []
    for response in rows:
        if not response.qr:
            continue
        candidates = [q for q in rows if _is_match(q, response)]
        if candidates:
            exchanges.append(Exchange(max(candidates, key=lambda q: q.frame), response))
    return exchanges


def _on_loopback_53(exchange: Exchange) -> bool:
    """True when both packets travel between 127.0.0.1 and the proxy port 53."""
    q, r = exchange.query, exchange.response
    ends = (q.src, q.dst, r.src, r.dst)
    return all(e == LOOPBACK for e in ends) and q.dport == DNS_PORT and r.sport == DNS_PORT


def _exchanges_for(rows: Sequence[DnsRow], name: str, qtype: int | None = None) -> list[Exchange]:
    """Paired exchanges whose question is `name` (and `qtype`, when given)."""
    return [e for e in pair_dns(rows) if _same_name(e.query.qname, name) and (qtype is None or e.query.qtype == qtype)]


def _loopback_exchanges(rows: Sequence[DnsRow], name: str, qtype: int | None = None) -> list[Exchange]:
    """Like `_exchanges_for`, but only exchanges with the proxy on 127.0.0.1:53."""
    return [e for e in _exchanges_for(rows, name, qtype) if _on_loopback_53(e)]


def _no_evidence(check_name: str, rows: Sequence[object], what: str) -> Check:
    """INCONCLUSIVE verdict for "the wanted packet is not in the capture".

    Missing evidence is never a FAIL: FAIL is kept for a packet that contradicts the lab.
    """
    if not rows:
        return Check(check_name, Outcome.INCONCLUSIVE, "capture has no usable rows (empty or unreadable)")
    return Check(check_name, Outcome.INCONCLUSIVE, f"{what} not found")


def _unparsable(response: DnsRow) -> bool:
    """True when the answer records or the rcode could not be read reliably."""
    return response.answers is None or response.rcode is None


def _judge(
    check_name: str,
    exchanges: Sequence[Exchange],
    problems_of: Callable[[Exchange], list[str]],
    ok_detail: str,
) -> Check:
    """Combine one verdict from EVERY exchange: any problem fails, any unreadable one is unsure.

    Why every exchange: if the proxy leaked a real address even once for this name, the lab must
    not pass just because another reply was fine.
    """
    problems: list[str] = []
    unreadable = False
    for exchange in exchanges:
        if _unparsable(exchange.response):
            unreadable = True
        else:
            problems.extend(problems_of(exchange))
    if problems:
        return Check(check_name, Outcome.FAIL, "; ".join(problems))
    if unreadable:
        return Check(check_name, Outcome.INCONCLUSIVE, "answer records could not be lined up, not guessing")
    return Check(check_name, Outcome.PASS, ok_detail)


def _header_problems(response: DnsRow) -> list[str]:
    """Problems with the response code only (NOERROR is required)."""
    return [] if response.rcode == 0 else [f"rcode {response.rcode} is not NOERROR"]


def _answers_of(response: DnsRow, rtype: int) -> list[Record]:
    """The answer-section records of one type (additional records are never in `answers`)."""
    return [r for r in response.answers or () if r.rtype == rtype]


def _block_problems(exchange: Exchange, name: str, qtype: int) -> list[str]:
    """List what is wrong with one exchange as an L1 blocked reply (empty list means all good)."""
    r = exchange.response
    problems = _header_problems(r)
    problems += [label for ok, label in ((r.rd, "RD=0"), (r.ra, "RA=0"), (not r.aa, "AA=1")) if not ok]
    records = _answers_of(r, qtype)
    if not records:
        problems.append("no answer record of the asked type")
    for rec in records:
        if not _same_name(rec.owner, name):
            problems.append(f"answer owner {rec.owner} is not {name}")
        if not _is_unspecified(rec.data):
            problems.append(f"answer {rec.data} is not the sinkhole address")
        if rec.ttl != BLOCK_TTL:
            problems.append(f"TTL {rec.ttl} is not {BLOCK_TTL}")
    return problems


# --------------------------------------------------------------------------- the labs


def check_l1(rows: Sequence[DnsRow], name: str, qtype: int) -> Check:
    """L1: `name` got a blocked reply on 127.0.0.1:53 (QR=1 RD=1 RA=1 AA=0, NOERROR, TTL 60).

    Every fact is read from the answer section of the response that is paired with the query for
    `name`, so an unrelated TTL-60 record in another packet, or an address in the additional
    section, cannot make this pass. Every paired exchange for the name must be clean.

    Owner: SV-Client · Task: T-056
    """
    exchanges = _loopback_exchanges(rows, name, qtype)
    if not exchanges:
        return _no_evidence("l1", rows, f"a paired query/response for {name} on 127.0.0.1:53")
    return _judge(
        "l1",
        exchanges,
        lambda e: _block_problems(e, name, qtype),
        f"{name}: blocked reply with TTL {BLOCK_TTL} on loopback ({len(exchanges)} exchange(s))",
    )


def _to_upstream(row: DnsRow) -> bool:
    """A query sent to a resolver off the PC: not a reply, to port 53, any source port.

    A loopback destination is just the child talking to our own proxy, and a blank destination
    means the packet was IPv6 (these fields only read IPv4), so neither is upstream evidence.
    L2 and L3 share this test, so both labs agree on which packets are upstream queries.
    """
    return not row.qr and row.dport == DNS_PORT and bool(row.dst) and not _is_loopback_ip(row.dst)


def _is_outbound(row: DnsRow) -> bool:
    """A well-formed upstream query: sent upstream from an ephemeral port (not 53)."""
    return _to_upstream(row) and row.sport is not None and row.sport != DNS_PORT


def _upstream_queries(rows: Sequence[DnsRow], name: str) -> list[DnsRow]:
    """All query rows (QR=0) for `name`, whatever their direction."""
    return [r for r in rows if not r.qr and _same_name(r.qname, name)]


def _l2_one(loopback: Sequence[DnsRow], upstream: Sequence[DnsRow], name: str) -> Check:
    """L2 verdict for a single name (ports are listed, not graded for randomness)."""
    if not _loopback_exchanges(loopback, name):
        return Check("l2", Outcome.INCONCLUSIVE, f"{name}: no paired exchange on 127.0.0.1:53")
    queries = _upstream_queries(upstream, name)
    # Check the violation first, as `_judge` does: one good query must not hide a bad one.
    if any(_to_upstream(q) and q.sport == DNS_PORT for q in queries):
        return Check("l2", Outcome.FAIL, f"{name}: upstream query was sent from source port 53")
    ports = sorted({q.sport for q in queries if _is_outbound(q) and q.sport is not None})
    if ports:
        return Check("l2", Outcome.PASS, f"{name}: upstream source ports {', '.join(map(str, ports))}")
    if any(not q.dst for q in queries):
        return Check("l2", Outcome.INCONCLUSIVE, f"{name}: upstream query has no IPv4 destination (IPv6?)")
    return Check("l2", Outcome.INCONCLUSIVE, f"{name}: no outbound upstream query (maybe cached, or wrong capture)")


def check_l2(
    loopback: Sequence[DnsRow],
    upstream: Sequence[DnsRow],
    name: str,
    names: Sequence[str] | None = None,
) -> Check:
    """L2: each fresh name appears on loopback AND leaves the PC as a query from a non-53 port.

    Pass more names through `names` to check several; the worst result wins and the detail lists
    the observed source ports of every name. We only list ports: a handful of queries cannot
    prove the operating system randomizes them, so nothing here grades randomness.

    Owner: SV-Client · Task: T-056
    """
    results = [_l2_one(loopback, upstream, n) for n in [name, *(names or ())]]
    outcome = overall(results)
    return Check("l2", outcome, "; ".join(r.detail for r in results))


def _cname_chain(response: DnsRow, start: str) -> tuple[list[str] | None, str]:
    """Follow the CNAME records of the answer section from `start`: (names in order, problem).

    Why: a SafeSearch target may itself be an alias. `strict.bing.com` answers with two more
    CNAMEs to a CDN host, and only that last name owns the address. The last name is None, with
    the reason, when the chain is not a single path: a name seen twice is a loop, and a name
    with two different CNAMEs is ambiguous (RFC 2181 section 10.1 allows one per name).
    """
    cnames = _answers_of(response, QTYPE_CNAME)
    chain = [_key(start)]
    while hops := {_key(c.data) for c in cnames if _same_name(c.owner, chain[-1])}:
        if len(hops) > 1:
            return None, f"{chain[-1]} has more than one CNAME ({', '.join(sorted(hops))})"
        (hop,) = hops
        if hop in chain:
            return None, f"the CNAME records after {start} form a loop"
        chain.append(hop)
    return chain, ""


def _address_records(response: DnsRow) -> list[Record]:
    """Every A and AAAA record of the answer section."""
    return _answers_of(response, QTYPE_A) + _answers_of(response, QTYPE_AAAA)


def _safesearch_problems(exchange: Exchange, name: str, target: str) -> list[str]:
    """Problems with one loopback reply as a SafeSearch rewrite of `name` to `target`."""
    r = exchange.response
    qtype = exchange.query.qtype or 0
    problems = _header_problems(r)
    rewrites = {_key(c.data) for c in _answers_of(r, QTYPE_CNAME) if _same_name(c.owner, name)}
    if rewrites != {_key(target)}:
        problems.append(f"the answer section must hold exactly one CNAME from {name}, to {target}")
    chain, chain_problem = _cname_chain(r, target)
    if chain is None:
        return [*problems, chain_problem]
    end, aliases = chain[-1], {_key(name), *chain[:-1]}
    # A name that owns a CNAME owns no other data (RFC 2181 section 10.1).
    problems += [
        f"alias {a.owner} also owns the address {a.data}" for a in _address_records(r) if _key(a.owner) in aliases
    ]
    if not any(_same_name(a.owner, end) for a in _answers_of(r, qtype)):
        via = "" if _same_name(end, target) else f" (followed the CNAME chain from {target} to {end})"
        problems.append(f"no type {qtype} answer owned by {end}{via}")
    return problems


def _l3_upstream(upstream: Sequence[DnsRow], name: str, target: str) -> Check:
    """The upstream half of L3: asks for `target` (A/AAAA), never for `name` (A/AAAA)."""
    queries = [r for r in upstream if not r.qr]
    if not queries:
        return Check("l3", Outcome.INCONCLUSIVE, "upstream capture has no DNS query, absence cannot be proven")
    address_types = (QTYPE_A, QTYPE_AAAA)
    named = [q for q in _upstream_queries(upstream, name) if q.qtype in address_types]
    if any(_to_upstream(q) for q in named):
        return Check("l3", Outcome.FAIL, f"upstream still asked an A/AAAA question for {name}")
    targeted = [q for q in _upstream_queries(upstream, target) if q.qtype in address_types]
    if not any(_is_outbound(q) for q in targeted):
        return Check("l3", Outcome.INCONCLUSIVE, f"no outbound A/AAAA query for {target} (maybe cached)")
    if any(not q.dst for q in named):
        return Check("l3", Outcome.INCONCLUSIVE, f"a query for {name} has no IPv4 destination (IPv6?)")
    return Check("l3", Outcome.PASS, f"upstream asked for {target} only, never for {name}")


def check_l3(loopback: Sequence[DnsRow], upstream: Sequence[DnsRow], name: str, target: str) -> Check:
    """L3: loopback replies are CNAME `target` + its address; upstream asks for `target`, not `name`.

    Every paired A or AAAA exchange for `name` on 127.0.0.1:53 must carry the CNAME and an address
    of the same type owned by `target`. Other query types (for example HTTPS, type 65) are ignored
    on both sides because they return no address.

    Owner: SV-Client · Task: T-056
    """
    exchanges = [e for e in _loopback_exchanges(loopback, name) if e.query.qtype in (QTYPE_A, QTYPE_AAAA)]
    if not exchanges:
        return _no_evidence("l3", loopback, f"a paired A/AAAA query/response for {name} on 127.0.0.1:53")
    reply = _judge("l3", exchanges, lambda e: _safesearch_problems(e, name, target), "")
    if reply.outcome is not Outcome.PASS:
        return reply
    return _l3_upstream(upstream, name, target)


def _candidate_requests(rows: Sequence[ArpRow], gateway_ip: str, client_ip: str | None) -> list[ArpRow]:
    """Who-has requests for the gateway that a real client could have sent.

    A gratuitous request (sender is the gateway itself) or an ARP probe (sender 0.0.0.0) asks
    nothing of the gateway, so neither counts. With `client_ip`, only that host's requests do.
    """
    return [
        r
        for r in rows
        if r.opcode == 1
        and r.dst_ip == gateway_ip
        and r.src_ip not in {gateway_ip, UNSPECIFIED_IPV4}
        and (client_ip is None or r.src_ip == client_ip)
    ]


def _gateway_replies(rows: Sequence[ArpRow], gateway_ip: str, request: ArpRow) -> list[ArpRow]:
    """Replies from the gateway after `request`, leaving out gratuitous ones (target is the gateway or 0.0.0.0)."""
    return [
        r
        for r in rows
        if r.opcode == 2
        and r.src_ip == gateway_ip
        and r.frame > request.frame
        and r.dst_ip not in {gateway_ip, UNSPECIFIED_IPV4}
    ]


def _is_good_reply(reply: ArpRow, request: ArpRow) -> bool:
    """A unicast reply to the requester: Ethernet destination, target MAC and target IP all match."""
    return reply.eth_dst == request.src_mac and reply.dst_mac == request.src_mac and reply.dst_ip == request.src_ip


def _is_addressed_to(reply: ArpRow, request: ArpRow) -> bool:
    """Does the reply point at the requester by IP, target MAC or Ethernet destination?"""
    return request.src_ip == reply.dst_ip or request.src_mac in {reply.dst_mac, reply.eth_dst}


def check_l8(rows: Sequence[ArpRow], gateway_ip: str, client_ip: str | None = None) -> Check:
    """L8: a broadcast who-has for the gateway, then the gateway's unicast reply to that requester.

    Pass `client_ip` to accept only that host's request and reply. Other ARP traffic, gratuitous
    ARP and probes are ignored. A missing request or reply (including someone else's reply) is
    INCONCLUSIVE. FAIL is for a reply that answers our request but is wrongly addressed (wrong
    MAC, wrong IP, or an Ethernet destination that is not the requester), and for a request that
    is not a broadcast.

    Owner: SV-Client · Task: T-056
    """
    if not rows:
        return Check("l8", Outcome.INCONCLUSIVE, "capture has no ARP packets")
    candidates = _candidate_requests(rows, gateway_ip, client_ip)
    broadcasts = [r for r in candidates if r.eth_dst == BROADCAST_MAC]
    wrong = False
    for req in broadcasts:
        for reply in _gateway_replies(rows, gateway_ip, req):
            if _is_good_reply(reply, req):
                detail = f"request frame {req.frame} (broadcast), reply frame {reply.frame} from {reply.src_mac}"
                return Check("l8", Outcome.PASS, detail)
            wrong = wrong or _is_addressed_to(reply, req)
    if wrong:
        return Check("l8", Outcome.FAIL, "the gateway reply to the request is not a unicast reply to the requester")
    if candidates and not broadcasts:
        return Check("l8", Outcome.FAIL, f"request for {gateway_ip} is not a broadcast (neighbour entry not cleared?)")
    return Check("l8", Outcome.INCONCLUSIVE, f"no broadcast request with its own reply for {gateway_ip}")


def _sinkhole_problems(exchange: Exchange, host: str) -> list[str]:
    """Problems with one reply as an L9a sinkhole: NOERROR, no CNAME, every address all-zero.

    The query type decides the record type: A answers must be 0.0.0.0, AAAA answers ::.
    """
    problems = _header_problems(exchange.response)
    qtype = exchange.query.qtype or QTYPE_A
    if not any(_same_name(r.owner, host) for r in _answers_of(exchange.response, qtype)):
        problems.append(f"no type {qtype} answer owned by {host}")
    if _answers_of(exchange.response, QTYPE_CNAME):
        problems.append(f"the reply for {host} holds a CNAME, which a sinkhole never does")
    # Every address counts, whatever its owner or family: any of them is usable by the client.
    addresses = _address_records(exchange.response)
    problems += [f"{r.owner} answered {r.data}, not the sinkhole" for r in addresses if not _is_unspecified(r.data)]
    return problems


def check_l9a(rows: Sequence[DnsRow], host: str) -> Check:
    """L9a: every paired reply for `host` on 127.0.0.1:53 is a sinkhole (A 0.0.0.0, and AAAA :: if asked).

    Only the address is graded here (flags and TTL belong to L1), so no connection is attempted.

    Owner: SV-Client · Task: T-056
    """
    a_exchanges = _loopback_exchanges(rows, host, QTYPE_A)
    # The script asks for A only, but if the capture also holds an AAAA exchange it must be :: too.
    exchanges = a_exchanges + _loopback_exchanges(rows, host, QTYPE_AAAA)
    verdict = _judge("l9a", exchanges, lambda e: _sinkhole_problems(e, host), f"{host} answers 0.0.0.0 (sinkholed)")
    # A usable address is a FAIL on its own; otherwise the A exchange is the evidence we need.
    if verdict.outcome is Outcome.FAIL or a_exchanges:
        return verdict
    return _no_evidence("l9a", rows, f"a paired A query/response for {host} on 127.0.0.1:53")


def _syn_acks(rows: Sequence[TcpRow], ip: str, port: int) -> list[TcpRow]:
    """SYN-ACK packets (syn=1, ack=1) coming back from ip:port."""
    return [r for r in rows if r.syn and r.ack and r.src == ip and r.sport == port]


def _flow_acked(rows: Sequence[TcpRow], syn: TcpRow, synack: TcpRow, ip: str, port: int) -> bool:
    """Is there a final ACK (syn=0, ack=1) from the SYN's flow to ip:port after the SYN-ACK?"""
    return any(
        not r.syn
        and r.ack
        and (r.src, r.sport, r.dst, r.dport) == (syn.src, syn.sport, ip, port)
        and r.frame > synack.frame
        for r in rows
    )


def _complete_handshake(rows: Sequence[TcpRow], ip: str, port: int) -> bool:
    """Does one flow show SYN, then the matching SYN-ACK, then the final ACK (three-way handshake)?

    The SYN-ACK must go back to the SYN's own source address and port, and each packet must have
    a higher frame number than the one before. A SYN-ACK for some other flow does not count.
    """
    syns = [r for r in rows if r.syn and not r.ack and r.dst == ip and r.dport == port]
    for syn in syns:
        for synack in _syn_acks(rows, ip, port):
            answers_syn = (synack.dst, synack.dport) == (syn.src, syn.sport) and synack.frame > syn.frame
            if answers_syn and _flow_acked(rows, syn, synack, ip, port):
                return True
    return False


def _packets_for(rows: Sequence[TcpRow], ip: str, port: int) -> list[TcpRow]:
    """Every packet to or from ip:port, whatever its flags."""
    return [r for r in rows if (r.dst, r.dport) == (ip, port) or (r.src, r.sport) == (ip, port)]


def check_l9b(
    blocked: Sequence[TcpRow], control: Sequence[TcpRow], ip: str, port: int, blocked_curl_exit: int
) -> Check:
    """L9b: nothing for ip:port in the blocked capture and curl failed; the control run completes.

    A Windows Defender Firewall outbound block is enforced when the program calls connect(), so
    the blocked run must put NO packet for ip:port on the wire. Any packet to or from it, in any
    direction, means the connection was not stopped on the host and fails (a SYN-ACK adds the hint
    that the address list may be stale; see the L9b notes in the lab guide). A curl exit code of 0 also fails,
    and any exit code other than 7 (could not connect) is inconclusive. The
    control run on the same adapter must show a complete handshake (SYN, SYN-ACK to the same flow,
    ACK): it proves the capture can see this traffic, so an empty blocked capture means something.

    Owner: SV-Client · Task: T-056
    """
    target = f"{ip}:{port}"
    seen = _packets_for(blocked, ip, port)
    if seen:
        detail = f"traffic to/from {target} was seen in the blocked run: the connection was not stopped on the host"
        if _syn_acks(blocked, ip, port):
            detail += f"; {target} is not covered by the firewall rules (the list may be stale, see the L9b notes)"
        return Check("l9b", Outcome.FAIL, detail)
    if blocked_curl_exit == 0:
        return Check("l9b", Outcome.FAIL, f"curl exit 0: the request to {target} succeeded, so it was not blocked")
    if blocked_curl_exit != CURL_CONNECT_REFUSED:
        detail = f"curl exit {blocked_curl_exit} is not 7 (could not connect), so it proves nothing about the firewall"
        return Check("l9b", Outcome.INCONCLUSIVE, detail)
    if not _complete_handshake(control, ip, port):
        detail = f"control capture has no complete handshake (SYN, SYN-ACK, ACK of one flow) with {target}"
        return Check("l9b", Outcome.INCONCLUSIVE, detail)
    return Check("l9b", Outcome.PASS, f"curl exit {blocked_curl_exit}, no packet for {target}, control handshake works")


def _same_ip(left: str, right: str) -> bool:
    """Compare two addresses by value: `2001:0DB8::53` equals `2001:db8::53`, and a `%12` zone is ignored.

    Why: tshark prints an IPv6 address in its short lower-case form, while the operator may type it
    in any legal spelling or with a link-local zone id, and a plain string compare would then miss
    the resolver and report a false leak or a false INCONCLUSIVE. Text that is not an address falls
    back to a case-insensitive string compare.
    """
    try:
        return ipaddress.ip_address(left.split("%")[0]) == ipaddress.ip_address(right.split("%")[0])
    except ValueError:
        return left.lower() == right.lower()


def _canonical(address: str, resolver_ip: str) -> str:
    """Spell the resolver address exactly like the argument, so the shared handshake helper matches it."""
    return resolver_ip if _same_ip(address, resolver_ip) else address


def _tcp_by_stream(rows: Sequence[WireRow], resolver_ip: str) -> dict[int | None, list[TcpRow]]:
    """Group the TCP packets by their `tcp.stream` number, with the resolver spelled as given."""
    streams: dict[int | None, list[TcpRow]] = {}
    for r in rows:
        if r.transport != "tcp":
            continue
        tcp = TcpRow(
            r.frame, _canonical(r.src, resolver_ip), _canonical(r.dst, resolver_ip), r.sport, r.dport, r.syn, r.ack
        )
        streams.setdefault(r.stream, []).append(tcp)
    return streams


def _handshake_streams(rows: Sequence[WireRow], resolver_ip: str) -> set[int | None]:
    """Stream numbers that show a complete three-way handshake with resolver_ip:853 on their own."""
    return {
        stream
        for stream, packets in _tcp_by_stream(rows, resolver_ip).items()
        if _complete_handshake(packets, resolver_ip, DOT_PORT)
    }


def _port_53_leaks(rows: Sequence[WireRow], resolver_ip: str) -> list[WireRow]:
    """Packets sent TO port 53 by something that is not the resolver and is not on loopback."""
    return [
        r
        for r in rows
        if r.transport in {"tcp", "udp"}
        and r.dport == DNS_PORT
        and not _is_loopback_ip(r.src)
        and not _is_loopback_ip(r.dst)
        and not _same_ip(r.src, resolver_ip)
    ]


def _readable_questions(rows: Sequence[WireRow], name: str) -> list[WireRow]:
    """Packets off the loopback that carry the name as a plain-text DNS question."""
    return [
        r
        for r in rows
        if not _is_loopback_ip(r.src) and not _is_loopback_ip(r.dst) and any(_same_name(q, name) for q in r.qnames)
    ]


def _client_hellos(rows: Sequence[WireRow], resolver_ip: str) -> list[WireRow]:
    """TLS ClientHello packets sent to resolver_ip:853."""
    return [r for r in rows if TLS_CLIENT_HELLO in r.tls_types and _same_ip(r.dst, resolver_ip) and r.dport == DOT_PORT]


def _frames(rows: Sequence[WireRow]) -> str:
    """List up to three frame numbers for a message."""
    return ", ".join(str(r.frame) for r in rows[:3])


def _log_lines(log: Sequence[str], transport: str, name: str, qtypes: frozenset[str]) -> list[str]:
    """Resolver log lines of exactly the form `QUERY <transport> <name> <type>` for this name.

    Any other shape (a missing or extra token, a query type outside `qtypes`) is not counted, so a
    stray line can neither prove a DoT query nor accuse a UDP one.
    """
    found = []
    for line in log:
        parts = line.split()
        if len(parts) == 4 and parts[:2] == ["QUERY", transport] and _same_name(parts[2], name) and parts[3] in qtypes:
            found.append(line)
    return found


def _l2dot_failure(rows: Sequence[WireRow], resolver_ip: str, name: str, log: Sequence[str] | None) -> str | None:
    """The first contradicted fact, or None. Packet facts come first, then the resolver log."""
    leaks = _port_53_leaks(rows, resolver_ip)
    if leaks:
        return f"port-53 traffic left the PC (frame {_frames(leaks)}): strict must never use port 53"
    readable = _readable_questions(rows, name)
    if readable:
        return f"the question for {name} is readable in clear text (frame {_frames(readable)})"
    for hello in _client_hellos(rows, resolver_ip):
        if TLS_EXT_SERVER_NAME in hello.ext_types:
            return f"the ClientHello in frame {hello.frame} carries a server_name (SNI) extension; the agent sends none"
    if log is not None and _log_lines(log, "udp", name, UDP_LOG_TYPES):
        return f"the resolver received {name} over UDP, not DoT"
    return None


def _app_data_streams(rows: Sequence[WireRow], resolver_ip: str) -> set[int | None]:
    """Streams where the client AND the resolver each sent at least one TLS application-data record."""
    to_resolver = {
        r.stream
        for r in rows
        if TLS_APPLICATION_DATA in r.record_types and _same_ip(r.dst, resolver_ip) and r.dport == DOT_PORT
    }
    from_resolver = {
        r.stream
        for r in rows
        if TLS_APPLICATION_DATA in r.record_types and _same_ip(r.src, resolver_ip) and r.sport == DOT_PORT
    }
    return to_resolver & from_resolver


def _connection_gap(rows: Sequence[WireRow], resolver_ip: str) -> str | None:
    """Why no single connection proves the DoT exchange, or None when one connection does.

    The connection must show the full handshake, a ClientHello, and encrypted data both ways: a
    handshake alone could be a probe that was reset before the query was ever sent.
    """
    target = f"{resolver_ip}:{DOT_PORT}"
    handshakes = _handshake_streams(rows, resolver_ip)
    hellos = _client_hellos(rows, resolver_ip)
    if not handshakes:
        return (
            f"no complete TCP handshake with {target}: start the capture before the first query, "
            "on the adapter that carries the lab network"
        )
    if not hellos:
        return f"no TLS ClientHello to {target}"
    both = handshakes & {h.stream for h in hellos}
    if not both:
        return f"no single TCP connection to {target} shows both the handshake and the ClientHello"
    if not both & _app_data_streams(rows, resolver_ip):
        return (
            f"the TLS connection to {target} carried no application data both ways (reset or closed before the query)"
        )
    return None


def _l2dot_evidence(rows: Sequence[WireRow], resolver_ip: str, name: str, log: Sequence[str]) -> Check:
    """With nothing contradicted, demand the positive proof, or say what is missing (INCONCLUSIVE)."""
    gap = _connection_gap(rows, resolver_ip)
    if gap:
        return Check("l2dot", Outcome.INCONCLUSIVE, gap)
    if not _log_lines(log, "dot", name, DOT_LOG_TYPES):
        detail = (
            f"the resolver log does not show {name} (type A) over DoT "
            "(wrong name, wrong log file, or the query went elsewhere)"
        )
        return Check("l2dot", Outcome.INCONCLUSIVE, detail)
    detail = (
        f"{resolver_ip}:{DOT_PORT} full TCP handshake, TLS ClientHello without SNI and encrypted data both ways "
        f"on one connection, no port-53 packet, no readable question, resolver logged {name} over DoT"
    )
    return Check("l2dot", Outcome.PASS, detail)


def _incomplete_capture(rows: Sequence[WireRow]) -> Check | None:
    """INCONCLUSIVE when the capture lost data: frames cut by a snaplen, or packets the tool dropped.

    Why: a missing or shortened packet could be exactly the one that carries a port-53 leak, so
    "I saw no leak" means nothing on such a capture.
    """
    cut = sum(1 for r in rows if r.truncated)
    if cut:
        detail = (
            f"the capture cut {cut} frame(s) short (snaplen): a cut packet could hide a port-53 leak; "
            "capture full frames"
        )
        return Check("l2dot", Outcome.INCONCLUSIVE, detail)
    dropped = sum(r.dropped for r in rows)
    if dropped:
        detail = f"the capture reports {dropped} dropped packet(s): a dropped packet could hide a port-53 leak"
        return Check("l2dot", Outcome.INCONCLUSIVE, detail)
    return None


def check_l2dot(
    rows: Sequence[WireRow],
    resolver_ip: str,
    name: str,
    resolver_log: Sequence[str] | None,
    *,
    log_path: str = "",
) -> Check:
    """L2dot: the upstream question goes inside TLS to resolver_ip:853 and never on port 53.

    A contradiction is a FAIL and wins over everything else, because a leak is a leak even when
    the capture is also incomplete: a packet sent to port 53 by anything but the resolver (ICMP
    errors are skipped, their ports belong to the packet they quote), the name readable in a
    packet, a ClientHello that carries the server_name extension, or the resolver logging the name
    over UDP (type A or AAAA). The extension is only looked up by its type number, never by its
    text, so the host name is never copied into the report.

    Without a contradiction we still need positive proof, otherwise the result is INCONCLUSIVE.
    First the capture must be complete: a frame cut short by a small snaplen, or a packet the
    capture tool dropped, could hide a port-53 leak. Then the resolver log must have been readable.
    Then ONE TCP connection (one `tcp.stream`) to the resolver must show the full three-way
    handshake (so the capture really started before the connection), a TLS ClientHello, and TLS
    application data from both sides (so the query really flowed and was answered). Last, the
    resolver's own log must show the name over DoT with type A, so the encrypted bytes really
    carried that question. An empty capture therefore never passes.

    Owner: SV-Client · Task: T-064
    """
    failure = _l2dot_failure(rows, resolver_ip, name, resolver_log)
    if failure:
        return Check("l2dot", Outcome.FAIL, failure)
    incomplete = _incomplete_capture(rows)
    if incomplete:
        return incomplete
    if resolver_log is None:
        return Check("l2dot", Outcome.INCONCLUSIVE, f"cannot read the resolver log {log_path}".rstrip())
    return _l2dot_evidence(rows, resolver_ip, name, resolver_log)


# --------------------------------------------------------------------------- tshark runner


@dataclass(frozen=True)
class RunResult:
    """What a runner returns: the field text, or an error message when tshark could not run."""

    text: str = ""
    error: str = ""


Runner = Callable[[str, Sequence[str]], RunResult]


def _find_tshark() -> str | None:
    """Locate tshark on PATH, then in the default Windows install folder."""
    found = shutil.which("tshark")
    if found:
        return found
    return str(WINDOWS_TSHARK) if WINDOWS_TSHARK.exists() else None


def default_runner(pcap_path: str, fields: Sequence[str]) -> RunResult:
    """Run `tshark -r <file> -n -T fields` and return its text.

    The command is an argument list and never goes through a shell, so a file name cannot be
    interpreted as a command. `-n` turns off name resolution so reading a capture never sends
    DNS queries, and the output is decoded as UTF-8 with replacement so odd bytes cannot crash us.
    A missing tshark, a failure or a timeout becomes an error message
    (the caller reports INCONCLUSIVE), never a crash and never a pass.
    """
    tshark = _find_tshark()
    if tshark is None:
        return RunResult(error="tshark was not found; install Wireshark or add tshark to PATH")
    args = [tshark, "-r", pcap_path, "-n"]
    # Reassemble TCP so a ClientHello or DNS message split over several segments is seen whole.
    args += ["-o", "tcp.desegment_tcp_streams:TRUE", "-o", "tcp.reassemble_out_of_order:TRUE"]
    args += ["-o", "tls.desegment_ssl_records:TRUE"]
    args += ["-T", "fields"]
    args += ["-E", "separator=/t", "-E", "occurrence=a", "-E", "header=n"]
    for field in fields:
        args += ["-e", field]
    try:
        done = subprocess.run(  # noqa: S603 - argument list, no shell
            args,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=TSHARK_TIMEOUT_SEC,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return RunResult(error=f"tshark timed out after {TSHARK_TIMEOUT_SEC}s on {pcap_path}")
    except OSError as exc:
        return RunResult(error=f"tshark could not start: {exc}")
    if done.returncode != 0:
        return RunResult(error=f"tshark failed on {pcap_path}: {done.stderr.strip()}")
    return RunResult(text=done.stdout)


# --------------------------------------------------------------------------- resolver log


def read_resolver_log(path: str) -> list[str] | None:
    """Read the lab resolver's log as text lines, or None when the file cannot be read.

    Why: the log is often made on Windows, where PowerShell 5.1 `Tee-Object` and `>` write UTF-16
    with a byte order mark, so reading it as UTF-8 would give garbage and a false INCONCLUSIVE. We
    look at the first bytes (the BOM) to choose the decoding; no BOM means plain UTF-8.

    Owner: SV-Client · Task: T-064
    """
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    elif data.startswith(b"\xef\xbb\xbf"):
        text = data.decode("utf-8-sig", errors="replace")
    else:
        text = data.decode("utf-8", errors="replace")
    return text.splitlines()


# --------------------------------------------------------------------------- CLI


def _parser() -> argparse.ArgumentParser:
    """Build the sub-command parser (one sub-command per lab)."""
    p = argparse.ArgumentParser(description="Check saved Wireshark lab captures (T-056).")
    sub = p.add_subparsers(dest="lab", required=True)
    l1 = sub.add_parser("l1", help="blocked reply on loopback")
    l1.add_argument("--loopback", required=True)
    l1.add_argument("--name", required=True)
    l1.add_argument("--qtype", choices=("A", "AAAA"), default="A")
    l2 = sub.add_parser("l2", help="query leaves the PC from a non-53 port")
    l2.add_argument("--loopback", required=True)
    l2.add_argument("--upstream", required=True)
    l2.add_argument("--name", required=True, action="append", help="repeat for several names")
    l3 = sub.add_parser("l3", help="SafeSearch CNAME")
    l3.add_argument("--loopback", required=True)
    l3.add_argument("--upstream", required=True)
    l3.add_argument("--name", required=True)
    l3.add_argument("--target", required=True)
    l8 = sub.add_parser("l8", help="ARP request and reply for the gateway")
    l8.add_argument("--capture", required=True)
    l8.add_argument("--gateway", required=True)
    l8.add_argument("--client-ip", default=None, help="only accept this host's request and reply")
    l9a = sub.add_parser("l9a", help="DoH host sinkholed at the DNS layer")
    l9a.add_argument("--loopback", required=True)
    l9a.add_argument("--host", required=True)
    l9b = sub.add_parser("l9b", help="DoH blocked at the firewall")
    l9b.add_argument("--blocked", required=True)
    l9b.add_argument("--control", required=True)
    l9b.add_argument("--ip", required=True)
    l9b.add_argument("--port", type=int, default=443)
    l9b.add_argument(
        "--blocked-curl-exit", type=int, required=True, help="curl exit code of the blocked run (write it down)"
    )
    l2dot = sub.add_parser("l2dot", help="upstream DNS inside TLS on 853, never on port 53 (T-064)")
    l2dot.add_argument("--capture", required=True)
    l2dot.add_argument("--resolver-ip", required=True)
    l2dot.add_argument("--name", required=True)
    l2dot.add_argument("--resolver-log", required=True, help="the lab resolver's output saved to a file")
    return p


def _run_l2dot(args: argparse.Namespace, runner: Runner) -> Check:
    """Read the capture and the resolver log, then run the L2dot check."""
    res = runner(args.capture, WIRE_FIELDS)
    failed = _failed_run(res)
    if failed:
        return failed
    # A log that cannot be read is passed on as None: the packet facts are still judged first, so
    # a missing log can never hide a port-53 leak.
    log = read_resolver_log(args.resolver_log)
    return check_l2dot(parse_wire(res.text), args.resolver_ip, args.name, log, log_path=args.resolver_log)


def _run_lab(args: argparse.Namespace, runner: Runner) -> Check:
    """Read the needed captures through `runner` and run the chosen lab check."""
    if args.lab == "l8":
        res = runner(args.capture, ARP_FIELDS)
        return _failed_run(res) or check_l8(parse_arp(res.text), args.gateway, args.client_ip)
    if args.lab == "l2dot":
        return _run_l2dot(args, runner)
    if args.lab == "l9b":
        blocked, control = runner(args.blocked, TCP_FIELDS), runner(args.control, TCP_FIELDS)
        return (
            _failed_run(blocked)
            or _failed_run(control)
            or check_l9b(parse_tcp(blocked.text), parse_tcp(control.text), args.ip, args.port, args.blocked_curl_exit)
        )
    loop = runner(args.loopback, DNS_FIELDS)
    up = runner(args.upstream, DNS_FIELDS) if hasattr(args, "upstream") else RunResult()
    failed = _failed_run(loop) or _failed_run(up)
    if failed:
        return failed
    rows, up_rows = parse_dns(loop.text), parse_dns(up.text)
    if args.lab == "l1":
        return check_l1(rows, args.name, QTYPE_AAAA if args.qtype == "AAAA" else QTYPE_A)
    if args.lab == "l2":
        return check_l2(rows, up_rows, args.name[0], args.name[1:])
    if args.lab == "l3":
        return check_l3(rows, up_rows, args.name, args.target)
    return check_l9a(rows, args.host)


def _failed_run(result: RunResult) -> Check | None:
    """Turn a runner error into an INCONCLUSIVE check; None when the run was fine."""
    if result.error:
        return Check("tshark", Outcome.INCONCLUSIVE, result.error)
    return None


def main(argv: Sequence[str], runner: Runner = default_runner) -> int:
    """Run one lab check, print the verdict and return its exit code (0 pass, 1 fail, 2 inconclusive).

    `runner` is injected so tests can supply canned text instead of running `tshark`.

    Owner: SV-Client · Task: T-056
    """
    args = _parser().parse_args(argv)
    checks = [_run_lab(args, runner)]
    print(render(checks))
    return overall(checks).value


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
