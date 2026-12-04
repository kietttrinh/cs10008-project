"""Check saved packet captures for the Wireshark labs L1-L3, L8 and L9 (F2.3, F2.5, F2.6).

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
    "dns.qry.name",
    "dns.qry.type",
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

QTYPE_A = 1
QTYPE_CNAME = 5
QTYPE_AAAA = 28
BLOCK_TTL = 60
DNS_PORT = 53
LOOPBACK = "127.0.0.1"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
MIN_SYN_RETRIES = 2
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
class DnsRow:
    """One DNS packet. Multi-valued answer cells become tuples, parallel by position."""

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
    qname: str
    qtype: int | None
    resp_types: tuple[int, ...]
    resp_ttls: tuple[int, ...]
    a: tuple[str, ...]
    aaaa: tuple[str, ...]
    cname: tuple[str, ...]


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


def parse_dns(text: str) -> list[DnsRow]:
    """Parse `DNS_FIELDS` rows. Malformed lines and packets that are not DNS are dropped."""
    rows: list[DnsRow] = []
    for c in _cells(text, len(DNS_FIELDS)):
        if not c[5].strip():
            continue  # no dns.id: this packet is not DNS (tshark prints a blank row for it)
        try:
            rows.append(
                DnsRow(
                    frame=int(c[0]),
                    src=c[1].strip(),
                    dst=c[2].strip(),
                    sport=_opt_int(c[3]),
                    dport=_opt_int(c[4]),
                    dns_id=c[5].strip().lower(),
                    qr=_flag(c[6]),
                    rd=_flag(c[7]),
                    ra=_flag(c[8]),
                    aa=_flag(c[9]),
                    qname=c[10].split(",")[0].strip(),
                    qtype=_first_int(c[11]),
                    resp_types=_int_tuple(c[12]),
                    resp_ttls=_int_tuple(c[13]),
                    a=_str_tuple(c[14]),
                    aaaa=_str_tuple(c[15]),
                    cname=_str_tuple(c[16]),
                )
            )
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


# --------------------------------------------------------------------------- DNS helpers


def _same_name(left: str, right: str) -> bool:
    """Compare DNS names case-insensitively and ignore a trailing root dot."""
    return left.rstrip(".").lower() == right.rstrip(".").lower()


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
    """Does `query` belong to `response`? Same flow (endpoints swapped), ID, name and type."""
    return (
        not query.qr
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


def _exchanges_for(rows: Sequence[DnsRow], name: str, qtype: int | None = None) -> list[Exchange]:
    """Paired exchanges whose question is `name` (and `qtype`, when given)."""
    return [e for e in pair_dns(rows) if _same_name(e.query.qname, name) and (qtype is None or e.query.qtype == qtype)]


def _missing(check_name: str, rows: Sequence[object], what: str) -> Check:
    """Verdict for "the wanted packet is absent": nothing parsed at all is INCONCLUSIVE."""
    if not rows:
        return Check(check_name, Outcome.INCONCLUSIVE, "capture has no usable rows (empty or unreadable)")
    return Check(check_name, Outcome.FAIL, f"{what} not found")


def _record_pairs(response: DnsRow, qtype: int) -> list[tuple[str, int]] | None:
    """Return (address, ttl) for each answer of `qtype`, using the TTLs of the SAME response.

    `dns.resp.type` and `dns.resp.ttl` list every answer in order (CNAME included), while `dns.a`
    lists only the A addresses, so we pick the TTLs whose type matches and zip them with the
    addresses. Returns None when the counts do not line up (we refuse to guess).
    """
    addresses = response.a if qtype == QTYPE_A else response.aaaa
    if len(response.resp_types) != len(response.resp_ttls):
        return None
    ttls = [t for kind, t in zip(response.resp_types, response.resp_ttls, strict=True) if kind == qtype]
    if len(ttls) != len(addresses):
        return None
    return list(zip(addresses, ttls, strict=True))


def _block_problems(exchange: Exchange, qtype: int) -> list[str]:
    """List what is wrong with one exchange as an L1 blocked reply (empty list means all good)."""
    q, r = exchange.query, exchange.response
    problems: list[str] = []
    if not (q.src == LOOPBACK and q.dst == LOOPBACK and r.src == LOOPBACK and r.dst == LOOPBACK):
        problems.append("not on 127.0.0.1")
    if q.dport != DNS_PORT or r.sport != DNS_PORT:
        problems.append("server port is not 53")
    for ok, label in ((r.rd, "RD=0"), (r.ra, "RA=0")):
        if not ok:
            problems.append(label)
    if r.aa:
        problems.append("AA=1")
    pairs = _record_pairs(r, qtype)
    if not pairs:
        problems.append("no usable answer records of the asked type")
    else:
        for address, ttl in pairs:
            if not _is_unspecified(address):
                problems.append(f"answer {address} is not the sinkhole address")
            if ttl != BLOCK_TTL:
                problems.append(f"TTL {ttl} is not {BLOCK_TTL}")
    return problems


# --------------------------------------------------------------------------- the labs


def check_l1(rows: Sequence[DnsRow], name: str, qtype: int) -> Check:
    """L1: `name` got a blocked reply on loopback (flags QR=1 RD=1 RA=1 AA=0, 0.0.0.0 or ::, TTL 60).

    Every fact is read from the one response that is paired with the query for `name`, so an
    unrelated TTL-60 record in another packet cannot make this pass.

    Owner: SV-Client · Task: T-056
    """
    exchanges = _exchanges_for(rows, name, qtype)
    if not exchanges:
        return _missing("l1", rows, f"a paired query/response for {name}")
    attempts = [_block_problems(e, qtype) for e in exchanges]
    if any(not p for p in attempts):
        return Check("l1", Outcome.PASS, f"{name}: blocked reply with TTL {BLOCK_TTL} on loopback")
    closest: list[str] = min(attempts, key=len)  # report the attempt that is nearest to passing
    return Check("l1", Outcome.FAIL, f"{name}: " + "; ".join(closest))


def _upstream_ports(rows: Sequence[DnsRow], name: str) -> list[int]:
    """Source ports of queries for `name` that really left the PC towards a DNS server.

    A real upstream query has a source port other than 53, goes to port 53, and its destination is
    not a loopback address (a loopback query is just the child talking to our own proxy).
    """
    ports: set[int] = set()
    for row in rows:
        if row.qr or not _same_name(row.qname, name):
            continue
        if row.sport is None or row.sport == DNS_PORT or row.dport != DNS_PORT:
            continue
        if row.dst and not _is_loopback_ip(row.dst):
            ports.add(row.sport)
    return sorted(ports)


def _l2_one(loopback: Sequence[DnsRow], upstream: Sequence[DnsRow], name: str) -> Check:
    """L2 verdict for a single name (ports are listed, not graded for randomness)."""
    if not _exchanges_for(loopback, name):
        return Check("l2", Outcome.INCONCLUSIVE, f"{name}: no paired exchange on loopback")
    ports = _upstream_ports(upstream, name)
    if ports:
        return Check("l2", Outcome.PASS, f"{name}: upstream source ports {', '.join(map(str, ports))}")
    if any(not r.qr and _same_name(r.qname, name) for r in upstream):
        return Check("l2", Outcome.FAIL, f"{name}: upstream query has the wrong ports or stays local")
    return Check("l2", Outcome.INCONCLUSIVE, f"{name}: no upstream query (the proxy may have cached it)")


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


def _has_cname_with_address(exchange: Exchange, target: str) -> bool:
    """Does the paired response carry CNAME `target` plus at least one A or AAAA record?"""
    r = exchange.response
    return any(_same_name(c, target) for c in r.cname) and bool(r.a or r.aaaa)


def check_l3(loopback: Sequence[DnsRow], upstream: Sequence[DnsRow], name: str, target: str) -> Check:
    """L3: loopback reply is CNAME `target` + addresses; upstream asks for `target`, not `name`.

    Only A and AAAA queries for `name` count against the lab: Windows may also send an HTTPS
    (type 65) query for the original name, which returns no address and is expected.

    Owner: SV-Client · Task: T-056
    """
    exchanges = _exchanges_for(loopback, name)
    if not exchanges:
        return _missing("l3", loopback, f"a paired query/response for {name} on loopback")
    if not any(_has_cname_with_address(e, target) for e in exchanges):
        return Check("l3", Outcome.FAIL, f"loopback reply for {name} has no CNAME {target} with addresses")
    queries = [r for r in upstream if not r.qr]
    if not queries:
        return Check("l3", Outcome.INCONCLUSIVE, "upstream capture has no DNS query, absence cannot be proven")
    address_types = {QTYPE_A, QTYPE_AAAA}
    if any(_same_name(q.qname, name) and q.qtype in address_types for q in queries):
        return Check("l3", Outcome.FAIL, f"upstream still asked an A/AAAA question for {name}")
    if not any(_same_name(q.qname, target) for q in queries):
        return Check("l3", Outcome.INCONCLUSIVE, f"no upstream query for {target} (maybe cached)")
    return Check("l3", Outcome.PASS, f"upstream asked for {target} only, never for {name}")


def _find_arp_pair(rows: Sequence[ArpRow], gateway_ip: str) -> tuple[ArpRow, ArpRow] | None:
    """Find a broadcast request for the gateway followed by a reply for the same MAC."""
    for req in rows:
        if req.opcode != 1 or req.eth_dst != BROADCAST_MAC or req.dst_ip != gateway_ip:
            continue
        for reply in rows:
            if (
                reply.opcode == 2
                and reply.src_ip == gateway_ip
                and reply.dst_mac == req.src_mac
                and reply.frame > req.frame
            ):
                return req, reply
    return None


def check_l8(rows: Sequence[ArpRow], gateway_ip: str) -> Check:
    """L8: a broadcast who-has for the gateway, then the gateway's reply to that requester's MAC.

    Other ARP traffic on the segment is ignored.

    Owner: SV-Client · Task: T-056
    """
    if not rows:
        return Check("l8", Outcome.INCONCLUSIVE, "capture has no ARP packets")
    found = _find_arp_pair(rows, gateway_ip)
    if found is None:
        return Check("l8", Outcome.FAIL, f"no broadcast request + matching reply for {gateway_ip}")
    req, reply = found
    return Check(
        "l8",
        Outcome.PASS,
        f"request frame {req.frame} (broadcast), reply frame {reply.frame} from {reply.src_mac}",
    )


def check_l9a(rows: Sequence[DnsRow], host: str) -> Check:
    """L9a: the paired reply for `host` (type A) answers 0.0.0.0, so no connection is attempted.

    Owner: SV-Client · Task: T-056
    """
    exchanges = _exchanges_for(rows, host, QTYPE_A)
    if not exchanges:
        return _missing("l9a", rows, f"a paired A query/response for {host}")
    for exchange in exchanges:
        addresses = exchange.response.a
        if addresses and all(_is_unspecified(a) for a in addresses):
            return Check("l9a", Outcome.PASS, f"{host} answers 0.0.0.0 (sinkholed)")
    shown = ", ".join(exchanges[0].response.a) or "no A record"
    return Check("l9a", Outcome.FAIL, f"{host} answered {shown}, not 0.0.0.0")


def _syns(rows: Sequence[TcpRow], ip: str, port: int) -> list[TcpRow]:
    """SYN-only packets (syn=1, ack=0) sent to ip:port."""
    return [r for r in rows if r.syn and not r.ack and r.dst == ip and r.dport == port]


def _syn_acks(rows: Sequence[TcpRow], ip: str, port: int) -> list[TcpRow]:
    """SYN-ACK packets (syn=1, ack=1) coming back from ip:port."""
    return [r for r in rows if r.syn and r.ack and r.src == ip and r.sport == port]


def check_l9b(blocked: Sequence[TcpRow], control: Sequence[TcpRow], ip: str, port: int) -> Check:
    """L9b: blocked run shows repeated SYNs and no SYN-ACK; the control run does get a SYN-ACK.

    A SYN-ACK in the blocked run means the handshake worked, so the firewall address list is
    probably stale (remedy: `doh-refresh`). A single SYN or a control run without SYN-ACK proves
    nothing, so those are INCONCLUSIVE.

    Owner: SV-Client · Task: T-056
    """
    target = f"{ip}:{port}"
    if _syn_acks(blocked, ip, port):
        return Check(
            "l9b",
            Outcome.FAIL,
            f"handshake completed in the blocked run for {target}; the address list may be stale (run doh-refresh)",
        )
    syn_count = len(_syns(blocked, ip, port))
    if syn_count == 0:
        return Check("l9b", Outcome.INCONCLUSIVE, f"blocked capture has no SYN to {target}")
    if syn_count < MIN_SYN_RETRIES:
        return Check("l9b", Outcome.INCONCLUSIVE, f"only {syn_count} SYN to {target}, capture may be too short")
    if not _syn_acks(control, ip, port):
        return Check("l9b", Outcome.INCONCLUSIVE, f"control capture has no SYN-ACK from {target}")
    return Check("l9b", Outcome.PASS, f"{syn_count} SYNs to {target} without SYN-ACK; control handshake works")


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
    """Run `tshark -r <file> -T fields` and return its text.

    The command is an argument list and never goes through a shell, so a file name cannot be
    interpreted as a command. A missing tshark, a failure or a timeout becomes an error message
    (the caller reports INCONCLUSIVE), never a crash and never a pass.
    """
    tshark = _find_tshark()
    if tshark is None:
        return RunResult(error="tshark was not found; install Wireshark or add tshark to PATH")
    args = [tshark, "-r", pcap_path, "-T", "fields"]
    args += ["-E", "separator=/t", "-E", "occurrence=a", "-E", "header=n"]
    for field in fields:
        args += ["-e", field]
    try:
        done = subprocess.run(  # noqa: S603 - argument list, no shell
            args, capture_output=True, text=True, timeout=TSHARK_TIMEOUT_SEC, check=False
        )
    except subprocess.TimeoutExpired:
        return RunResult(error=f"tshark timed out after {TSHARK_TIMEOUT_SEC}s on {pcap_path}")
    except OSError as exc:
        return RunResult(error=f"tshark could not start: {exc}")
    if done.returncode != 0:
        return RunResult(error=f"tshark failed on {pcap_path}: {done.stderr.strip()}")
    return RunResult(text=done.stdout)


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
    l9a = sub.add_parser("l9a", help="DoH host sinkholed at the DNS layer")
    l9a.add_argument("--loopback", required=True)
    l9a.add_argument("--host", required=True)
    l9b = sub.add_parser("l9b", help="DoH blocked at the firewall")
    l9b.add_argument("--blocked", required=True)
    l9b.add_argument("--control", required=True)
    l9b.add_argument("--ip", required=True)
    l9b.add_argument("--port", type=int, default=443)
    return p


def _run_lab(args: argparse.Namespace, runner: Runner) -> Check:
    """Read the needed captures through `runner` and run the chosen lab check."""
    if args.lab == "l8":
        res = runner(args.capture, ARP_FIELDS)
        return _failed_run(res) or check_l8(parse_arp(res.text), args.gateway)
    if args.lab == "l9b":
        blocked, control = runner(args.blocked, TCP_FIELDS), runner(args.control, TCP_FIELDS)
        return (
            _failed_run(blocked)
            or _failed_run(control)
            or check_l9b(parse_tcp(blocked.text), parse_tcp(control.text), args.ip, args.port)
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
