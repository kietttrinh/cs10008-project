"""Unit tests for `devkit/lab_check.py` using hand-written `tshark -T fields` text.

The checker only parses text, so these tests need no `tshark`, no capture file and no network.
Every lab has one passing sample and several negative samples: a fact that is missing, or that is
present in the wrong packet, must never turn into a PASS.

Owner: SV-Client · Task: T-056
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
from devkit import lab_check
from devkit.lab_check import (
    ARP_FIELDS,
    DNS_FIELDS,
    TCP_FIELDS,
    WIRE_FIELDS,
    Check,
    Outcome,
    Record,
    RunResult,
    check_l1,
    check_l2,
    check_l2dot,
    check_l3,
    check_l8,
    check_l9a,
    check_l9b,
    default_runner,
    main,
    overall,
    pair_dns,
    parse_arp,
    parse_dns,
    parse_tcp,
    parse_wire,
    read_resolver_log,
    render,
)

GATEWAY = "192.168.1.1"
GATEWAY_MAC = "aa:bb:cc:00:00:01"
CLIENT_MAC = "aa:bb:cc:00:00:99"
BROADCAST = "ff:ff:ff:ff:ff:ff"
DOH_IP = "104.16.248.249"
CLIENT_IP = "192.168.1.50"


# --------------------------------------------------------------------------- sample builders

# One DNS record as (owner name, record type, ttl or None, data). Data is the address for A and
# AAAA, the target name for CNAME, and empty otherwise.
Rec = tuple[str, int, int | None, str]
TARGET = "forcesafesearch.google.com"


def _row(*cells: object) -> str:
    """Join cells with tabs exactly like `tshark -E separator=/t` does."""
    return "\t".join(str(c) for c in cells)


def _text(*rows: str) -> str:
    """Join rows into one capture text with a trailing newline."""
    return "\n".join(rows) + "\n"


def _with_cell(line: str, index: int, value: str) -> str:
    """Return `line` with one tab-separated cell replaced (to break a sample on purpose)."""
    cells = line.split("\t")
    cells[index] = value
    return "\t".join(cells)


def _bool(value: object) -> str:
    """Print a flag the way tshark 4.x does."""
    return "True" if value else "False"


def blocked_rec(name: str, qtype: int = 1) -> Rec:
    """The record a blocked reply carries: 0.0.0.0 (A) or :: (AAAA) with TTL 60."""
    return (name, qtype, 60, "0.0.0.0" if qtype == 1 else "::")


def dns_query(
    frame: int,
    dns_id: str,
    name: str,
    *,
    qtype: int = 1,
    src: str = "127.0.0.1",
    dst: str = "127.0.0.1",
    sport: int | str = 50000,
    dport: int | str = 53,
) -> str:
    """One DNS query row in `DNS_FIELDS` order: RD set, recavail and authoritative blank."""
    return _row(
        frame, src, dst, sport, dport, dns_id, "False", "True", "", "", 0, 0, name, qtype, "", "", "", "", "", ""
    )


def dns_response(
    frame: int,
    dns_id: str,
    name: str,
    *,
    qtype: int = 1,
    src: str = "127.0.0.1",
    dst: str = "127.0.0.1",
    sport: int | str = 53,
    dport: int | str = 50000,
    rd: bool = True,
    ra: bool = True,
    aa: bool = False,
    rcode: int = 0,
    answers: Sequence[Rec] | None = None,
    extra: Sequence[Rec] = (),
) -> str:
    """One DNS response row. Answer records come first, then `extra` (authority/additional).

    By default it is the blocked reply for `name`. The columns follow tshark: names and types list
    every record, TTLs skip records that have none (the OPT record), and `dns.a`, `dns.aaaa` and
    `dns.cname` hold the data of the records of that type in order.
    """
    given = [blocked_rec(name, qtype)] if answers is None else list(answers)
    every = [*given, *extra]
    names = ",".join(r[0] for r in every)
    types = ",".join(str(r[1]) for r in every)
    ttls = ",".join(str(r[2]) for r in every if r[2] is not None)
    a, aaaa, cname = (",".join(r[3] for r in every if r[1] == t) for t in (1, 28, 5))
    return _row(
        frame,
        src,
        dst,
        sport,
        dport,
        dns_id,
        "True",
        _bool(rd),
        _bool(ra),
        _bool(aa),
        rcode,
        len(given),
        name,
        qtype,
        names,
        types,
        ttls,
        a,
        aaaa,
        cname,
    )


def arp_row(frame: int, eth_dst: str, opcode: int, src_ip: str, src_mac: str, dst_ip: str, dst_mac: str) -> str:
    """One ARP row in `ARP_FIELDS` order."""
    return _row(frame, eth_dst, opcode, src_ip, src_mac, dst_ip, dst_mac)


def tcp_row(frame: int, src: str, dst: str, sport: int, dport: int, syn: int, ack: int) -> str:
    """One TCP row in `TCP_FIELDS` order."""
    return _row(frame, src, dst, sport, dport, syn, ack)


def upstream_query(frame: int, name: str, *, sport: int = 41234, dst: str = "8.8.8.8", qtype: int = 1) -> str:
    """A query leaving the PC towards a real resolver."""
    return dns_query(frame, "0x9999", name, src="192.168.1.50", dst=dst, sport=sport, qtype=qtype)


def loopback_blocked(name: str = "blocked.example", qtype: int = 1) -> str:
    """A complete, valid L1 exchange: query then blocked reply."""
    return _text(dns_query(1, "0x1a2b", name, qtype=qtype), dns_response(2, "0x1a2b", name, qtype=qtype))


def safesearch_answers(name: str = "www.google.com", qtype: int = 1) -> list[Rec]:
    """CNAME to the SafeSearch target, then one address owned by the target."""
    data = "216.239.38.120" if qtype == 1 else "2001:4860:4802:32::78"
    return [(name, 5, 300, TARGET), (TARGET, qtype, 120, data)]


def safesearch_loopback(name: str = "www.google.com") -> str:
    """Loopback exchange whose reply is a CNAME plus an A record for the SafeSearch target."""
    return _text(dns_query(1, "0x0042", name), dns_response(2, "0x0042", name, answers=safesearch_answers(name)))


def arp_exchange() -> str:
    """A good gateway lookup: broadcast request, then unicast reply."""
    return _text(
        arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, CLIENT_IP, CLIENT_MAC),
    )


# --------------------------------------------------------------------------- Outcome / overall


def test_t056_outcome_exit_codes_are_0_1_2() -> None:
    assert [o.value for o in (Outcome.PASS, Outcome.FAIL, Outcome.INCONCLUSIVE)] == [0, 1, 2]


@pytest.mark.parametrize(
    ("outcomes", "expected"),
    [
        ([Outcome.PASS, Outcome.PASS], Outcome.PASS),
        ([Outcome.PASS, Outcome.INCONCLUSIVE], Outcome.INCONCLUSIVE),
        ([Outcome.INCONCLUSIVE, Outcome.FAIL, Outcome.PASS], Outcome.FAIL),
        ([], Outcome.INCONCLUSIVE),
    ],
)
def test_t056_overall_is_the_worst_outcome(outcomes: list[Outcome], expected: Outcome) -> None:
    checks = [Check("x", o, "") for o in outcomes]
    assert overall(checks) is expected


def test_t056_render_prints_one_line_per_check() -> None:
    text = render([Check("l1", Outcome.PASS, "ok"), Check("l2", Outcome.FAIL, "bad")])
    assert text.splitlines() == ["PASS l1: ok", "FAIL l2: bad"]


# --------------------------------------------------------------------------- parsing

# Real `tshark 4.6 -T fields` rows (20 cells, tab separated). The first is a blocked reply that
# carries an EDNS0 OPT record: types "1,41" but only ONE ttl, names "blocked-1.example,<Root>".
REAL_BLOCKED_WITH_OPT = _row(
    2, "127.0.0.1", "127.0.0.1", 53, 53100, "0x3a7c", "True", "True", "True", "False", 0, 1,
    "blocked-1.example", 1, "blocked-1.example,<Root>", "1,41", "60", "0.0.0.0", "", "",
)  # fmt: skip
REAL_SAFESEARCH = _row(
    4, "127.0.0.1", "127.0.0.1", 53, 53101, "0x1111", "True", "True", "True", "False", 0, 2,
    "www.google.com", 1, "www.google.com,forcesafesearch.google.com", "5,1", "300,120",
    "216.239.38.120", "", "forcesafesearch.google.com",
)  # fmt: skip


def test_t056_parse_dns_reads_real_tshark_rows() -> None:
    text = _text(REAL_BLOCKED_WITH_OPT, REAL_SAFESEARCH)
    opt_row, safe_row = parse_dns(text)
    assert (opt_row.frame, opt_row.sport, opt_row.dport, opt_row.dns_id) == (2, 53, 53100, "0x3a7c")
    assert (opt_row.qr, opt_row.rd, opt_row.ra, opt_row.aa, opt_row.rcode) == (True, True, True, False, 0)
    # The OPT record (type 41) is not an answer: only the first `dns.count.answers` entries count.
    assert opt_row.answers == (Record("blocked-1.example", 1, 60, "0.0.0.0"),)
    assert safe_row.answers == (
        Record("www.google.com", 5, 300, "forcesafesearch.google.com"),
        Record("forcesafesearch.google.com", 1, 120, "216.239.38.120"),
    )


def test_t056_real_rows_pass_l1_and_l3() -> None:
    l1 = _text(dns_query(1, "0x3a7c", "blocked-1.example", sport=53100), REAL_BLOCKED_WITH_OPT)
    assert check_l1(parse_dns(l1), "blocked-1.example", 1).outcome is Outcome.PASS
    loopback = _text(dns_query(3, "0x1111", "www.google.com", sport=53101), REAL_SAFESEARCH)
    upstream = _text(upstream_query(1, TARGET))
    assert check_l3(parse_dns(loopback), parse_dns(upstream), "www.google.com", TARGET).outcome is Outcome.PASS


def test_t056_parse_dns_marks_unalignable_answers_as_unparsable() -> None:
    # The header says 3 answers but the name/type/ttl cells list only one record.
    broken = _with_cell(dns_response(2, "0x1", "a.example"), 11, "3")
    (row,) = parse_dns(broken + "\n")
    assert row.answers is None


def test_t056_parse_dns_accepts_one_zero_flags_and_blank_cells() -> None:
    raw = _with_cell(_with_cell(_with_cell(dns_response(3, "0x1", "a.example"), 6, "1"), 7, "1"), 8, "0")
    (row,) = parse_dns(raw + "\n")
    assert (row.qr, row.rd, row.ra, row.aa) == (True, True, False, False)
    (query,) = parse_dns(dns_query(1, "0x1", "a.example") + "\n")
    assert (query.qr, query.ra, query.aa, query.answers) == (False, False, False, ())


def test_t056_parse_dns_skips_malformed_lines_and_non_dns_rows() -> None:
    good = dns_query(1, "0x1", "a.example")
    short = _row(2, "127.0.0.1", "127.0.0.1")
    bad_frame = _with_cell(good, 0, "x")
    non_dns = _row(4, "10.0.0.1", "10.0.0.2", *([""] * 17))
    rows = parse_dns(_text(good, short, bad_frame, "", non_dns))
    assert [r.frame for r in rows] == [1]


def test_t056_parse_dns_of_garbage_is_empty() -> None:
    assert parse_dns("this is not tshark output\nneither is this\n") == []


def test_t056_parse_arp_and_tcp_read_fields() -> None:
    (arp,) = parse_arp(arp_row(5, BROADCAST, 1, "10.0.0.2", CLIENT_MAC, GATEWAY, "00:00:00:00:00:00") + "\n")
    assert (arp.frame, arp.opcode, arp.src_ip, arp.dst_ip) == (5, 1, "10.0.0.2", GATEWAY)
    assert arp.eth_dst == BROADCAST
    (tcp,) = parse_tcp(tcp_row(7, "10.0.0.2", DOH_IP, 51000, 443, 1, 0) + "\n")
    assert (tcp.frame, tcp.dport, tcp.syn, tcp.ack) == (7, 443, True, False)


def test_t056_field_constants_are_the_tshark_names_in_row_order() -> None:
    assert DNS_FIELDS == (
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
    assert ARP_FIELDS == (
        "frame.number",
        "eth.dst",
        "arp.opcode",
        "arp.src.proto_ipv4",
        "arp.src.hw_mac",
        "arp.dst.proto_ipv4",
        "arp.dst.hw_mac",
    )
    assert TCP_FIELDS[-2:] == ("tcp.flags.syn", "tcp.flags.ack")


# --------------------------------------------------------------------------- pairing


def test_t056_pair_dns_pairs_by_id_name_type_and_direction() -> None:
    rows = parse_dns(loopback_blocked("Blocked.Example"))
    pairs = pair_dns(rows)
    assert len(pairs) == 1
    assert pairs[0].query.frame == 1
    assert pairs[0].response.frame == 2


def test_t056_pair_dns_leaves_response_with_other_id_unpaired() -> None:
    rows = parse_dns(_text(dns_query(1, "0x1111", "a.example"), dns_response(2, "0x2222", "a.example")))
    assert pair_dns(rows) == []


def test_t056_pair_dns_requires_the_query_to_come_first() -> None:
    rows = parse_dns(_text(dns_response(1, "0x1", "a.example"), dns_query(2, "0x1", "a.example")))
    assert pair_dns(rows) == []


def test_t056_pair_dns_requires_same_type_and_swapped_endpoints() -> None:
    other_type = _text(dns_query(1, "0x1", "a.example", qtype=1), dns_response(2, "0x1", "a.example", qtype=28))
    assert pair_dns(parse_dns(other_type)) == []
    other_port = _text(dns_query(1, "0x1", "a.example", sport=50001), dns_response(2, "0x1", "a.example"))
    assert pair_dns(parse_dns(other_port)) == []


def test_t056_pair_dns_ignores_rows_without_udp_ports() -> None:
    # DNS over TCP has no udp.srcport/udp.dstport: two blank ports must not look like a match.
    tcp_dns = _text(
        dns_query(1, "0x1", "a.example", sport="", dport=""),
        dns_response(2, "0x1", "a.example", sport="", dport=""),
    )
    assert pair_dns(parse_dns(tcp_dns)) == []


# --------------------------------------------------------------------------- L1


def test_t056_l1_passes_on_blocked_a_reply() -> None:
    check = check_l1(parse_dns(loopback_blocked()), "blocked.example", 1)
    assert check.outcome is Outcome.PASS
    assert check.name == "l1"


def test_t056_l1_passes_on_blocked_aaaa_reply() -> None:
    check = check_l1(parse_dns(loopback_blocked(qtype=28)), "blocked.example", 28)
    assert check.outcome is Outcome.PASS


def test_t056_l1_ignores_an_opt_record_in_the_additional_section() -> None:
    text = _text(
        dns_query(1, "0x1", "blocked.example"),
        dns_response(2, "0x1", "blocked.example", extra=[("<Root>", 41, None, "")]),
    )
    assert check_l1(parse_dns(text), "blocked.example", 1).outcome is Outcome.PASS


def test_t056_l1_ignores_unrelated_ttl_60_record_on_another_name() -> None:
    # The queried name got a real, long-lived answer; only a different name has TTL 60 / 0.0.0.0.
    text = _text(
        dns_query(1, "0x1", "blocked.example"),
        dns_response(2, "0x1", "blocked.example", answers=[("blocked.example", 1, 300, "93.184.216.34")]),
        dns_query(3, "0x2", "other.example"),
        dns_response(4, "0x2", "other.example"),
    )
    assert check_l1(parse_dns(text), "blocked.example", 1).outcome is Outcome.FAIL


def test_t056_l1_does_not_use_a_response_without_a_matching_query() -> None:
    text = _text(dns_query(1, "0x1111", "blocked.example"), dns_response(2, "0x2222", "blocked.example"))
    assert check_l1(parse_dns(text), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE


def test_t056_l1_takes_ttl_from_the_same_record_as_the_address() -> None:
    # The CNAME has TTL 60, but the 0.0.0.0 A record has TTL 300: the A record's own TTL decides.
    name = "blocked.example"
    answers: list[Rec] = [(name, 5, 60, "x.example"), (name, 1, 300, "0.0.0.0")]
    text = _text(dns_query(1, "0x1", name), dns_response(2, "0x1", name, answers=answers))
    assert check_l1(parse_dns(text), name, 1).outcome is Outcome.FAIL


@pytest.mark.parametrize(
    "kwargs",
    [
        {"aa": True},
        {"ra": False},
        {"rd": False},
        {"rcode": 3},
        {"answers": []},
        {"answers": [("blocked.example", 1, 30, "0.0.0.0")]},
        {"answers": [("blocked.example", 1, 61, "0.0.0.0")]},
        {"answers": [("blocked.example", 1, 60, "1.2.3.4")]},
        {"answers": [("other.example", 1, 60, "0.0.0.0")]},
        {"answers": [], "extra": [("blocked.example", 1, 60, "0.0.0.0")]},
    ],
)
def test_t056_l1_fails_when_one_expected_fact_is_wrong(kwargs: dict[str, object]) -> None:
    text = _text(dns_query(1, "0x1", "blocked.example"), dns_response(2, "0x1", "blocked.example", **kwargs))  # type: ignore[arg-type]
    check = check_l1(parse_dns(text), "blocked.example", 1)
    assert check.outcome is Outcome.FAIL
    assert check.detail


def test_t056_l1_every_exchange_must_be_clean() -> None:
    # One blocked reply and one leaked real address for the same name: the leak fails the check.
    text = _text(
        dns_query(1, "0x1", "blocked.example"),
        dns_response(2, "0x1", "blocked.example"),
        dns_query(3, "0x2", "blocked.example"),
        dns_response(4, "0x2", "blocked.example", answers=[("blocked.example", 1, 60, "93.184.216.34")]),
    )
    check = check_l1(parse_dns(text), "blocked.example", 1)
    assert check.outcome is Outcome.FAIL
    assert "93.184.216.34" in check.detail


def test_t056_l1_is_inconclusive_when_answers_cannot_be_lined_up() -> None:
    text = _text(dns_query(1, "0x1", "blocked.example"), _with_cell(dns_response(2, "0x1", "blocked.example"), 11, "3"))
    assert check_l1(parse_dns(text), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE


def test_t056_l1_exchange_off_loopback_or_off_port_53_is_not_evidence() -> None:
    off_loopback = _text(
        dns_query(1, "0x1", "blocked.example", src="192.168.1.5", dst="192.168.1.1"),
        dns_response(2, "0x1", "blocked.example", src="192.168.1.1", dst="192.168.1.5"),
    )
    assert check_l1(parse_dns(off_loopback), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE
    off_port = _text(
        dns_query(1, "0x1", "blocked.example", dport=5353),
        dns_response(2, "0x1", "blocked.example", sport=5353),
    )
    assert check_l1(parse_dns(off_port), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE


def test_t056_l1_is_inconclusive_when_evidence_is_missing() -> None:
    assert check_l1(parse_dns(""), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE
    assert check_l1(parse_dns("not a capture\n"), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE
    assert check_l1(parse_dns(loopback_blocked("other.example")), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE
    only_query = dns_query(1, "0x1", "blocked.example") + "\n"
    assert check_l1(parse_dns(only_query), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE


# --------------------------------------------------------------------------- L2


def _l2_loopback(name: str = "fresh.example") -> str:
    return _text(
        dns_query(1, "0x5", name),
        dns_response(2, "0x5", name, answers=[(name, 1, 300, "93.184.216.34")]),
    )


def test_t056_l2_passes_and_lists_upstream_source_ports() -> None:
    upstream = _text(upstream_query(1, "fresh.example", sport=41234), upstream_query(2, "fresh.example", sport=50111))
    check = check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example")
    assert check.outcome is Outcome.PASS
    assert "41234" in check.detail
    assert "50111" in check.detail


def test_t056_l2_is_inconclusive_when_name_is_missing_upstream() -> None:
    upstream = _text(upstream_query(1, "something-else.example"))
    assert check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example").outcome is Outcome.INCONCLUSIVE
    assert check_l2(parse_dns(_l2_loopback()), [], "fresh.example").outcome is Outcome.INCONCLUSIVE


def test_t056_l2_is_inconclusive_when_name_is_missing_on_loopback() -> None:
    upstream = _text(upstream_query(1, "fresh.example"))
    assert (
        check_l2(parse_dns(loopback_blocked("other.example")), parse_dns(upstream), "fresh.example").outcome
        is Outcome.INCONCLUSIVE
    )
    assert check_l2([], parse_dns(upstream), "fresh.example").outcome is Outcome.INCONCLUSIVE


def test_t056_l2_loopback_exchange_must_be_on_127_0_0_1_port_53() -> None:
    off_port = _text(
        dns_query(1, "0x5", "fresh.example", dport=5353),
        dns_response(2, "0x5", "fresh.example", sport=5353),
    )
    upstream = _text(upstream_query(1, "fresh.example"))
    assert check_l2(parse_dns(off_port), parse_dns(upstream), "fresh.example").outcome is Outcome.INCONCLUSIVE


def test_t056_l2_the_same_file_as_both_inputs_does_not_pass() -> None:
    rows = parse_dns(_l2_loopback())
    assert check_l2(rows, rows, "fresh.example").outcome is not Outcome.PASS


def test_t056_l2_fails_when_upstream_query_uses_source_port_53() -> None:
    upstream = _text(upstream_query(1, "fresh.example", sport=53))
    assert check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example").outcome is Outcome.FAIL


def test_t056_l2_one_query_from_port_53_fails_even_when_another_uses_a_random_port() -> None:
    """Any violation fails, as in `_judge`: a good query must not hide a bad one for the same name."""
    upstream = _text(
        upstream_query(1, "fresh.example", sport=41234),
        upstream_query(2, "fresh.example", sport=53),
    )
    check = check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example")
    assert check.outcome is Outcome.FAIL
    assert "source port 53" in check.detail


def test_t056_l2_a_port_53_packet_that_is_not_sent_to_port_53_is_not_a_violation() -> None:
    upstream = _text(
        upstream_query(1, "fresh.example", sport=41234),
        dns_query(2, "0x7", "fresh.example", src="192.168.1.50", dst="8.8.8.8", sport=53, dport=5353),
    )
    assert check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example").outcome is Outcome.PASS


def test_t056_l2_query_to_a_loopback_address_is_not_upstream_evidence() -> None:
    upstream = _text(upstream_query(1, "fresh.example", dst="127.0.0.1"))
    assert check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example").outcome is Outcome.INCONCLUSIVE


def test_t056_l2_blank_destination_means_ipv6_and_is_inconclusive() -> None:
    # `ip.dst` is blank when the query went over IPv6 (these fields only read IPv4).
    upstream = _text(upstream_query(1, "fresh.example", dst=""))
    check = check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example")
    assert check.outcome is Outcome.INCONCLUSIVE
    assert "IPv6" in check.detail


def test_t056_l2_ignores_upstream_responses() -> None:
    # Only a query (QR=0) proves the question left the PC; a reply row for the name is not enough.
    reply = dns_response(1, "0x9", "fresh.example", src="8.8.8.8", dst="192.168.1.50", sport=53, dport=41234)
    check = check_l2(parse_dns(_l2_loopback()), parse_dns(_text(reply)), "fresh.example")
    assert check.outcome is Outcome.INCONCLUSIVE


def _two_name_loopback() -> str:
    two = "two.example"
    return _l2_loopback("one.example") + _text(
        dns_query(3, "0x6", two), dns_response(4, "0x6", two, answers=[(two, 1, 300, "93.184.216.34")])
    )


def test_t056_l2_checks_every_name_and_lists_all_upstream_ports() -> None:
    upstream = _text(
        upstream_query(1, "one.example", sport=41001),
        upstream_query(2, "two.example", sport=42002),
    )
    check = check_l2(parse_dns(_two_name_loopback()), parse_dns(upstream), "one.example", names=["two.example"])
    assert check.outcome is Outcome.PASS
    assert "41001" in check.detail
    assert "42002" in check.detail


def test_t056_l2_with_several_names_reports_the_worst_outcome() -> None:
    loopback = parse_dns(_two_name_loopback())
    only_one = _text(upstream_query(1, "one.example", sport=41001))
    check = check_l2(loopback, parse_dns(only_one), "one.example", names=["two.example"])
    assert check.outcome is Outcome.INCONCLUSIVE
    assert "two.example" in check.detail
    bad_port = only_one + _text(upstream_query(2, "two.example", sport=53))
    assert check_l2(loopback, parse_dns(bad_port), "one.example", names=["two.example"]).outcome is Outcome.FAIL


# --------------------------------------------------------------------------- L3


def _l3_upstream(*names: str) -> str:
    return _text(*(upstream_query(i + 1, n) for i, n in enumerate(names)))


def _l3(loopback: str, upstream: str, name: str = "www.google.com", target: str = TARGET) -> Check:
    return check_l3(parse_dns(loopback), parse_dns(upstream), name, target)


def test_t056_l3_passes_when_upstream_asks_for_target_only() -> None:
    assert _l3(safesearch_loopback(), _l3_upstream(TARGET)).outcome is Outcome.PASS


def test_t056_l3_target_comparison_is_case_insensitive() -> None:
    check = check_l3(
        parse_dns(safesearch_loopback()),
        parse_dns(_l3_upstream("ForceSafeSearch.Google.com")),
        "WWW.google.com",
        "forcesafesearch.GOOGLE.com",
    )
    assert check.outcome is Outcome.PASS


def test_t056_l3_fails_when_the_original_name_is_asked_from_source_port_53() -> None:
    upstream = _text(upstream_query(1, TARGET), upstream_query(2, "www.google.com", sport=53))
    check = _l3(safesearch_loopback(), upstream)
    assert check.outcome is Outcome.FAIL
    assert "www.google.com" in check.detail


def test_t056_l3_fails_when_upstream_also_asks_for_the_original_name() -> None:
    check = _l3(safesearch_loopback(), _l3_upstream(TARGET, "www.google.com"))
    assert check.outcome is Outcome.FAIL
    assert "www.google.com" in check.detail


@pytest.mark.parametrize(("qtype", "expected"), [(65, Outcome.PASS), (1, Outcome.FAIL), (28, Outcome.FAIL)])
def test_t056_l3_only_a_and_aaaa_queries_for_the_original_name_count(qtype: int, expected: Outcome) -> None:
    # Windows may send an HTTPS (type 65) query for the original name upstream: that is expected
    # and gives no address, so it must not fail the lab. An A or AAAA query would.
    upstream = _text(upstream_query(1, TARGET), upstream_query(2, "www.google.com", qtype=qtype))
    assert _l3(safesearch_loopback(), upstream).outcome is expected


def test_t056_l3_is_inconclusive_without_any_upstream_dns_query() -> None:
    assert check_l3(parse_dns(safesearch_loopback()), [], "www.google.com", TARGET).outcome is Outcome.INCONCLUSIVE


def test_t056_l3_is_inconclusive_when_upstream_has_dns_but_not_the_target() -> None:
    # The target may already be cached by the proxy, so absence of a query proves nothing.
    assert _l3(safesearch_loopback(), _l3_upstream("unrelated.example")).outcome is Outcome.INCONCLUSIVE


@pytest.mark.parametrize(
    "upstream_row",
    [
        upstream_query(1, TARGET, dst="127.0.0.1"),
        upstream_query(1, TARGET, sport=53),
        upstream_query(1, TARGET, dst=""),
    ],
)
def test_t056_l3_target_query_must_leave_the_pc_from_a_non_53_port(upstream_row: str) -> None:
    assert _l3(safesearch_loopback(), _text(upstream_row)).outcome is Outcome.INCONCLUSIVE


def test_t056_l3_blank_destination_for_the_original_name_is_inconclusive() -> None:
    upstream = _text(upstream_query(1, TARGET), upstream_query(2, "www.google.com", dst=""))
    check = _l3(safesearch_loopback(), upstream)
    assert check.outcome is Outcome.INCONCLUSIVE
    assert "IPv6" in check.detail


def test_t056_l3_fails_when_loopback_reply_has_no_cname() -> None:
    name = "www.google.com"
    plain = _text(
        dns_query(1, "0x42", name),
        dns_response(2, "0x42", name, answers=[(name, 1, 300, "142.250.1.1")]),
    )
    assert _l3(plain, _l3_upstream(TARGET)).outcome is Outcome.FAIL


BING = "www.bing.com"
BING_TARGET = "strict.bing.com"
BING_EDGE = "strict-bing-com.ax-0007.ax-msedge.net"
BING_EDGE_HOST = "ax-0007.ax-msedge.net"


def _bing_loopback(*chain: Rec) -> str:
    """A loopback reply for www.bing.com that starts with the SafeSearch CNAME, then `chain`."""
    answers = [(BING, 5, 300, BING_TARGET), *chain]
    return _text(dns_query(1, "0x43", BING), dns_response(2, "0x43", BING, answers=answers))


def test_t056_l3_follows_a_multi_hop_cname_chain_to_the_address() -> None:
    # strict.bing.com answers with two more CNAMEs to a CDN host before the A record.
    loopback = _bing_loopback(
        (BING_TARGET, 5, 300, BING_EDGE),
        (BING_EDGE, 5, 300, BING_EDGE_HOST),
        (BING_EDGE_HOST, 1, 300, "150.171.28.16"),
    )
    assert _l3(loopback, _l3_upstream(BING_TARGET), BING, BING_TARGET).outcome is Outcome.PASS


def test_t056_l3_fails_when_the_cname_chain_ends_without_an_address() -> None:
    loopback = _bing_loopback((BING_TARGET, 5, 300, BING_EDGE), ("unrelated.example", 1, 300, "192.0.2.1"))
    check = _l3(loopback, _l3_upstream(BING_TARGET), BING, BING_TARGET)
    assert check.outcome is Outcome.FAIL
    assert BING_EDGE in check.detail


@pytest.mark.parametrize("first_edge", [BING_EDGE, "other-edge.example"])
def test_t056_l3_two_cnames_at_one_name_fail_in_either_order(first_edge: str) -> None:
    # A name may own only one CNAME (RFC 2181 section 10.1); two make the chain ambiguous.
    second_edge = "other-edge.example" if first_edge == BING_EDGE else BING_EDGE
    loopback = _bing_loopback(
        (BING_TARGET, 5, 300, first_edge),
        (BING_TARGET, 5, 300, second_edge),
        (BING_EDGE, 1, 300, "150.171.28.16"),
    )
    check = _l3(loopback, _l3_upstream(BING_TARGET), BING, BING_TARGET)
    assert check.outcome is Outcome.FAIL
    assert "more than one CNAME" in check.detail


def test_t056_l3_an_address_at_an_alias_name_fails() -> None:
    # www.bing.com owns the CNAME, so it may own no address: the reply contradicts itself.
    loopback = _bing_loopback(
        (BING_TARGET, 5, 300, BING_EDGE),
        (BING_EDGE, 1, 300, "150.171.28.16"),
        (BING, 1, 300, "203.0.113.7"),
    )
    check = _l3(loopback, _l3_upstream(BING_TARGET), BING, BING_TARGET)
    assert check.outcome is Outcome.FAIL
    assert "203.0.113.7" in check.detail


def test_t056_l3_cname_loop_fails_instead_of_hanging() -> None:
    loopback = _bing_loopback((BING_TARGET, 5, 300, BING_EDGE), (BING_EDGE, 5, 300, BING_TARGET))
    assert _l3(loopback, _l3_upstream(BING_TARGET), BING, BING_TARGET).outcome is Outcome.FAIL


def test_t056_l3_fails_when_cname_has_no_address_records() -> None:
    name = "www.google.com"
    cname_only = _text(
        dns_query(1, "0x42", name),
        dns_response(2, "0x42", name, answers=[(name, 5, 300, TARGET)]),
    )
    assert _l3(cname_only, _l3_upstream(TARGET)).outcome is Outcome.FAIL


@pytest.mark.parametrize(
    "answers",
    [
        [("www.google.com", 5, 300, "other.example"), (TARGET, 1, 120, "216.239.38.120")],
        [("other.example", 5, 300, TARGET), (TARGET, 1, 120, "216.239.38.120")],
        [("www.google.com", 5, 300, TARGET), ("other.example", 1, 120, "216.239.38.120")],
        [("www.google.com", 5, 300, TARGET), (TARGET, 28, 120, "2001:4860:4802:32::78")],
    ],
)
def test_t056_l3_fails_on_wrong_cname_owner_target_or_record_type(answers: list[Rec]) -> None:
    name = "www.google.com"
    text = _text(dns_query(1, "0x42", name), dns_response(2, "0x42", name, answers=answers))
    assert _l3(text, _l3_upstream(TARGET)).outcome is Outcome.FAIL


def test_t056_l3_ignores_an_address_in_the_additional_section() -> None:
    name = "www.google.com"
    text = _text(
        dns_query(1, "0x42", name),
        dns_response(2, "0x42", name, answers=[(name, 5, 300, TARGET)], extra=[(TARGET, 1, 120, "216.239.38.120")]),
    )
    assert _l3(text, _l3_upstream(TARGET)).outcome is Outcome.FAIL


def test_t056_l3_fails_on_a_bad_rcode() -> None:
    name = "www.google.com"
    text = _text(
        dns_query(1, "0x42", name),
        dns_response(2, "0x42", name, rcode=2, answers=safesearch_answers()),
    )
    assert _l3(text, _l3_upstream(TARGET)).outcome is Outcome.FAIL


def test_t056_l3_every_a_and_aaaa_exchange_must_have_the_cname() -> None:
    # The A reply is right, the AAAA reply for the same name is not: the lab fails.
    name = "www.google.com"
    text = _text(
        dns_query(1, "0x1", name),
        dns_response(2, "0x1", name, answers=safesearch_answers()),
        dns_query(3, "0x2", name, qtype=28),
        dns_response(4, "0x2", name, qtype=28, answers=[(name, 28, 300, "2a00::1")]),
    )
    assert _l3(text, _l3_upstream(TARGET)).outcome is Outcome.FAIL


def test_t056_l3_accepts_a_matching_aaaa_exchange_and_ignores_type_65() -> None:
    name = "www.google.com"
    text = _text(
        dns_query(1, "0x1", name),
        dns_response(2, "0x1", name, answers=safesearch_answers()),
        dns_query(3, "0x2", name, qtype=28),
        dns_response(4, "0x2", name, qtype=28, answers=safesearch_answers(qtype=28)),
        dns_query(5, "0x3", name, qtype=65),
        dns_response(6, "0x3", name, qtype=65, answers=[(name, 65, 300, "")]),
    )
    assert _l3(text, _l3_upstream(TARGET)).outcome is Outcome.PASS


def test_t056_l3_a_type_65_exchange_alone_is_not_evidence() -> None:
    name = "www.google.com"
    text = _text(
        dns_query(1, "0x3", name, qtype=65),
        dns_response(2, "0x3", name, qtype=65, answers=[(name, 65, 300, "")]),
    )
    assert _l3(text, _l3_upstream(TARGET)).outcome is Outcome.INCONCLUSIVE


def test_t056_l3_ignores_cname_in_an_unpaired_response() -> None:
    name = "www.google.com"
    unpaired = _text(
        dns_query(1, "0x1111", name),
        dns_response(2, "0x2222", name, answers=safesearch_answers()),
    )
    assert _l3(unpaired, _l3_upstream(TARGET)).outcome is Outcome.INCONCLUSIVE


def test_t056_l3_loopback_exchange_must_be_on_port_53() -> None:
    name = "www.google.com"
    off_port = _text(
        dns_query(1, "0x1", name, dport=5353),
        dns_response(2, "0x1", name, sport=5353, answers=safesearch_answers()),
    )
    assert _l3(off_port, _l3_upstream(TARGET)).outcome is Outcome.INCONCLUSIVE


def test_t056_l3_is_inconclusive_when_loopback_capture_is_empty() -> None:
    assert check_l3([], parse_dns(_l3_upstream(TARGET)), "www.google.com", TARGET).outcome is Outcome.INCONCLUSIVE


# --------------------------------------------------------------------------- L8


def test_t056_l8_passes_on_broadcast_request_and_matching_reply() -> None:
    check = check_l8(parse_arp(arp_exchange()), GATEWAY)
    assert check.outcome is Outcome.PASS
    assert GATEWAY_MAC in check.detail


def test_t056_l8_ignores_unrelated_arp_traffic() -> None:
    noise = _text(
        arp_row(1, BROADCAST, 1, "192.168.1.77", "aa:00:00:00:00:77", "192.168.1.88", "00:00:00:00:00:00"),
        arp_row(2, "aa:00:00:00:00:77", 2, "192.168.1.88", "aa:00:00:00:00:88", "192.168.1.77", "aa:00:00:00:00:77"),
        arp_row(3, BROADCAST, 3, "192.168.1.5", "aa:00:00:00:00:05", "192.168.1.6", "00:00:00:00:00:00"),
    )
    assert check_l8(parse_arp(noise + arp_exchange()), GATEWAY).outcome is Outcome.PASS
    # Only unrelated ARP traffic is missing evidence, not a contradiction.
    assert check_l8(parse_arp(noise), GATEWAY).outcome is Outcome.INCONCLUSIVE


def test_t056_l8_fails_when_reply_goes_to_a_different_mac() -> None:
    text = _text(
        arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, CLIENT_IP, "aa:bb:cc:de:ad:00"),
    )
    assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.FAIL


def test_t056_l8_fails_when_reply_goes_to_a_different_ip() -> None:
    text = _text(
        arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, "192.168.1.200", CLIENT_MAC),
    )
    assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.FAIL


def test_t056_l8_reply_before_the_request_is_not_evidence() -> None:
    text = _text(
        arp_row(9, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, CLIENT_IP, CLIENT_MAC),
        arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
    )
    assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.INCONCLUSIVE


def test_t056_l8_fails_when_request_is_not_a_broadcast() -> None:
    text = _text(
        arp_row(10, GATEWAY_MAC, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, CLIENT_IP, CLIENT_MAC),
    )
    assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.FAIL


def test_t056_l8_request_without_reply_and_empty_capture_are_inconclusive() -> None:
    request_only = arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00")
    assert check_l8(parse_arp(request_only + "\n"), GATEWAY).outcome is Outcome.INCONCLUSIVE
    assert check_l8(parse_arp(""), GATEWAY).outcome is Outcome.INCONCLUSIVE


def test_t056_l8_fails_when_the_reply_is_not_unicast_to_the_requester() -> None:
    for reply_eth_dst in (BROADCAST, "aa:bb:cc:de:ad:00"):
        text = _text(
            arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
            arp_row(11, reply_eth_dst, 2, GATEWAY, GATEWAY_MAC, CLIENT_IP, CLIENT_MAC),
        )
        assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.FAIL


OTHER_IP = "192.168.1.77"
OTHER_MAC = "aa:00:00:00:00:77"


def _l8_client(rows: str) -> Check:
    return check_l8(parse_arp(rows), GATEWAY, client_ip=CLIENT_IP)


def test_t056_l8_client_ip_passes_for_the_clients_own_exchange() -> None:
    assert _l8_client(arp_exchange()).outcome is Outcome.PASS


def test_t056_l8_client_ip_ignores_an_exchange_of_another_host() -> None:
    other = _text(
        arp_row(10, BROADCAST, 1, OTHER_IP, OTHER_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, OTHER_MAC, 2, GATEWAY, GATEWAY_MAC, OTHER_IP, OTHER_MAC),
    )
    assert check_l8(parse_arp(other), GATEWAY).outcome is Outcome.PASS  # without --client-ip it matches
    assert _l8_client(other).outcome is Outcome.INCONCLUSIVE


def test_t056_l8_client_ip_request_without_its_own_reply_is_inconclusive() -> None:
    # The gateway answered another host after our request: that proves nothing about our request.
    text = _text(
        arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, OTHER_MAC, 2, GATEWAY, GATEWAY_MAC, OTHER_IP, OTHER_MAC),
    )
    assert _l8_client(text).outcome is Outcome.INCONCLUSIVE
    # Someone else's reply is not a wrong reply to us, with or without --client-ip.
    assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.INCONCLUSIVE


def test_t056_l8_gratuitous_arp_from_the_gateway_alone_does_not_pass() -> None:
    # A gratuitous request/reply names the gateway as both sender and target: nobody asked.
    gratuitous = _text(
        arp_row(10, BROADCAST, 1, GATEWAY, GATEWAY_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, BROADCAST, 2, GATEWAY, GATEWAY_MAC, GATEWAY, GATEWAY_MAC),
    )
    assert check_l8(parse_arp(gratuitous), GATEWAY).outcome is Outcome.INCONCLUSIVE
    assert _l8_client(gratuitous).outcome is Outcome.INCONCLUSIVE


def test_t056_l8_a_gratuitous_reply_cannot_answer_a_request() -> None:
    request = arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00")
    gratuitous_reply = arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, GATEWAY, CLIENT_MAC)
    assert check_l8(parse_arp(_text(request, gratuitous_reply)), GATEWAY).outcome is Outcome.INCONCLUSIVE


def test_t056_l8_an_arp_probe_with_sender_0_0_0_0_is_not_a_request_or_a_reply_target() -> None:
    probe = arp_row(10, BROADCAST, 1, "0.0.0.0", CLIENT_MAC, GATEWAY, "00:00:00:00:00:00")
    reply = arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, "0.0.0.0", CLIENT_MAC)
    assert check_l8(parse_arp(_text(probe, reply)), GATEWAY).outcome is Outcome.INCONCLUSIVE


def test_t056_l8_client_ip_fails_when_the_reply_to_the_client_is_wrong() -> None:
    wrong_mac = _text(
        arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, CLIENT_IP, "aa:bb:cc:de:ad:00"),
    )
    assert _l8_client(wrong_mac).outcome is Outcome.FAIL
    broadcast_reply = _text(
        arp_row(10, BROADCAST, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, BROADCAST, 2, GATEWAY, GATEWAY_MAC, CLIENT_IP, CLIENT_MAC),
    )
    assert _l8_client(broadcast_reply).outcome is Outcome.FAIL


def test_t056_l8_client_ip_fails_when_the_clients_request_is_not_a_broadcast() -> None:
    text = _text(
        arp_row(10, GATEWAY_MAC, 1, CLIENT_IP, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, CLIENT_IP, CLIENT_MAC),
    )
    assert _l8_client(text).outcome is Outcome.FAIL


# --------------------------------------------------------------------------- L9a

HOST = "cloudflare-dns.com"


def test_t056_l9a_passes_when_host_is_sinkholed() -> None:
    assert check_l9a(parse_dns(loopback_blocked(HOST)), HOST).outcome is Outcome.PASS


def test_t056_l9a_only_needs_the_address_not_the_flags_or_ttl() -> None:
    text = _text(
        dns_query(1, "0x1", HOST),
        dns_response(2, "0x1", HOST, aa=True, answers=[(HOST, 1, 300, "0.0.0.0")]),
    )
    assert check_l9a(parse_dns(text), HOST).outcome is Outcome.PASS


def test_t056_l9a_fails_when_host_resolves_to_a_real_address() -> None:
    text = _text(
        dns_query(1, "0x1", HOST),
        dns_response(2, "0x1", HOST, answers=[(HOST, 1, 300, "104.16.248.249")]),
    )
    check = check_l9a(parse_dns(text), HOST)
    assert check.outcome is Outcome.FAIL
    assert "104.16.248.249" in check.detail


@pytest.mark.parametrize(
    "kwargs",
    [
        {"answers": []},
        {"rcode": 3},
        {"answers": [("other.example", 1, 60, "0.0.0.0")]},
        {"answers": [], "extra": [(HOST, 1, 60, "0.0.0.0")]},
    ],
)
def test_t056_l9a_fails_without_a_sinkhole_answer_owned_by_the_host(kwargs: dict[str, object]) -> None:
    text = _text(dns_query(1, "0x1", HOST), dns_response(2, "0x1", HOST, **kwargs))  # type: ignore[arg-type]
    assert check_l9a(parse_dns(text), HOST).outcome is Outcome.FAIL


def test_t056_l9a_fails_when_any_answer_record_carries_a_real_address() -> None:
    # A sinkhole reply holds 0.0.0.0 and nothing else: a real address under another owner name in
    # the same answer section (for example behind a CNAME) is still an address the client can use.
    answers = [(HOST, 1, 60, "0.0.0.0"), (HOST, 5, 60, "edge.example"), ("edge.example", 1, 60, "104.16.248.249")]
    text = _text(dns_query(1, "0x1", HOST), dns_response(2, "0x1", HOST, answers=answers))
    check = check_l9a(parse_dns(text), HOST)
    assert check.outcome is Outcome.FAIL
    assert "104.16.248.249" in check.detail


def test_t056_l9a_a_cname_next_to_the_sinkhole_fails() -> None:
    # A name that owns a CNAME may own no other data, so 0.0.0.0 plus a CNAME is not a sinkhole.
    answers = [(HOST, 1, 60, "0.0.0.0"), (HOST, 5, 60, "edge.example")]
    text = _text(dns_query(1, "0x1", HOST), dns_response(2, "0x1", HOST, answers=answers))
    check = check_l9a(parse_dns(text), HOST)
    assert check.outcome is Outcome.FAIL
    assert "CNAME" in check.detail


def test_t056_l9a_an_aaaa_exchange_in_the_capture_must_be_sinkholed_too() -> None:
    real_v6 = _text(
        dns_query(3, "0x2", HOST, qtype=28),
        dns_response(4, "0x2", HOST, qtype=28, answers=[(HOST, 28, 60, "2606:4700::6810:f8f9")]),
    )
    check = check_l9a(parse_dns(loopback_blocked(HOST) + real_v6), HOST)
    assert check.outcome is Outcome.FAIL
    assert "2606:4700::6810:f8f9" in check.detail
    sinkholed_v6 = loopback_blocked(HOST, qtype=28).replace("0x1a2b", "0x2")
    assert check_l9a(parse_dns(loopback_blocked(HOST) + sinkholed_v6), HOST).outcome is Outcome.PASS


def test_t056_l9a_a_real_ipv6_address_in_an_a_reply_fails() -> None:
    answers = [(HOST, 1, 60, "0.0.0.0"), (HOST, 28, 60, "2606:4700::6810:f8f9")]
    text = _text(dns_query(1, "0x1", HOST), dns_response(2, "0x1", HOST, answers=answers))
    assert check_l9a(parse_dns(text), HOST).outcome is Outcome.FAIL


def test_t056_l9a_a_real_address_fails_even_without_an_a_exchange() -> None:
    # Missing evidence is inconclusive, but a usable address for the DoH host is a contradiction.
    real_v6 = _text(
        dns_query(1, "0x2", HOST, qtype=28),
        dns_response(2, "0x2", HOST, qtype=28, answers=[(HOST, 28, 60, "2606:4700::6810:f8f9")]),
    )
    assert check_l9a(parse_dns(real_v6), HOST).outcome is Outcome.FAIL


def test_t056_l9a_every_exchange_must_be_sinkholed() -> None:
    text = _text(
        dns_query(1, "0x1", HOST),
        dns_response(2, "0x1", HOST),
        dns_query(3, "0x2", HOST),
        dns_response(4, "0x2", HOST, answers=[(HOST, 1, 60, "104.16.248.249")]),
    )
    assert check_l9a(parse_dns(text), HOST).outcome is Outcome.FAIL


def test_t056_l9a_missing_evidence_is_inconclusive() -> None:
    unpaired = _text(dns_query(1, "0x1", HOST), dns_response(2, "0x2", HOST))
    assert check_l9a(parse_dns(unpaired), HOST).outcome is Outcome.INCONCLUSIVE
    assert check_l9a(parse_dns(loopback_blocked("other.example")), HOST).outcome is Outcome.INCONCLUSIVE
    assert check_l9a([], HOST).outcome is Outcome.INCONCLUSIVE


def test_t056_l9a_exchange_must_be_on_loopback_port_53() -> None:
    off_port = _text(dns_query(1, "0x1", HOST, dport=5353), dns_response(2, "0x1", HOST, sport=5353))
    assert check_l9a(parse_dns(off_port), HOST).outcome is Outcome.INCONCLUSIVE
    off_loopback = _text(
        dns_query(1, "0x1", HOST, src="192.168.1.5", dst="192.168.1.1"),
        dns_response(2, "0x1", HOST, src="192.168.1.1", dst="192.168.1.5"),
    )
    assert check_l9a(parse_dns(off_loopback), HOST).outcome is Outcome.INCONCLUSIVE


# --------------------------------------------------------------------------- L9b


def _syn(frame: int, *, sport: int = 51000, dst: str = DOH_IP, dport: int = 443) -> str:
    """A client SYN (syn=1, ack=0). The same `sport` means the same connection attempt."""
    return tcp_row(frame, CLIENT_IP, dst, sport, dport, 1, 0)


def _syn_ack(frame: int, *, src: str = DOH_IP, sport: int = 443, cport: int = 51000) -> str:
    """A server SYN-ACK answering the client port `cport`."""
    return tcp_row(frame, src, CLIENT_IP, sport, cport, 1, 1)


def _ack(frame: int, *, sport: int = 51000, dst: str = DOH_IP, dport: int = 443) -> str:
    """The client's final handshake ACK (syn=0, ack=1)."""
    return tcp_row(frame, CLIENT_IP, dst, sport, dport, 0, 1)


def _good_control() -> str:
    """A complete handshake of one flow: SYN, SYN-ACK, ACK."""
    return _text(_syn(1), _syn_ack(2), _ack(3))


def _l9b(blocked: str, control: str, curl_exit: int = 7) -> Check:
    return check_l9b(parse_tcp(blocked), parse_tcp(control), DOH_IP, 443, curl_exit)


def test_t056_l9b_passes_when_nothing_reached_the_wire_and_curl_failed() -> None:
    # An outbound host-firewall block stops connect() before any SYN is sent: zero packets for
    # ip:port plus a non-zero curl exit code is the expected blocked run. It only counts together
    # with a control that proves the capture point sees this traffic.
    check = _l9b("", _good_control(), curl_exit=7)
    assert check.outcome is Outcome.PASS
    assert f"curl exit 7, no packet for {DOH_IP}:443, control handshake works" in check.detail
    unrelated = _text(tcp_row(1, CLIENT_IP, "10.9.9.9", 51000, 443, 1, 0), _syn(2, dport=853))
    assert _l9b(unrelated, _good_control()).outcome is Outcome.PASS


@pytest.mark.parametrize(
    "packet",
    [
        _syn(1),  # a SYN left the host: the block did not stop it there
        _text(_syn(1), _syn(2), _syn(3)),  # retries are still traffic
        _syn_ack(2),  # a SYN-ACK came back
        tcp_row(1, CLIENT_IP, DOH_IP, 51000, 443, 0, 1),  # an ACK-only packet to ip:port
        tcp_row(1, DOH_IP, CLIENT_IP, 443, 51000, 0, 0),  # a packet from ip:port with no flags set
    ],
)
def test_t056_l9b_fails_when_any_packet_for_the_address_was_seen_in_the_blocked_run(packet: str) -> None:
    check = _l9b(packet + "\n", _good_control())
    assert check.outcome is Outcome.FAIL
    assert f"traffic to/from {DOH_IP}:443 was seen in the blocked run" in check.detail
    assert "not stopped on the host" in check.detail


def test_t056_l9b_a_syn_ack_in_the_blocked_run_keeps_the_stale_list_hint() -> None:
    check = _l9b(_text(_syn(1), _syn_ack(2)), _good_control())
    assert check.outcome is Outcome.FAIL
    assert "not covered" in check.detail
    assert "stale" in check.detail
    # A SYN-ACK without its SYN in view (capture started late) is just as much a handshake.
    assert _l9b(_text(_syn_ack(2)), _good_control()).outcome is Outcome.FAIL


def test_t056_l9b_fails_when_curl_succeeded() -> None:
    check = _l9b("", _good_control(), curl_exit=0)
    assert check.outcome is Outcome.FAIL
    assert "curl exit 0" in check.detail


def test_t056_l9b_only_a_refused_connection_counts_as_blocked() -> None:
    # 7 = could not connect: a Windows outbound block refuses connect() at once.
    assert _l9b("", _good_control(), curl_exit=7).outcome is Outcome.PASS


@pytest.mark.parametrize("curl_exit", [-1, 1, 2, 3, 6, 28, 35])
def test_t056_l9b_other_curl_failures_are_inconclusive(curl_exit: int) -> None:
    # A curl that stopped before connecting (2 = bad option, 3 = bad URL, 6 = no name) also leaves
    # an empty capture, but says nothing about the firewall: it must never pass. 28 is a timeout,
    # which can also happen AFTER a connection was made (curl --max-time covers the whole transfer).
    check = _l9b("", _good_control(), curl_exit=curl_exit)
    assert check.outcome is Outcome.INCONCLUSIVE
    assert f"curl exit {curl_exit}" in check.detail


def test_t056_l9b_ignores_packets_for_other_addresses_or_ports_in_the_blocked_run() -> None:
    blocked = _text(_syn_ack(3, src="10.9.9.9"), _syn_ack(4, sport=853), _syn(5, dst="10.9.9.9"))
    assert _l9b(blocked, _good_control()).outcome is Outcome.PASS


def test_t056_l9b_empty_blocked_with_empty_control_is_inconclusive() -> None:
    # An empty blocked capture proves nothing unless the control shows the capture works.
    assert _l9b("", "").outcome is Outcome.INCONCLUSIVE
    assert check_l9b([], [], DOH_IP, 443, 7).outcome is Outcome.INCONCLUSIVE


@pytest.mark.parametrize(
    "control",
    [
        _text(_syn(1), _syn_ack(2)),  # the final ACK is missing
        _text(_syn(1), _syn_ack(2, cport=51999), _ack(3)),  # SYN-ACK answers another flow
        _text(_syn(1), _syn_ack(2), _ack(3, sport=51999)),  # the ACK belongs to another flow
        _text(_syn(1), _ack(2), _syn_ack(3)),  # the ACK comes before the SYN-ACK
        _text(_syn_ack(2), _ack(3)),  # no SYN to answer
        _text(_syn(1), _syn_ack(2, src="10.9.9.9"), _ack(3)),  # SYN-ACK from another address
        _text(_syn(1, dport=853), _syn_ack(2, sport=853), _ack(3, dport=853)),  # another port
        _text(_syn(1), _syn(2)),  # unanswered SYNs only
        _text(_syn_ack(1), _syn(2), _ack(3)),  # SYN-ACK before the SYN
        "",  # empty control
    ],
)
def test_t056_l9b_incomplete_control_handshake_is_inconclusive(control: str) -> None:
    assert _l9b("", control).outcome is Outcome.INCONCLUSIVE


def test_t056_l9b_control_may_hold_several_flows_if_one_completes() -> None:
    control = _text(_syn(1, sport=51001), _syn(2), _syn_ack(3), _ack(4))
    assert _l9b("", control).outcome is Outcome.PASS


# --------------------------------------------------------------------------- L2dot

RESOLVER_IP = "192.168.56.10"
DOT_NAME = "t064-ab12.test"
DOT_LOG = [f"QUERY dot {DOT_NAME} A"]


def wire_row(
    frame: int,
    src: str,
    dst: str,
    *,
    transport: str = "tcp",
    sport: int = 51000,
    dport: int = 853,
    syn: int = 0,
    ack: int = 0,
    tls: str = "",
    ext: str = "",
    qname: str = "",
    stream: int = 0,
    length: int = 100,
    cap: int | None = None,
    icmp: str = "",
    drops: int | str = "",
    rec: str = "",
) -> str:
    """One row in `WIRE_FIELDS` order; an address with a colon goes into the IPv6 columns.

    `icmp` is the ICMP type; the ports, flags and DNS cells then describe the packet QUOTED inside
    the ICMP message, exactly as tshark prints them.
    """
    v6 = ":" in src
    ports = (sport, dport) if transport == "tcp" else ("", "")
    uports = (sport, dport) if transport == "udp" else ("", "")
    flags = (syn, ack) if transport == "tcp" else ("", "")
    return _row(
        frame,
        length,
        length if cap is None else cap,
        drops,
        "" if v6 else src,
        "" if v6 else dst,
        src if v6 else "",
        dst if v6 else "",
        stream if transport == "tcp" else "",
        *ports,
        *uports,
        *flags,
        "" if v6 else icmp,
        icmp if v6 else "",
        tls,
        ext,
        rec,
        qname,
    )


def _dot_flow(*, ext: str = "10,13", hello: bool = True, stream: int = 0, app: str = "both") -> list[str]:
    """A good DoT connection: handshake, ClientHello, then application data in the `app` directions.

    `app` is "both", "client", "server" or "none" (who sent TLS record type 23 after the hello).
    """
    rows = [
        wire_row(1, CLIENT_IP, RESOLVER_IP, syn=1, stream=stream),
        wire_row(2, RESOLVER_IP, CLIENT_IP, sport=853, dport=51000, syn=1, ack=1, stream=stream),
        wire_row(3, CLIENT_IP, RESOLVER_IP, ack=1, stream=stream),
    ]
    if hello:
        rows.append(wire_row(4, CLIENT_IP, RESOLVER_IP, ack=1, tls="1", ext=ext, rec="22", stream=stream))
    rows.append(wire_row(5, RESOLVER_IP, CLIENT_IP, sport=853, dport=51000, ack=1, tls="2", rec="22", stream=stream))
    if app in {"both", "client"}:
        rows.append(wire_row(6, CLIENT_IP, RESOLVER_IP, ack=1, rec="23", stream=stream))
    if app in {"both", "server"}:
        rows.append(wire_row(7, RESOLVER_IP, CLIENT_IP, sport=853, dport=51000, ack=1, rec="23", stream=stream))
    return rows


def _l2dot(*rows: str, log: list[str] | None = None, name: str = DOT_NAME, ip: str = RESOLVER_IP) -> Check:
    return check_l2dot(parse_wire(_text(*rows)), ip, name, DOT_LOG if log is None else log)


def test_t064_l2dot_passes_on_handshake_hello_without_sni_and_a_dot_log_line() -> None:
    verdict = _l2dot(*_dot_flow())
    assert verdict.outcome is Outcome.PASS
    assert verdict.name == "l2dot"
    assert f"{RESOLVER_IP}:853" in verdict.detail


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_t064_l2dot_fails_on_port_53_traffic_leaving_the_pc(transport: str) -> None:
    leak = wire_row(9, CLIENT_IP, "8.8.8.8", transport=transport, sport=40000, dport=53)
    verdict = _l2dot(*_dot_flow(), leak)
    assert verdict.outcome is Outcome.FAIL
    assert "port-53" in verdict.detail
    assert "9" in verdict.detail


def test_t064_l2dot_fails_on_ipv6_port_53_traffic() -> None:
    leak = wire_row(9, "2001:db8::50", "2001:db8::1", transport="udp", sport=40000, dport=53)
    verdict = _l2dot(*_dot_flow(), leak)
    assert verdict.outcome is Outcome.FAIL
    assert "port-53" in verdict.detail


def test_t064_l2dot_a_reply_from_the_resolver_with_source_port_53_is_not_a_violation() -> None:
    reply = wire_row(9, RESOLVER_IP, CLIENT_IP, transport="udp", sport=53, dport=40000)
    assert _l2dot(*_dot_flow(), reply).outcome is Outcome.PASS


def test_t064_l2dot_port_53_towards_the_resolver_itself_is_still_a_violation() -> None:
    leak = wire_row(9, CLIENT_IP, RESOLVER_IP, transport="udp", sport=40000, dport=53)
    assert _l2dot(*_dot_flow(), leak).outcome is Outcome.FAIL


def test_t064_l2dot_port_53_traffic_on_loopback_is_ignored() -> None:
    local = wire_row(9, "127.0.0.1", "127.0.0.1", transport="udp", sport=40000, dport=53)
    assert _l2dot(*_dot_flow(), local).outcome is Outcome.PASS


def test_t064_l2dot_fails_when_the_question_is_readable_off_the_pc() -> None:
    # Not on port 53 (a tunnel or odd port), but the name itself is readable.
    odd = wire_row(9, CLIENT_IP, RESOLVER_IP, transport="udp", sport=40000, dport=5353, qname=DOT_NAME)
    verdict = _l2dot(*_dot_flow(), odd)
    assert verdict.outcome is Outcome.FAIL
    assert "readable" in verdict.detail
    assert "9" in verdict.detail


def test_t064_l2dot_a_readable_question_on_loopback_is_ignored() -> None:
    local = wire_row(9, "127.0.0.1", "127.0.0.1", transport="udp", sport=40000, dport=5353, qname=DOT_NAME)
    assert _l2dot(*_dot_flow(), local).outcome is Outcome.PASS


def test_t064_l2dot_a_readable_question_for_another_name_does_not_fail_this_check() -> None:
    other = wire_row(9, CLIENT_IP, RESOLVER_IP, transport="udp", sport=40000, dport=5353, qname="other.test")
    assert _l2dot(*_dot_flow(), other).outcome is Outcome.PASS


def test_t064_l2dot_fails_when_the_client_hello_carries_a_server_name_extension() -> None:
    verdict = _l2dot(*_dot_flow(ext="0,10,13"))
    assert verdict.outcome is Outcome.FAIL
    assert "frame 4" in verdict.detail
    assert "server_name" in verdict.detail


def test_t064_l2dot_a_client_hello_with_other_extensions_only_passes() -> None:
    assert _l2dot(*_dot_flow(ext="10,13,16,43")).outcome is Outcome.PASS
    assert _l2dot(*_dot_flow(ext="")).outcome is Outcome.PASS


def test_t064_l2dot_fails_when_the_resolver_log_shows_the_name_over_udp() -> None:
    verdict = _l2dot(*_dot_flow(), log=[*DOT_LOG, f"QUERY udp {DOT_NAME} A"])
    assert verdict.outcome is Outcome.FAIL
    assert "UDP" in verdict.detail


def test_t064_l2dot_a_udp_log_line_with_another_type_token_is_ignored() -> None:
    assert _l2dot(*_dot_flow(), log=[*DOT_LOG, f"QUERY udp {DOT_NAME} HTTPS"]).outcome is Outcome.PASS


def test_t064_l2dot_a_udp_log_line_for_another_name_is_not_a_failure() -> None:
    assert _l2dot(*_dot_flow(), log=[*DOT_LOG, "QUERY udp other.test A"]).outcome is Outcome.PASS


def test_t064_l2dot_a_failure_wins_over_a_missing_handshake() -> None:
    leak = wire_row(9, CLIENT_IP, "8.8.8.8", transport="udp", sport=40000, dport=53)
    assert _l2dot(leak).outcome is Outcome.FAIL
    assert _l2dot(log=[f"QUERY udp {DOT_NAME} A"]).outcome is Outcome.FAIL


def test_t064_l2dot_capture_started_late_without_the_syn_is_inconclusive() -> None:
    verdict = _l2dot(*_dot_flow()[1:])
    assert verdict.outcome is Outcome.INCONCLUSIVE
    assert "handshake" in verdict.detail


def test_t064_l2dot_handshake_without_a_client_hello_is_inconclusive() -> None:
    verdict = _l2dot(*_dot_flow(hello=False))
    assert verdict.outcome is Outcome.INCONCLUSIVE
    assert "ClientHello" in verdict.detail


def test_t064_l2dot_a_client_hello_to_another_server_does_not_count() -> None:
    other = wire_row(4, CLIENT_IP, "192.168.56.99", ack=1, tls="1")
    rows = [*_dot_flow(hello=False), other]
    assert _l2dot(*rows).outcome is Outcome.INCONCLUSIVE


@pytest.mark.parametrize(
    "log",
    [
        [],
        ["QUERY dot other.test A"],
        ["QUERY dot x.test AAAA"],
        [f"QUERY dot {DOT_NAME} AAAA"],
        [f"QUERY dot {DOT_NAME} HTTPS"],
        [f"QUERY dot {DOT_NAME}"],
        [f"QUERY dot {DOT_NAME} A extra"],
    ],
)
def test_t064_l2dot_a_log_without_the_dot_line_is_inconclusive(log: list[str]) -> None:
    verdict = _l2dot(*_dot_flow(), log=log)
    assert verdict.outcome is Outcome.INCONCLUSIVE
    assert "resolver log" in verdict.detail


def test_t064_l2dot_name_match_ignores_case_and_a_trailing_dot() -> None:
    log = [f"QUERY dot {DOT_NAME.upper()}. A"]
    assert _l2dot(*_dot_flow(), log=log).outcome is Outcome.PASS
    assert _l2dot(*_dot_flow(), name=DOT_NAME.upper() + ".").outcome is Outcome.PASS


def test_t064_l2dot_a_comma_list_in_the_source_address_takes_the_first_element() -> None:
    rows = parse_wire(
        _text(*_dot_flow(), wire_row(9, "192.168.1.50,10.0.0.1", "8.8.8.8", transport="udp", sport=1, dport=53))
    )
    assert rows[-1].src == "192.168.1.50"
    assert check_l2dot(rows, RESOLVER_IP, DOT_NAME, DOT_LOG).outcome is Outcome.FAIL


def test_t064_l2dot_a_udp_aaaa_log_line_is_also_a_failure() -> None:
    assert _l2dot(*_dot_flow(), log=[*DOT_LOG, f"QUERY udp {DOT_NAME} AAAA"]).outcome is Outcome.FAIL


def test_t064_l2dot_dropped_packets_are_inconclusive() -> None:
    verdict = _l2dot(*_dot_flow(), wire_row(9, CLIENT_IP, "8.8.8.8", transport="udp", dport=5000, drops=3))
    assert verdict.outcome is Outcome.INCONCLUSIVE
    assert "dropped packet" in verdict.detail
    assert "truncated" not in verdict.detail and "snaplen" not in verdict.detail


def test_t064_l2dot_a_zero_or_blank_drop_count_is_fine() -> None:
    assert (
        _l2dot(*_dot_flow(), wire_row(9, CLIENT_IP, "8.8.8.8", transport="udp", dport=5000, drops=0)).outcome
        is Outcome.PASS
    )


def test_t064_l2dot_a_leak_still_fails_when_packets_were_dropped() -> None:
    leak = wire_row(9, CLIENT_IP, "8.8.8.8", transport="udp", sport=40000, dport=53, drops=2)
    assert _l2dot(*_dot_flow(), leak).outcome is Outcome.FAIL


@pytest.mark.parametrize("app", ["none", "client", "server"])
def test_t064_l2dot_a_connection_without_application_data_both_ways_is_inconclusive(app: str) -> None:
    verdict = _l2dot(*_dot_flow(app=app))
    assert verdict.outcome is Outcome.INCONCLUSIVE
    assert "no application data both ways" in verdict.detail


def test_t064_l2dot_application_data_on_another_connection_does_not_count() -> None:
    other = [
        wire_row(20, CLIENT_IP, RESOLVER_IP, ack=1, rec="23", stream=1, sport=51001),
        wire_row(21, RESOLVER_IP, CLIENT_IP, sport=853, dport=51001, ack=1, rec="23", stream=1),
    ]
    assert _l2dot(*_dot_flow(app="none"), *other).outcome is Outcome.INCONCLUSIVE


def test_t064_l2dot_a_record_list_with_application_data_among_others_counts() -> None:
    mixed = [
        wire_row(6, CLIENT_IP, RESOLVER_IP, ack=1, rec="22,23"),
        wire_row(7, RESOLVER_IP, CLIENT_IP, sport=853, dport=51000, ack=1, rec="23,23"),
    ]
    assert _l2dot(*_dot_flow(app="none"), *mixed).outcome is Outcome.PASS


def test_t064_l2dot_truncated_frames_are_inconclusive() -> None:
    cut = wire_row(9, CLIENT_IP, "8.8.8.8", transport="udp", sport=40000, dport=5000, length=200, cap=96)
    verdict = _l2dot(*_dot_flow(), cut)
    assert verdict.outcome is Outcome.INCONCLUSIVE
    assert "cut 1 frame(s) short" in verdict.detail
    assert "snaplen" in verdict.detail


def test_t064_l2dot_a_leak_still_fails_when_frames_are_truncated() -> None:
    leak = wire_row(9, CLIENT_IP, "8.8.8.8", transport="udp", sport=40000, dport=53, length=200, cap=96)
    assert _l2dot(*_dot_flow(), leak).outcome is Outcome.FAIL


def test_t064_l2dot_handshake_and_hello_on_different_connections_are_inconclusive() -> None:
    handshake = _dot_flow(hello=False, stream=0)
    hello = wire_row(8, CLIENT_IP, RESOLVER_IP, ack=1, tls="1", ext="10", rec="22", stream=1, sport=51001)
    verdict = _l2dot(*handshake, hello)
    assert verdict.outcome is Outcome.INCONCLUSIVE
    assert "no single TCP connection" in verdict.detail


def test_t064_l2dot_passes_when_one_of_several_connections_is_complete() -> None:
    other = [
        wire_row(20, CLIENT_IP, RESOLVER_IP, syn=1, stream=1, sport=51001),
        wire_row(21, CLIENT_IP, RESOLVER_IP, ack=1, tls="1", ext="10", rec="22", stream=1, sport=51001),
    ]
    assert _l2dot(*other, *_dot_flow(stream=0)).outcome is Outcome.PASS


def test_t064_l2dot_an_icmp_error_quoting_inbound_port_53_is_not_a_leak() -> None:
    # The VM sends "port unreachable" (ICMP type 3). tshark fills the port and DNS cells from the
    # QUOTED inbound UDP/53 packet, so a naive reader would think the VM sent to port 53.
    quote = wire_row(
        9, CLIENT_IP, "203.0.113.7", transport="udp", sport=40000, dport=53, icmp="3", qname=DOT_NAME, tls="1", ext="0"
    )
    assert _l2dot(*_dot_flow(), quote).outcome is Outcome.PASS
    quote6 = wire_row(10, "2001:db8::50", "2001:db8::7", transport="udp", sport=1, dport=53, icmp="1")
    assert _l2dot(*_dot_flow(), quote6).outcome is Outcome.PASS


def test_t064_l2dot_matches_the_resolver_across_ipv6_spellings() -> None:
    ip = "2001:0DB8:0:0:0:0:0:53"
    client = "2001:db8::50"
    flow = [
        wire_row(1, client, "2001:db8::53", syn=1),
        wire_row(2, "2001:db8::53", client, sport=853, dport=51000, syn=1, ack=1),
        wire_row(3, client, "2001:db8::53", ack=1),
        wire_row(4, client, "2001:db8::53", ack=1, tls="1", ext="10", rec="22"),
        wire_row(5, client, "2001:db8::53", ack=1, rec="23"),
        wire_row(6, "2001:db8::53", client, sport=853, dport=51000, ack=1, rec="23"),
    ]
    assert _l2dot(*flow, ip=ip).outcome is Outcome.PASS
    reply = wire_row(9, "2001:db8::53", client, transport="udp", sport=53, dport=40000)
    assert _l2dot(*flow, reply, ip=ip).outcome is Outcome.PASS
    leak = wire_row(9, client, "2001:db8::99", transport="udp", sport=40000, dport=53)
    assert _l2dot(*flow, leak, ip=ip).outcome is Outcome.FAIL


def test_t064_l2dot_matches_a_scoped_link_local_resolver_address() -> None:
    flow = [
        wire_row(1, "fe80::50", "fe80::53", syn=1),
        wire_row(2, "fe80::53", "fe80::50", sport=853, dport=51000, syn=1, ack=1),
        wire_row(3, "fe80::50", "fe80::53", ack=1),
        wire_row(4, "fe80::50", "fe80::53", ack=1, tls="1", ext="10", rec="22"),
        wire_row(5, "fe80::50", "fe80::53", ack=1, rec="23"),
        wire_row(6, "fe80::53", "fe80::50", sport=853, dport=51000, ack=1, rec="23"),
    ]
    assert _l2dot(*flow, ip="fe80::53%12").outcome is Outcome.PASS


def test_t064_l2dot_a_missing_log_is_inconclusive_but_never_hides_a_packet_failure() -> None:
    rows = parse_wire(_text(*_dot_flow()))
    verdict = check_l2dot(rows, RESOLVER_IP, DOT_NAME, None, log_path="r.log")
    assert verdict.outcome is Outcome.INCONCLUSIVE
    assert "cannot read the resolver log r.log" in verdict.detail
    leak = parse_wire(_text(*_dot_flow(), wire_row(9, CLIENT_IP, "8.8.8.8", transport="udp", sport=1, dport=53)))
    assert check_l2dot(leak, RESOLVER_IP, DOT_NAME, None).outcome is Outcome.FAIL


def test_t064_parse_wire_reads_fields_and_drops_bad_lines() -> None:
    text = _text(
        wire_row(7, CLIENT_IP, RESOLVER_IP, syn=1),
        wire_row(8, "2001:db8::50", "2001:db8::1", transport="udp", sport=40000, dport=53, qname="a.test,b.test"),
        _row("x", *[""] * (len(WIRE_FIELDS) - 1)),  # frame number is not an integer
        "1\t2\t3",  # wrong cell count
    )
    first, second = parse_wire(text)
    assert (first.frame, first.src, first.transport, first.sport, first.dport, first.syn) == (
        7,
        CLIENT_IP,
        "tcp",
        51000,
        853,
        True,
    )
    assert (second.src, second.dst, second.transport, second.dport) == ("2001:db8::50", "2001:db8::1", "udp", 53)
    assert second.qnames == ("a.test", "b.test")
    assert (first.stream, first.truncated, second.truncated) == (0, False, False)
    assert (first.dropped, first.record_types) == (0, ())


def test_t064_parse_wire_marks_a_frame_whose_captured_length_is_short() -> None:
    cut, whole = parse_wire(
        _text(wire_row(1, CLIENT_IP, RESOLVER_IP, length=300, cap=96), wire_row(2, CLIENT_IP, RESOLVER_IP))
    )
    assert cut.truncated and not whole.truncated


def test_t064_parse_wire_blanks_the_quoted_fields_of_an_icmp_packet() -> None:
    (row,) = parse_wire(
        _text(
            wire_row(
                1, CLIENT_IP, "8.8.8.8", transport="udp", dport=53, icmp="3", qname="a.test", tls="1", ext="0", rec="23"
            )
        )
    )
    assert (row.transport, row.sport, row.dport, row.tls_types, row.ext_types, row.qnames, row.record_types) == (
        "",
        None,
        None,
        (),
        (),
        (),
        (),
    )


def test_t064_parse_wire_reads_the_drop_count_and_tls_record_types() -> None:
    (row,) = parse_wire(_text(wire_row(1, CLIENT_IP, RESOLVER_IP, drops=4, rec="22,23")))
    assert (row.dropped, row.record_types) == (4, (22, 23))


def test_t064_read_resolver_log_decodes_by_byte_order_mark(tmp_path: Path) -> None:
    line = f"QUERY dot {DOT_NAME} A\r\n"
    files = {
        "le.log": b"\xff\xfe" + line.encode("utf-16-le"),
        "be.log": b"\xfe\xff" + line.encode("utf-16-be"),
        "bom8.log": b"\xef\xbb\xbf" + line.encode(),
        "plain.log": line.encode(),
    }
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
        assert read_resolver_log(str(tmp_path / name)) == [line.strip()], name


def test_t064_read_resolver_log_returns_none_when_unreadable(tmp_path: Path) -> None:
    assert read_resolver_log(str(tmp_path / "missing.log")) is None


def test_t064_main_l2dot_reads_a_utf16_log_and_returns_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "resolver.log"
    log.write_bytes(b"\xff\xfe" + f"QUERY dot {DOT_NAME} A\r\n".encode("utf-16-le"))
    runner = _fake_runner({"cap": _text(*_dot_flow())})
    argv = ["l2dot", "--capture", "cap", "--resolver-ip", RESOLVER_IP, "--name", DOT_NAME, "--resolver-log", str(log)]
    assert main(argv, runner=runner) == 0
    assert capsys.readouterr().out.startswith("PASS l2dot")


def test_t064_main_l2dot_missing_log_file_is_inconclusive(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    runner = _fake_runner({"cap": _text(*_dot_flow())})
    argv = ["l2dot", "--capture", "cap", "--resolver-ip", RESOLVER_IP, "--name", DOT_NAME]
    argv += ["--resolver-log", str(tmp_path / "nope.log")]
    assert main(argv, runner=runner) == 2
    assert "cannot read the resolver log" in capsys.readouterr().out


def test_t064_main_l2dot_a_missing_log_does_not_hide_a_leak(tmp_path: Path) -> None:
    leak = wire_row(9, CLIENT_IP, "8.8.8.8", transport="udp", sport=40000, dport=53)
    runner = _fake_runner({"cap": _text(*_dot_flow(), leak)})
    argv = ["l2dot", "--capture", "cap", "--resolver-ip", RESOLVER_IP, "--name", DOT_NAME]
    assert main([*argv, "--resolver-log", str(tmp_path / "nope.log")], runner=runner) == 1


def test_t064_main_l2dot_runner_error_is_inconclusive(tmp_path: Path) -> None:
    log = tmp_path / "resolver.log"
    log.write_text(f"QUERY dot {DOT_NAME} A\n", encoding="utf-8")
    argv = [
        "l2dot",
        "--capture",
        "missing",
        "--resolver-ip",
        RESOLVER_IP,
        "--name",
        DOT_NAME,
        "--resolver-log",
        str(log),
    ]
    assert main(argv, runner=_fake_runner({})) == 2


def test_t064_main_l2dot_requires_all_options() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["l2dot", "--capture", "cap"], runner=_fake_runner({}))
    assert excinfo.value.code == 2


# --------------------------------------------------------------------------- CLI


def _fake_runner(texts: dict[str, str]) -> lab_check.Runner:
    """Build a runner that returns canned text per file path, whatever the field list is."""

    def _run(path: str, fields: Sequence[str]) -> RunResult:
        if path not in texts:
            return RunResult(error=f"no such file: {path}")
        expected = {len(DNS_FIELDS): "dns", len(ARP_FIELDS): "arp", len(TCP_FIELDS): "tcp", len(WIRE_FIELDS): "wire"}
        assert len(fields) in expected
        return RunResult(text=texts[path])

    return _run


def test_t056_main_l3_returns_0_on_pass(capsys: pytest.CaptureFixture[str]) -> None:
    runner = _fake_runner({"a": safesearch_loopback(), "b": _l3_upstream("forcesafesearch.google.com")})
    argv = [
        "l3",
        "--loopback",
        "a",
        "--upstream",
        "b",
        "--name",
        "www.google.com",
        "--target",
        "forcesafesearch.google.com",
    ]
    assert main(argv, runner=runner) == 0
    assert capsys.readouterr().out.startswith("PASS l3")


def test_t056_main_returns_1_on_fail_and_2_on_inconclusive() -> None:
    runner = _fake_runner(
        {"a": safesearch_loopback(), "b": _l3_upstream("forcesafesearch.google.com", "www.google.com"), "c": ""}
    )
    base = ["l3", "--loopback", "a", "--name", "www.google.com", "--target", "forcesafesearch.google.com"]
    assert main([*base, "--upstream", "b"], runner=runner) == 1
    assert main([*base, "--upstream", "c"], runner=runner) == 2


def test_t056_main_l1_l8_l9a_l9b_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    runner = _fake_runner(
        {
            "dns": loopback_blocked("blocked.example"),
            "arp": arp_exchange(),
            "blocked": "",
            "control": _good_control(),
        }
    )
    assert main(["l1", "--loopback", "dns", "--name", "blocked.example"], runner=runner) == 0
    assert main(["l1", "--loopback", "dns", "--name", "blocked.example", "--qtype", "AAAA"], runner=runner) == 2
    assert main(["l8", "--capture", "arp", "--gateway", GATEWAY], runner=runner) == 0
    assert main(["l9a", "--loopback", "dns", "--host", "blocked.example"], runner=runner) == 0
    assert (
        main(
            [
                "l9b",
                "--blocked",
                "blocked",
                "--control",
                "control",
                "--ip",
                DOH_IP,
                "--port",
                "443",
                "--blocked-curl-exit",
                "7",
            ],
            runner=runner,
        )
        == 0
    )
    assert "PASS l9b" in capsys.readouterr().out


def test_t056_main_l9b_needs_the_curl_exit_code_and_fails_on_exit_0() -> None:
    runner = _fake_runner({"blocked": "", "control": _good_control()})
    base = ["l9b", "--blocked", "blocked", "--control", "control", "--ip", DOH_IP]
    with pytest.raises(SystemExit) as excinfo:
        main(base, runner=runner)
    assert excinfo.value.code == 2
    assert main([*base, "--blocked-curl-exit", "0"], runner=runner) == 1
    assert main([*base, "--blocked-curl-exit", "7"], runner=runner) == 0
    assert main([*base, "--blocked-curl-exit", "28"], runner=runner) == 2


def test_t056_main_l8_accepts_client_ip() -> None:
    runner = _fake_runner({"arp": arp_exchange()})
    base = ["l8", "--capture", "arp", "--gateway", GATEWAY]
    assert main([*base, "--client-ip", CLIENT_IP], runner=runner) == 0
    assert main([*base, "--client-ip", "192.168.1.99"], runner=runner) == 2


def test_t056_main_l2_accepts_repeated_name_options() -> None:
    upstream = _text(upstream_query(1, "one.example"), upstream_query(2, "two.example", sport=42002))
    runner = _fake_runner({"lo": _two_name_loopback(), "up": upstream})
    argv = ["l2", "--loopback", "lo", "--upstream", "up", "--name", "one.example", "--name", "two.example"]
    assert main(argv, runner=runner) == 0
    assert main(argv[:-2], runner=_fake_runner({"lo": _two_name_loopback(), "up": ""})) == 2


def test_t056_main_l2_passes_with_fake_runner() -> None:
    runner = _fake_runner({"lo": _l2_loopback(), "up": _text(upstream_query(1, "fresh.example"))})
    argv = ["l2", "--loopback", "lo", "--upstream", "up", "--name", "fresh.example"]
    assert main(argv, runner=runner) == 0


def test_t056_main_reports_runner_error_as_inconclusive(capsys: pytest.CaptureFixture[str]) -> None:
    def broken(path: str, fields: Sequence[str]) -> RunResult:
        return RunResult(error="tshark was not found")

    assert main(["l8", "--capture", "x", "--gateway", GATEWAY], runner=broken) == 2
    out = capsys.readouterr().out
    assert out.startswith("INCONCLUSIVE")
    assert "tshark was not found" in out


def test_t056_main_rejects_unknown_subcommand() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["l99"], runner=_fake_runner({}))
    assert excinfo.value.code == 2


# --------------------------------------------------------------------------- default_runner


def test_t056_default_runner_is_inconclusive_when_tshark_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lab_check, "_find_tshark", lambda: None)
    result = default_runner("capture.pcapng", DNS_FIELDS)
    assert result.text == ""
    assert "tshark" in result.error


def test_t056_default_runner_uses_an_argument_list_without_a_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    class _Done:
        returncode = 0
        stdout = "row\n"
        stderr = ""

    def fake_run(args: object, **kwargs: object) -> _Done:
        seen["args"] = args
        seen["kwargs"] = kwargs
        return _Done()

    monkeypatch.setattr(lab_check, "_find_tshark", lambda: "/usr/bin/tshark")
    monkeypatch.setattr(subprocess, "run", fake_run)
    result = default_runner("capture.pcapng", ARP_FIELDS)
    args = seen["args"]
    assert isinstance(args, list)
    assert args[:3] == ["/usr/bin/tshark", "-r", "capture.pcapng"]
    assert "-T" in args
    assert "-n" in args  # no name resolution: the checker must never trigger DNS lookups
    # Reassembly: a ClientHello or DNS message split over several segments is still seen whole.
    assert [args[i + 1] for i, a in enumerate(args) if a == "-o"] == [
        "tcp.desegment_tcp_streams:TRUE",
        "tcp.reassemble_out_of_order:TRUE",
        "tls.desegment_ssl_records:TRUE",
    ]
    assert "separator=/t" in args
    assert "occurrence=a" in args
    assert [args[i + 1] for i, a in enumerate(args) if a == "-e"] == list(ARP_FIELDS)
    kwargs = seen["kwargs"]
    assert isinstance(kwargs, dict)
    assert not kwargs.get("shell", False)
    assert kwargs.get("timeout")
    assert kwargs.get("encoding") == "utf-8"
    assert kwargs.get("errors") == "replace"
    assert result.text == "row\n"
    assert result.error == ""


def test_t056_default_runner_reports_tshark_failure_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Failed:
        returncode = 2
        stdout = ""
        stderr = "tshark: The file doesn't exist.\n"

    monkeypatch.setattr(lab_check, "_find_tshark", lambda: "tshark")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Failed())
    assert "doesn't exist" in default_runner("nope.pcapng", TCP_FIELDS).error

    def slow(*args: object, **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd="tshark", timeout=1)

    monkeypatch.setattr(subprocess, "run", slow)
    assert "timed out" in default_runner("big.pcapng", TCP_FIELDS).error
