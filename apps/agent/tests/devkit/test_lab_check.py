"""Unit tests for `devkit/lab_check.py` using hand-written `tshark -T fields` text.

The checker only parses text, so these tests need no `tshark`, no capture file and no network.
Every lab has one passing sample and several negative samples: a fact that is missing, or that is
present in the wrong packet, must never turn into a PASS.

Owner: SV-Client · Task: T-056
"""

from __future__ import annotations

from collections.abc import Sequence

import pytest
from devkit import lab_check
from devkit.lab_check import (
    ARP_FIELDS,
    DNS_FIELDS,
    TCP_FIELDS,
    Check,
    Outcome,
    RunResult,
    check_l1,
    check_l2,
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
    render,
)

GATEWAY = "192.168.1.1"
GATEWAY_MAC = "aa:bb:cc:00:00:01"
CLIENT_MAC = "aa:bb:cc:00:00:99"
BROADCAST = "ff:ff:ff:ff:ff:ff"
DOH_IP = "104.16.248.249"


# --------------------------------------------------------------------------- sample builders


def _row(*cells: object) -> str:
    """Join cells with tabs exactly like `tshark -E separator=/t` does."""
    return "\t".join(str(c) for c in cells)


def _text(*rows: str) -> str:
    """Join rows into one capture text with a trailing newline."""
    return "\n".join(rows) + "\n"


def dns_query(
    frame: int,
    dns_id: str,
    name: str,
    *,
    qtype: int = 1,
    src: str = "127.0.0.1",
    dst: str = "127.0.0.1",
    sport: int = 50000,
    dport: int = 53,
) -> str:
    """One DNS query row (QR=0, RD=1) in `DNS_FIELDS` order."""
    return _row(frame, src, dst, sport, dport, dns_id, 0, 1, 0, 0, name, qtype, "", "", "", "", "")


def dns_response(
    frame: int,
    dns_id: str,
    name: str,
    *,
    qtype: int = 1,
    src: str = "127.0.0.1",
    dst: str = "127.0.0.1",
    sport: int = 53,
    dport: int = 50000,
    rd: int = 1,
    ra: int = 1,
    aa: int = 0,
    types: str = "1",
    ttls: str = "60",
    a: str = "0.0.0.0",
    aaaa: str = "",
    cname: str = "",
) -> str:
    """One DNS response row (QR=1). Defaults describe the blocked reply: A 0.0.0.0, TTL 60."""
    return _row(frame, src, dst, sport, dport, dns_id, 1, rd, ra, aa, name, qtype, types, ttls, a, aaaa, cname)


def arp_row(frame: int, eth_dst: str, opcode: int, src_ip: str, src_mac: str, dst_ip: str, dst_mac: str) -> str:
    """One ARP row in `ARP_FIELDS` order."""
    return _row(frame, eth_dst, opcode, src_ip, src_mac, dst_ip, dst_mac)


def tcp_row(frame: int, src: str, dst: str, sport: int, dport: int, syn: int, ack: int) -> str:
    """One TCP row in `TCP_FIELDS` order."""
    return _row(frame, src, dst, sport, dport, syn, ack)


def upstream_query(frame: int, name: str, *, sport: int = 41234, dst: str = "8.8.8.8", qtype: int = 1) -> str:
    """A query leaving the PC towards a real resolver."""
    return dns_query(frame, "0x9999", name, src="192.168.1.50", dst=dst, sport=sport, qtype=qtype)


def loopback_blocked(name: str = "blocked.example") -> str:
    """A complete, valid L1 exchange: query then blocked reply."""
    return _text(dns_query(1, "0x1a2b", name), dns_response(2, "0x1a2b", name))


def safesearch_loopback(name: str = "www.google.com", cname_a: str = "216.239.38.120") -> str:
    """Loopback exchange whose reply is a CNAME plus an A record for the SafeSearch target."""
    return _text(
        dns_query(1, "0x0042", name),
        dns_response(
            2,
            "0x0042",
            name,
            types="5,1",
            ttls="300,300",
            a=cname_a,
            cname="forcesafesearch.google.com",
        ),
    )


def arp_exchange() -> str:
    """A good gateway lookup: broadcast request, then unicast reply."""
    return _text(
        arp_row(10, BROADCAST, 1, "192.168.1.50", CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, "192.168.1.50", CLIENT_MAC),
    )


def _outcome(check: Check) -> Outcome:
    return check.outcome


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


def test_t056_parse_dns_reads_fields_and_multi_values() -> None:
    raw = (
        "2\t127.0.0.1\t127.0.0.1\t53\t50000\t0x1a2b\t1\t1\t1\t0\tblocked.example\t1\t"
        "5,1\t300,60\t0.0.0.0\t\tcdn.example\n"
    )
    (row,) = parse_dns(raw)
    assert (row.frame, row.src, row.dst, row.sport, row.dport) == (2, "127.0.0.1", "127.0.0.1", 53, 50000)
    assert (row.qr, row.rd, row.ra, row.aa) == (True, True, True, False)
    assert (row.qname, row.qtype, row.dns_id) == ("blocked.example", 1, "0x1a2b")
    assert row.resp_types == (5, 1)
    assert row.resp_ttls == (300, 60)
    assert row.a == ("0.0.0.0",)
    assert row.aaaa == ()
    assert row.cname == ("cdn.example",)


def test_t056_parse_dns_accepts_true_false_words_and_blank_cells() -> None:
    raw = _row(
        3,
        "127.0.0.1",
        "127.0.0.1",
        53,
        50000,
        "0x1",
        "True",
        "True",
        "False",
        "False",
        "a.example",
        1,
        "",
        "",
        "",
        "",
        "",
    )
    (row,) = parse_dns(raw + "\n")
    assert (row.qr, row.rd, row.ra, row.aa) == (True, True, False, False)
    assert row.a == ()


def test_t056_parse_dns_skips_malformed_lines_and_non_dns_rows() -> None:
    good = dns_query(1, "0x1", "a.example")
    short = _row(2, "127.0.0.1", "127.0.0.1")
    bad_frame = good.replace("1\t", "x\t", 1)
    non_dns = _row(4, "10.0.0.1", "10.0.0.2", "", "", "", "", "", "", "", "", "", "", "", "", "", "")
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
    assert DNS_FIELDS[0] == "frame.number"
    assert len(DNS_FIELDS) == 17
    assert DNS_FIELDS[-1] == "dns.cname"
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


# --------------------------------------------------------------------------- L1


def test_t056_l1_passes_on_blocked_a_reply() -> None:
    check = check_l1(parse_dns(loopback_blocked()), "blocked.example", 1)
    assert check.outcome is Outcome.PASS
    assert check.name == "l1"


def test_t056_l1_passes_on_blocked_aaaa_reply() -> None:
    text = _text(
        dns_query(1, "0x7", "blocked.example", qtype=28),
        dns_response(2, "0x7", "blocked.example", qtype=28, types="28", ttls="60", a="", aaaa="::"),
    )
    assert check_l1(parse_dns(text), "blocked.example", 28).outcome is Outcome.PASS


def test_t056_l1_ignores_unrelated_ttl_60_record_on_another_name() -> None:
    # The queried name got a real, long-lived answer; only a different name has TTL 60 / 0.0.0.0.
    text = _text(
        dns_query(1, "0x1", "blocked.example"),
        dns_response(2, "0x1", "blocked.example", ttls="300", a="93.184.216.34"),
        dns_query(3, "0x2", "other.example"),
        dns_response(4, "0x2", "other.example"),
    )
    assert check_l1(parse_dns(text), "blocked.example", 1).outcome is Outcome.FAIL


def test_t056_l1_does_not_use_a_response_without_a_matching_query() -> None:
    text = _text(dns_query(1, "0x1111", "blocked.example"), dns_response(2, "0x2222", "blocked.example"))
    check = check_l1(parse_dns(text), "blocked.example", 1)
    assert check.outcome is Outcome.FAIL


def test_t056_l1_takes_ttl_from_the_same_record_as_the_address() -> None:
    # CNAME has TTL 60, the 0.0.0.0 A record has TTL 300: the A record's own TTL decides.
    text = _text(
        dns_query(1, "0x1", "blocked.example"),
        dns_response(2, "0x1", "blocked.example", types="5,1", ttls="60,300", cname="x.example"),
    )
    assert check_l1(parse_dns(text), "blocked.example", 1).outcome is Outcome.FAIL


@pytest.mark.parametrize(
    "kwargs",
    [
        {"aa": 1},
        {"ra": 0},
        {"rd": 0},
        {"ttls": "30"},
        {"ttls": "61"},
        {"a": "1.2.3.4"},
        {"sport": 5353},
    ],
)
def test_t056_l1_fails_when_one_expected_fact_is_wrong(kwargs: dict[str, object]) -> None:
    text = _text(dns_query(1, "0x1", "blocked.example"), dns_response(2, "0x1", "blocked.example", **kwargs))  # type: ignore[arg-type]
    check = check_l1(parse_dns(text), "blocked.example", 1)
    assert check.outcome is Outcome.FAIL
    assert check.detail


def test_t056_l1_fails_when_exchange_is_not_on_loopback() -> None:
    text = _text(
        dns_query(1, "0x1", "blocked.example", src="192.168.1.5", dst="192.168.1.1"),
        dns_response(2, "0x1", "blocked.example", src="192.168.1.1", dst="192.168.1.5"),
    )
    assert check_l1(parse_dns(text), "blocked.example", 1).outcome is Outcome.FAIL


def test_t056_l1_is_inconclusive_on_empty_or_garbage_capture() -> None:
    assert check_l1(parse_dns(""), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE
    assert check_l1(parse_dns("not a capture\n"), "blocked.example", 1).outcome is Outcome.INCONCLUSIVE


def test_t056_l1_fails_when_capture_has_dns_but_not_for_the_name() -> None:
    assert check_l1(parse_dns(loopback_blocked("other.example")), "blocked.example", 1).outcome is Outcome.FAIL


# --------------------------------------------------------------------------- L2


def _l2_loopback(name: str = "fresh.example") -> str:
    return _text(
        dns_query(1, "0x5", name),
        dns_response(2, "0x5", name, ttls="300", a="93.184.216.34"),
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


def test_t056_l2_fails_when_upstream_query_uses_source_port_53() -> None:
    upstream = _text(upstream_query(1, "fresh.example", sport=53))
    assert check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example").outcome is Outcome.FAIL


def test_t056_l2_fails_when_upstream_query_stays_on_loopback() -> None:
    upstream = _text(upstream_query(1, "fresh.example", dst="127.0.0.1"))
    assert check_l2(parse_dns(_l2_loopback()), parse_dns(upstream), "fresh.example").outcome is Outcome.FAIL


def test_t056_l2_ignores_upstream_responses() -> None:
    # Only a query (QR=0) proves the question left the PC; a reply row for the name is not enough.
    reply = dns_response(1, "0x9", "fresh.example", src="8.8.8.8", dst="192.168.1.50", sport=53, dport=41234)
    check = check_l2(parse_dns(_l2_loopback()), parse_dns(_text(reply)), "fresh.example")
    assert check.outcome is Outcome.INCONCLUSIVE


def test_t056_l2_checks_every_name_and_lists_all_upstream_ports() -> None:
    loopback = _l2_loopback("one.example") + _text(
        dns_query(3, "0x6", "two.example"), dns_response(4, "0x6", "two.example", ttls="300", a="93.184.216.34")
    )
    upstream = _text(
        upstream_query(1, "one.example", sport=41001),
        upstream_query(2, "two.example", sport=42002),
    )
    check = check_l2(parse_dns(loopback), parse_dns(upstream), "one.example", names=["two.example"])
    assert check.outcome is Outcome.PASS
    assert "41001" in check.detail
    assert "42002" in check.detail


def test_t056_l2_with_several_names_reports_the_worst_outcome() -> None:
    loopback = _l2_loopback("one.example") + _text(
        dns_query(3, "0x6", "two.example"), dns_response(4, "0x6", "two.example", ttls="300", a="93.184.216.34")
    )
    only_one = _text(upstream_query(1, "one.example", sport=41001))
    check = check_l2(parse_dns(loopback), parse_dns(only_one), "one.example", names=["two.example"])
    assert check.outcome is Outcome.INCONCLUSIVE
    assert "two.example" in check.detail
    bad_port = only_one + _text(upstream_query(2, "two.example", sport=53))
    assert (
        check_l2(parse_dns(loopback), parse_dns(bad_port), "one.example", names=["two.example"]).outcome is Outcome.FAIL
    )


# --------------------------------------------------------------------------- L3


def _l3_upstream(*names: str) -> str:
    return _text(*(upstream_query(i + 1, n) for i, n in enumerate(names)))


def test_t056_l3_passes_when_upstream_asks_for_target_only() -> None:
    check = check_l3(
        parse_dns(safesearch_loopback()),
        parse_dns(_l3_upstream("forcesafesearch.google.com")),
        "www.google.com",
        "forcesafesearch.google.com",
    )
    assert check.outcome is Outcome.PASS


def test_t056_l3_target_comparison_is_case_insensitive() -> None:
    check = check_l3(
        parse_dns(safesearch_loopback()),
        parse_dns(_l3_upstream("ForceSafeSearch.Google.com")),
        "WWW.google.com",
        "forcesafesearch.GOOGLE.com",
    )
    assert check.outcome is Outcome.PASS


def test_t056_l3_fails_when_upstream_also_asks_for_the_original_name() -> None:
    check = check_l3(
        parse_dns(safesearch_loopback()),
        parse_dns(_l3_upstream("forcesafesearch.google.com", "www.google.com")),
        "www.google.com",
        "forcesafesearch.google.com",
    )
    assert check.outcome is Outcome.FAIL
    assert "www.google.com" in check.detail


@pytest.mark.parametrize(("qtype", "expected"), [(65, Outcome.PASS), (1, Outcome.FAIL), (28, Outcome.FAIL)])
def test_t056_l3_only_a_and_aaaa_queries_for_the_original_name_count(qtype: int, expected: Outcome) -> None:
    # Windows may send an HTTPS (type 65) query for the original name upstream: that is expected
    # and gives no address, so it must not fail the lab. An A or AAAA query would.
    upstream = _text(
        upstream_query(1, "forcesafesearch.google.com"),
        upstream_query(2, "www.google.com", qtype=qtype),
    )
    check = check_l3(
        parse_dns(safesearch_loopback()), parse_dns(upstream), "www.google.com", "forcesafesearch.google.com"
    )
    assert check.outcome is expected


def test_t056_l3_is_inconclusive_without_any_upstream_dns_query() -> None:
    check = check_l3(parse_dns(safesearch_loopback()), [], "www.google.com", "forcesafesearch.google.com")
    assert check.outcome is Outcome.INCONCLUSIVE


def test_t056_l3_is_inconclusive_when_upstream_has_dns_but_not_the_target() -> None:
    # The target may already be cached by the proxy, so absence of a query proves nothing.
    check = check_l3(
        parse_dns(safesearch_loopback()),
        parse_dns(_l3_upstream("unrelated.example")),
        "www.google.com",
        "forcesafesearch.google.com",
    )
    assert check.outcome is Outcome.INCONCLUSIVE


def test_t056_l3_fails_when_loopback_reply_has_no_cname() -> None:
    plain = _text(
        dns_query(1, "0x42", "www.google.com"),
        dns_response(2, "0x42", "www.google.com", ttls="300", a="142.250.1.1"),
    )
    check = check_l3(
        parse_dns(plain),
        parse_dns(_l3_upstream("forcesafesearch.google.com")),
        "www.google.com",
        "forcesafesearch.google.com",
    )
    assert check.outcome is Outcome.FAIL


def test_t056_l3_fails_when_cname_has_no_address_records() -> None:
    cname_only = _text(
        dns_query(1, "0x42", "www.google.com"),
        dns_response(2, "0x42", "www.google.com", types="5", ttls="300", a="", cname="forcesafesearch.google.com"),
    )
    check = check_l3(
        parse_dns(cname_only),
        parse_dns(_l3_upstream("forcesafesearch.google.com")),
        "www.google.com",
        "forcesafesearch.google.com",
    )
    assert check.outcome is Outcome.FAIL


def test_t056_l3_ignores_cname_in_an_unpaired_response() -> None:
    unpaired = _text(
        dns_query(1, "0x1111", "www.google.com"),
        dns_response(
            2, "0x2222", "www.google.com", types="5,1", ttls="300,300", a="1.1.1.1", cname="forcesafesearch.google.com"
        ),
    )
    check = check_l3(
        parse_dns(unpaired),
        parse_dns(_l3_upstream("forcesafesearch.google.com")),
        "www.google.com",
        "forcesafesearch.google.com",
    )
    assert check.outcome is Outcome.FAIL


def test_t056_l3_is_inconclusive_when_loopback_capture_is_empty() -> None:
    check = check_l3(
        [], parse_dns(_l3_upstream("forcesafesearch.google.com")), "www.google.com", "forcesafesearch.google.com"
    )
    assert check.outcome is Outcome.INCONCLUSIVE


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
    assert check_l8(parse_arp(noise), GATEWAY).outcome is Outcome.FAIL


def test_t056_l8_fails_when_reply_goes_to_a_different_mac() -> None:
    text = _text(
        arp_row(10, BROADCAST, 1, "192.168.1.50", CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, "192.168.1.50", "aa:bb:cc:de:ad:00"),
    )
    assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.FAIL


def test_t056_l8_fails_when_reply_comes_before_the_request() -> None:
    text = _text(
        arp_row(9, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, "192.168.1.50", CLIENT_MAC),
        arp_row(10, BROADCAST, 1, "192.168.1.50", CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
    )
    assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.FAIL


def test_t056_l8_fails_when_request_is_not_a_broadcast() -> None:
    text = _text(
        arp_row(10, GATEWAY_MAC, 1, "192.168.1.50", CLIENT_MAC, GATEWAY, "00:00:00:00:00:00"),
        arp_row(11, CLIENT_MAC, 2, GATEWAY, GATEWAY_MAC, "192.168.1.50", CLIENT_MAC),
    )
    assert check_l8(parse_arp(text), GATEWAY).outcome is Outcome.FAIL


def test_t056_l8_fails_when_reply_is_missing_and_inconclusive_when_empty() -> None:
    request_only = arp_row(10, BROADCAST, 1, "192.168.1.50", CLIENT_MAC, GATEWAY, "00:00:00:00:00:00")
    assert check_l8(parse_arp(request_only + "\n"), GATEWAY).outcome is Outcome.FAIL
    assert check_l8(parse_arp(""), GATEWAY).outcome is Outcome.INCONCLUSIVE


# --------------------------------------------------------------------------- L9a


def test_t056_l9a_passes_when_host_is_sinkholed() -> None:
    rows = parse_dns(loopback_blocked("cloudflare-dns.com"))
    assert check_l9a(rows, "cloudflare-dns.com").outcome is Outcome.PASS


def test_t056_l9a_fails_when_host_resolves_to_a_real_address() -> None:
    text = _text(
        dns_query(1, "0x1", "cloudflare-dns.com"),
        dns_response(2, "0x1", "cloudflare-dns.com", ttls="300", a="104.16.248.249"),
    )
    check = check_l9a(parse_dns(text), "cloudflare-dns.com")
    assert check.outcome is Outcome.FAIL
    assert "104.16.248.249" in check.detail


def test_t056_l9a_fails_on_unpaired_sinkhole_reply_and_missing_host() -> None:
    unpaired = _text(dns_query(1, "0x1", "cloudflare-dns.com"), dns_response(2, "0x2", "cloudflare-dns.com"))
    assert check_l9a(parse_dns(unpaired), "cloudflare-dns.com").outcome is Outcome.FAIL
    assert check_l9a(parse_dns(loopback_blocked("other.example")), "cloudflare-dns.com").outcome is Outcome.FAIL


def test_t056_l9a_is_inconclusive_on_empty_capture() -> None:
    assert check_l9a([], "cloudflare-dns.com").outcome is Outcome.INCONCLUSIVE


# --------------------------------------------------------------------------- L9b


CLIENT = "192.168.1.50"


def _syn(frame: int, *, dst: str = DOH_IP, dport: int = 443) -> str:
    return tcp_row(frame, CLIENT, dst, 51000 + frame, dport, 1, 0)


def _syn_ack(frame: int, *, src: str = DOH_IP, sport: int = 443) -> str:
    return tcp_row(frame, src, CLIENT, sport, 51000, 1, 1)


def test_t056_l9b_passes_with_syn_retries_and_a_control_syn_ack() -> None:
    blocked = _text(_syn(1), _syn(2), _syn(3))
    control = _text(_syn(1), _syn_ack(2))
    check = check_l9b(parse_tcp(blocked), parse_tcp(control), DOH_IP, 443)
    assert check.outcome is Outcome.PASS


def test_t056_l9b_fails_when_blocked_capture_contains_a_syn_ack() -> None:
    blocked = _text(_syn(1), _syn_ack(2))
    control = _text(_syn(1), _syn_ack(2))
    check = check_l9b(parse_tcp(blocked), parse_tcp(control), DOH_IP, 443)
    assert check.outcome is Outcome.FAIL
    assert "doh-refresh" in check.detail


def test_t056_l9b_is_inconclusive_when_blocked_capture_has_no_syn() -> None:
    other = tcp_row(1, CLIENT, "10.9.9.9", 51000, 443, 1, 0)
    control = _text(_syn(1), _syn_ack(2))
    assert check_l9b(parse_tcp(other + "\n"), parse_tcp(control), DOH_IP, 443).outcome is Outcome.INCONCLUSIVE
    assert check_l9b([], parse_tcp(control), DOH_IP, 443).outcome is Outcome.INCONCLUSIVE


def test_t056_l9b_is_inconclusive_with_a_single_syn() -> None:
    # One SYN and silence could just mean the capture was stopped too early.
    control = _text(_syn(1), _syn_ack(2))
    check = check_l9b(parse_tcp(_syn(1) + "\n"), parse_tcp(control), DOH_IP, 443)
    assert check.outcome is Outcome.INCONCLUSIVE


def test_t056_l9b_is_inconclusive_when_control_has_no_syn_ack() -> None:
    blocked = _text(_syn(1), _syn(2))
    check = check_l9b(parse_tcp(blocked), parse_tcp(_text(_syn(1), _syn(2))), DOH_IP, 443)
    assert check.outcome is Outcome.INCONCLUSIVE


def test_t056_l9b_ignores_syn_ack_from_other_address_or_port() -> None:
    blocked = _text(_syn(1), _syn(2), _syn_ack(3, src="10.9.9.9"), _syn_ack(4, sport=853))
    control = _text(_syn(1), _syn_ack(2, src="10.9.9.9"))
    assert check_l9b(parse_tcp(blocked), parse_tcp(_text(_syn(1), _syn_ack(2))), DOH_IP, 443).outcome is Outcome.PASS
    # A SYN-ACK from some other address does not count as the control handshake.
    assert check_l9b(parse_tcp(blocked), parse_tcp(control), DOH_IP, 443).outcome is Outcome.INCONCLUSIVE


def test_t056_l9b_ignores_syn_to_other_port() -> None:
    blocked = _text(_syn(1, dport=853), _syn(2, dport=853), _syn(3))
    control = _text(_syn(1), _syn_ack(2))
    assert check_l9b(parse_tcp(blocked), parse_tcp(control), DOH_IP, 443).outcome is Outcome.INCONCLUSIVE


# --------------------------------------------------------------------------- CLI


def _fake_runner(texts: dict[str, str]):
    """Build a runner that returns canned text per file path, whatever the field list is."""

    def _run(path: str, fields: Sequence[str]) -> RunResult:
        if path not in texts:
            return RunResult(error=f"no such file: {path}")
        expected = {len(DNS_FIELDS): "dns", len(ARP_FIELDS): "arp", len(TCP_FIELDS): "tcp"}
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
            "blocked": _text(_syn(1), _syn(2)),
            "control": _text(_syn(1), _syn_ack(2)),
        }
    )
    assert main(["l1", "--loopback", "dns", "--name", "blocked.example"], runner=runner) == 0
    assert main(["l1", "--loopback", "dns", "--name", "blocked.example", "--qtype", "AAAA"], runner=runner) == 1
    assert main(["l8", "--capture", "arp", "--gateway", GATEWAY], runner=runner) == 0
    assert main(["l9a", "--loopback", "dns", "--host", "blocked.example"], runner=runner) == 0
    assert (
        main(["l9b", "--blocked", "blocked", "--control", "control", "--ip", DOH_IP, "--port", "443"], runner=runner)
        == 0
    )
    assert "PASS l9b" in capsys.readouterr().out


def test_t056_main_l2_accepts_repeated_name_options() -> None:
    loopback = _l2_loopback("one.example") + _text(
        dns_query(3, "0x6", "two.example"), dns_response(4, "0x6", "two.example", ttls="300", a="93.184.216.34")
    )
    upstream = _text(upstream_query(1, "one.example"), upstream_query(2, "two.example", sport=42002))
    runner = _fake_runner({"lo": loopback, "up": upstream})
    argv = ["l2", "--loopback", "lo", "--upstream", "up", "--name", "one.example", "--name", "two.example"]
    assert main(argv, runner=runner) == 0
    assert main(argv[:-2], runner=_fake_runner({"lo": loopback, "up": ""})) == 2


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
    monkeypatch.setattr(lab_check.subprocess, "run", fake_run)
    result = default_runner("capture.pcapng", ARP_FIELDS)
    args = seen["args"]
    assert isinstance(args, list)
    assert args[:3] == ["/usr/bin/tshark", "-r", "capture.pcapng"]
    assert "-T" in args
    assert "separator=/t" in args
    assert "occurrence=a" in args
    assert [args[i + 1] for i, a in enumerate(args) if a == "-e"] == list(ARP_FIELDS)
    kwargs = seen["kwargs"]
    assert isinstance(kwargs, dict)
    assert not kwargs.get("shell", False)
    assert kwargs.get("timeout")
    assert result.text == "row\n"
    assert result.error == ""


def test_t056_default_runner_reports_tshark_failure_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Failed:
        returncode = 2
        stdout = ""
        stderr = "tshark: The file doesn't exist.\n"

    monkeypatch.setattr(lab_check, "_find_tshark", lambda: "tshark")
    monkeypatch.setattr(lab_check.subprocess, "run", lambda *a, **k: _Failed())
    assert "doesn't exist" in default_runner("nope.pcapng", TCP_FIELDS).error

    def slow(*args: object, **kwargs: object) -> object:
        raise lab_check.subprocess.TimeoutExpired(cmd="tshark", timeout=1)

    monkeypatch.setattr(lab_check.subprocess, "run", slow)
    assert "timed out" in default_runner("big.pcapng", TCP_FIELDS).error
