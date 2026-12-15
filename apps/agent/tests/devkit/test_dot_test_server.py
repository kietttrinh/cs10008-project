"""The lab DoT/UDP resolver: zone rules, the DoT framing, the pin it prints and the lines it logs.

These tests start the server in-process on loopback ephemeral ports and talk to it with the real
`DotUpstream` (the agent's own client), so a pin the server prints is proven to work for the agent.
Only reserved names (`.test`, `.example`, `.invalid`) are used.

Owner: SV-Client · Task: T-064
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import re
import socket
import ssl
import struct
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import devkit.dot_test_server as lab
import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from devkit.dot_test_server import (
    RunningServers,
    Zone,
    ZoneError,
    _DotHandler,
    build_answer,
    generate_certificate,
    load_zone,
    main,
    make_server_context,
    serve,
)
from dnslib import CLASS, EDNS0, QTYPE, RCODE, DNSLabel, DNSQuestion, DNSRecord, EDNSOption
from ogk_agent.modules.dns_guard.dot_upstream import DotPinMismatchError, DotTransportError, DotUpstream

HOST = "127.0.0.1"
ZONE_TEXT = """\
# a tiny lab zone
www.lab.test        192.0.2.10

v6.lab.test         2001:db8::10
only4.lab.example   192.0.2.11   # trailing comment
explicit.lab.invalid A 192.0.2.12
"""


class _FakeClock:
    """The agent's Clock port with fixed values: these tests never wait for an idle timer."""

    def monotonic(self) -> float:
        return 0.0

    def wall(self) -> datetime:
        return datetime(2026, 1, 1, tzinfo=UTC)


def _zone(tmp_path: Path, text: str = ZONE_TEXT) -> Zone:
    path = tmp_path / "zone.txt"
    path.write_text(text, encoding="utf-8")
    return load_zone(path)


def _spki_hex(cert_der: bytes) -> str:
    cert = x509.load_der_x509_certificate(cert_der)
    return hashlib.sha256(cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def _free_port(kind: int) -> int:
    """A port number nobody listens on right now (bind to 0, read it, close)."""
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((HOST, 0))
        port: int = sock.getsockname()[1]
        return port


@pytest_asyncio.fixture
async def server(tmp_path: Path) -> AsyncIterator[RunningServers]:
    running = await serve(_zone(tmp_path), HOST, 0, 0)
    try:
        yield running
    finally:
        await running.aclose()


def _upstream(running: RunningServers) -> DotUpstream:
    assert running.pin_hex is not None
    return DotUpstream(clock=_FakeClock(), pins=(bytes.fromhex(running.pin_hex),))


def _ask_udp(port: int, name: str, qtype: str = "A") -> DNSRecord:
    raw = DNSRecord.question(name, qtype).send(HOST, port, timeout=2)
    return DNSRecord.parse(raw)


# ---------------------------------------------------------------------------------------------- zone loader


@pytest.mark.parametrize("name", ["a.test", "www.lab.example", "x.y.invalid", "UPPER.Lab.TEST", "dot-ended.test."])
def test_t064_zone_accepts_reserved_suffixes(tmp_path: Path, name: str) -> None:
    zone = _zone(tmp_path, f"{name} 192.0.2.1\n")
    assert zone.lookup(name.lower().rstrip("."), QTYPE.A) == ["192.0.2.1"]


def test_t064_zone_reads_comments_blank_lines_and_both_families(tmp_path: Path) -> None:
    zone = _zone(tmp_path)
    assert zone.lookup("www.lab.test", QTYPE.A) == ["192.0.2.10"]
    assert zone.lookup("v6.lab.test", QTYPE.AAAA) == ["2001:db8::10"]
    assert zone.lookup("explicit.lab.invalid", QTYPE.A) == ["192.0.2.12"]
    assert zone.lookup("only4.lab.example", QTYPE.AAAA) == []  # name exists, no such type: NODATA
    assert zone.lookup("nothing.lab.test", QTYPE.A) is None  # name unknown: NXDOMAIN


@pytest.mark.parametrize("name", ["google.com", "www.example.com", "evil.test.com", "nottest", "test", "x.testing"])
def test_t064_zone_refuses_names_outside_reserved_suffixes(tmp_path: Path, name: str) -> None:
    with pytest.raises(ZoneError) as err:
        _zone(tmp_path, f"ok.lab.test 192.0.2.1\n{name} 192.0.2.2\n")
    assert "line 2" in str(err.value)
    assert ".test" in str(err.value)


@pytest.mark.parametrize(
    "line",
    ["onlyname.test", "a.test 192.0.2.1 extra junk", "a.test 999.1.1.1", "a.test not-an-ip", "a.test AAAA 192.0.2.1"],
)
def test_t064_zone_refuses_bad_lines_and_addresses(tmp_path: Path, line: str) -> None:
    with pytest.raises(ZoneError) as err:
        _zone(tmp_path, f"# header\n{line}\n")
    assert "line 2" in str(err.value)


def test_t064_zone_refuses_an_empty_zone_and_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ZoneError):
        _zone(tmp_path, "# only a comment\n\n")
    with pytest.raises(ZoneError):
        load_zone(tmp_path / "missing.txt")


# ---------------------------------------------------------------------------------------------- DoT


async def test_t064_dot_roundtrip_with_strict_pin(server: RunningServers) -> None:
    upstream = _upstream(server)
    try:
        assert server.dot_port is not None
        reply = await upstream.query_server(HOST, server.dot_port, DNSRecord.question("www.lab.test"))
    finally:
        await upstream.aclose()
    assert reply.header.rcode == RCODE.NOERROR
    assert [str(rr.rdata) for rr in reply.rr] == ["192.0.2.10"]


async def test_t064_dot_wrong_pin_is_rejected(server: RunningServers) -> None:
    assert server.pin_hex is not None
    wrong = bytes.fromhex(server.pin_hex)[::-1]
    upstream = DotUpstream(clock=_FakeClock(), pins=(wrong,))
    try:
        assert server.dot_port is not None
        with pytest.raises(DotPinMismatchError):
            await upstream.query_server(HOST, server.dot_port, DNSRecord.question("www.lab.test"))
    finally:
        await upstream.aclose()


async def test_t064_dot_several_queries_on_one_connection(server: RunningServers) -> None:
    upstream = _upstream(server)
    try:
        assert server.dot_port is not None
        names = ["www.lab.test", "only4.lab.example", "explicit.lab.invalid"]
        replies = [await upstream.query_server(HOST, server.dot_port, DNSRecord.question(n)) for n in names]
    finally:
        await upstream.aclose()
    assert [str(r.rr[0].rdata) for r in replies] == ["192.0.2.10", "192.0.2.11", "192.0.2.12"]


async def test_t064_dot_nxdomain_and_nodata(server: RunningServers) -> None:
    upstream = _upstream(server)
    try:
        assert server.dot_port is not None
        unknown = await upstream.query_server(HOST, server.dot_port, DNSRecord.question("nope.lab.test"))
        nodata = await upstream.query_server(HOST, server.dot_port, DNSRecord.question("only4.lab.example", "AAAA"))
    finally:
        await upstream.aclose()
    assert unknown.header.rcode == RCODE.NXDOMAIN and not unknown.rr
    assert nodata.header.rcode == RCODE.NOERROR and not nodata.rr


async def _read_frame(reader: asyncio.StreamReader) -> DNSRecord:
    (length,) = struct.unpack("!H", await reader.readexactly(2))
    return DNSRecord.parse(await reader.readexactly(length))


async def test_t064_dot_pipelined_padded_queries_keep_id_and_question(server: RunningServers) -> None:
    assert server.dot_port is not None
    pem = await asyncio.to_thread(ssl.get_server_certificate, (HOST, server.dot_port))
    ctx = ssl.create_default_context(cadata=pem)  # trust exactly this certificate: a normal, verifying client
    reader, writer = await asyncio.open_connection(HOST, server.dot_port, ssl=ctx, server_hostname=HOST)
    try:
        sent = []
        blob = b""
        for qid, name, qtype in [(0x1234, "www.lab.test", "A"), (0xABCD, "v6.lab.test", "AAAA")]:
            query = DNSRecord.question(name, qtype)
            query.header.id = qid
            query.add_ar(EDNS0(udp_len=1232, opts=[EDNSOption(12, bytes(60))]))  # RFC 8467 padding option
            data = query.pack()
            sent.append(query)
            blob += struct.pack("!H", len(data)) + data
        writer.write(blob)  # both queries in ONE write: the server must split the stream by the length prefix
        await writer.drain()
        replies = [await asyncio.wait_for(_read_frame(reader), 2) for _ in sent]
    finally:
        writer.close()
    assert [r.header.id for r in replies] == [0x1234, 0xABCD]
    assert [str(r.q.qname) for r in replies] == ["www.lab.test.", "v6.lab.test."]
    assert [str(r.rr[0].rdata) for r in replies] == ["192.0.2.10", "2001:db8::10"]


# ---------------------------------------------------------------------------------------------- UDP


async def test_t064_udp_answers_a_nxdomain_and_nodata(server: RunningServers) -> None:
    assert server.udp_port is not None
    found = await asyncio.to_thread(_ask_udp, server.udp_port, "www.lab.test")
    unknown = await asyncio.to_thread(_ask_udp, server.udp_port, "nope.lab.test")
    nodata = await asyncio.to_thread(_ask_udp, server.udp_port, "only4.lab.example", "AAAA")
    assert [str(rr.rdata) for rr in found.rr] == ["192.0.2.10"]
    assert unknown.header.rcode == RCODE.NXDOMAIN
    assert nodata.header.rcode == RCODE.NOERROR and not nodata.rr


async def test_t064_no_dot_leaves_only_udp(tmp_path: Path) -> None:
    tls_port = _free_port(socket.SOCK_STREAM)
    running = await serve(_zone(tmp_path), HOST, tls_port, 0, enable_dot=False)
    upstream = DotUpstream(clock=_FakeClock())
    try:
        assert running.dot_port is None and running.udp_port is not None
        with pytest.raises(DotTransportError):  # nothing listens on the TLS port: "TLS listener stopped"
            await upstream.query_server(HOST, tls_port, DNSRecord.question("www.lab.test"))
        reply = await asyncio.to_thread(_ask_udp, running.udp_port, "www.lab.test")  # clear text still works
        assert [str(rr.rdata) for rr in reply.rr] == ["192.0.2.10"]
    finally:
        await upstream.aclose()
        await running.aclose()


async def test_t064_no_udp_leaves_only_dot(tmp_path: Path) -> None:
    udp_port = _free_port(socket.SOCK_DGRAM)
    running = await serve(_zone(tmp_path), HOST, 0, udp_port, enable_udp=False)
    upstream = _upstream(running)
    try:
        assert running.udp_port is None and running.dot_port is not None
        with pytest.raises(OSError):  # no answer comes back (timeout) or the port refuses
            await asyncio.to_thread(lambda: DNSRecord.question("www.lab.test").send(HOST, udp_port, timeout=0.5))
        reply = await upstream.query_server(HOST, running.dot_port, DNSRecord.question("www.lab.test"))
        assert [str(rr.rdata) for rr in reply.rr] == ["192.0.2.10"]
    finally:
        await upstream.aclose()
        await running.aclose()


# ---------------------------------------------------------------------------------------------- TLS and pin


async def test_t064_pin_equals_spki_hash_of_the_presented_certificate(server: RunningServers) -> None:
    assert server.dot_port is not None
    pem = await asyncio.to_thread(ssl.get_server_certificate, (HOST, server.dot_port))
    der = ssl.PEM_cert_to_DER_cert(pem)
    assert server.pin_hex == _spki_hex(der)
    assert re.fullmatch(r"[0-9a-f]{64}", server.pin_hex)


async def test_t064_generated_certificate_is_ec_p256_with_ip_san_and_30_days() -> None:
    cert_pem, _key_pem = generate_certificate("127.0.0.1")
    cert = x509.load_pem_x509_certificate(cert_pem)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(ip) for ip in san.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
    assert cert.public_key().curve.name == "secp256r1"  # type: ignore[attr-defined]
    days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
    assert 30 <= days <= 32  # 30 days plus a little back-dating so a client with a slow clock accepts it


def test_t064_server_context_is_tls12_or_newer() -> None:
    ctx = make_server_context(*generate_certificate(HOST))
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


def _write_pair(tmp_path: Path) -> tuple[Path, Path]:
    cert_pem, key_pem = generate_certificate(HOST)
    cert_file, key_file = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_file.write_bytes(cert_pem)
    key_file.write_bytes(key_pem)
    return cert_file, key_file


async def test_t064_given_certificate_files_are_used_and_pinned(tmp_path: Path) -> None:
    cert_file, key_file = _write_pair(tmp_path)
    expected = _spki_hex(ssl.PEM_cert_to_DER_cert(cert_file.read_text(encoding="ascii")))
    running = await serve(_zone(tmp_path), HOST, 0, 0, cert_file=cert_file, key_file=key_file)
    upstream = _upstream(running)
    try:
        assert running.pin_hex == expected
        assert running.dot_port is not None
        reply = await upstream.query_server(HOST, running.dot_port, DNSRecord.question("www.lab.test"))
        assert [str(rr.rdata) for rr in reply.rr] == ["192.0.2.10"]
    finally:
        await upstream.aclose()
        await running.aclose()


# ---------------------------------------------------------------------------------------------- printed lines


async def test_t064_prints_pin_and_listener_lines(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    running = await serve(_zone(tmp_path), HOST, 0, 0)
    try:
        lines = capsys.readouterr().out.splitlines()
        assert f"PIN {running.pin_hex}" in lines
        assert re.fullmatch(r"PIN [0-9a-f]{64}", next(line for line in lines if line.startswith("PIN ")))
        assert f"DOT listening {HOST}:{running.dot_port}" in lines
        assert f"UDP listening {HOST}:{running.udp_port}" in lines
    finally:
        await running.aclose()


async def test_t064_prints_one_query_line_per_query(server: RunningServers, capsys: pytest.CaptureFixture[str]) -> None:
    assert server.dot_port is not None and server.udp_port is not None
    capsys.readouterr()  # drop the start-up lines
    upstream = _upstream(server)
    try:
        await upstream.query_server(HOST, server.dot_port, DNSRecord.question("www.lab.test"))
    finally:
        await upstream.aclose()
    await asyncio.to_thread(_ask_udp, server.udp_port, "v6.lab.test", "AAAA")
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("QUERY ")]
    assert lines == ["QUERY dot www.lab.test A", "QUERY udp v6.lab.test AAAA"]


# ---------------------------------------------------------------------------------------------- command line


def test_t064_main_reports_a_bad_zone_without_a_stack_trace(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.txt"
    bad.write_text("www.google.com 192.0.2.1\n", encoding="utf-8")
    assert main(["--listen", HOST, "--zone-file", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "line 1" in err and "Traceback" not in err


def test_t064_main_refuses_to_start_with_both_listeners_off(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    zone_file = tmp_path / "zone.txt"
    zone_file.write_text(ZONE_TEXT, encoding="utf-8")
    assert main(["--listen", HOST, "--zone-file", str(zone_file), "--no-dot", "--no-udp"]) == 2
    assert "nothing to serve" in capsys.readouterr().err


def test_t064_main_needs_both_certificate_and_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    zone_file = tmp_path / "zone.txt"
    zone_file.write_text(ZONE_TEXT, encoding="utf-8")
    assert main(["--listen", HOST, "--zone-file", str(zone_file), "--cert-file", str(tmp_path / "c.pem")]) == 2
    assert "--cert-file and --key-file" in capsys.readouterr().err


# ------------------------------------------------------------------------------------- scope: reserved names only


def _query_with_labels(*labels: bytes, qtype: int = QTYPE.A) -> DNSRecord:
    """A query whose name is built from raw wire labels, so a label may contain a dot."""
    return DNSRecord(q=DNSQuestion(DNSLabel(list(labels)), qtype))


@pytest.mark.parametrize("name", ["www.example.com", "evil.test.com", "nottest", "a.testing", "lab.example.org"])
async def test_t064_names_outside_reserved_suffixes_are_refused_and_never_printed(
    server: RunningServers, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    assert server.udp_port is not None and server.dot_port is not None
    capsys.readouterr()  # drop the start-up lines
    over_udp = await asyncio.to_thread(_ask_udp, server.udp_port, name)
    upstream = _upstream(server)
    try:
        over_dot = await upstream.query_server(HOST, server.dot_port, DNSRecord.question(name))
    finally:
        await upstream.aclose()
    for reply in (over_udp, over_dot):
        assert reply.header.rcode == RCODE.REFUSED and not reply.rr
    out = capsys.readouterr()
    assert name not in out.out + out.err  # the lab log must not collect outside names
    queries = [line for line in out.out.splitlines() if line.startswith("QUERY ")]
    assert queries == ["QUERY udp <unmatched> A", "QUERY dot <unmatched> A"]


async def test_t064_a_label_that_contains_a_dot_does_not_match_a_zone_entry(
    server: RunningServers, capsys: pytest.CaptureFixture[str]
) -> None:
    """Wire labels (b"www.lab", b"test") are TWO labels, not the three-label name www.lab.test."""
    port = server.udp_port
    assert port is not None
    request = _query_with_labels(b"www.lab", b"test")
    reply = DNSRecord.parse(await asyncio.to_thread(lambda: request.send(HOST, port, timeout=2)))
    assert reply.header.rcode == RCODE.NXDOMAIN and not reply.rr
    assert "www.lab" not in capsys.readouterr().out  # an unmatched query is logged without any name


def test_t064_build_answer_matches_labels_one_by_one_and_ignores_case(tmp_path: Path) -> None:
    zone = _zone(tmp_path)
    dotted = build_answer(zone, _query_with_labels(b"www.lab", b"test"))
    assert dotted.header.rcode == RCODE.NXDOMAIN
    shouted = build_answer(zone, _query_with_labels(b"WWW", b"Lab", b"TEST"))
    assert [str(rr.rdata) for rr in shouted.rr] == ["192.0.2.10"]
    outside = build_answer(zone, _query_with_labels(b"www", b"lab", b"test", b"com"))
    assert outside.header.rcode == RCODE.REFUSED


@pytest.mark.parametrize("name", ["nope.lab.test", "nope.lab.example", "nope.lab.invalid", "nope.test"])
async def test_t064_unknown_reserved_name_gets_nxdomain(server: RunningServers, name: str) -> None:
    assert server.udp_port is not None
    reply = await asyncio.to_thread(_ask_udp, server.udp_port, name)
    assert reply.header.rcode == RCODE.NXDOMAIN


# ---------------------------------------------------------------------------------------------- reply size


def _many(count: int, family: int) -> tuple[str, ...]:
    base = 0x0A000000 if family == 4 else (0x2001_0DB8 << 96)
    return tuple(str(ipaddress.ip_address(base + i + 1)) for i in range(count))


def _edns_query(name: str, qtype: str, size: int) -> DNSRecord:
    query = DNSRecord.question(name, qtype)
    query.add_ar(EDNS0(udp_len=size))
    return query


def test_t064_zone_refuses_more_than_20_records_for_one_name(tmp_path: Path) -> None:
    twenty = "".join(f"big.lab.test 192.0.2.{i}\n" for i in range(1, 21))
    assert len(_zone(tmp_path, twenty).records["big.lab.test"]) == 20
    with pytest.raises(ZoneError) as err:
        _zone(tmp_path, twenty + "big.lab.test 192.0.2.99\n")
    assert "line 21" in str(err.value) and "20" in str(err.value)


def test_t064_udp_reply_over_512_bytes_sets_tc_and_drops_the_answers() -> None:
    zone = Zone({"big.lab.test": _many(20, 6)})  # 20 AAAA records: about 600 bytes
    plain = build_answer(zone, DNSRecord.question("big.lab.test", "AAAA"), udp=True)
    assert plain.header.tc == 1 and not plain.rr
    assert len(plain.pack()) <= 512


@pytest.mark.parametrize("advertised", [100, 512, 1232, 4096])
def test_t064_udp_limit_is_always_512_whatever_edns_size_the_client_advertises(advertised: int) -> None:
    """The server sends no OPT record back, so it must not act as if EDNS were negotiated."""
    zone = Zone({"big.lab.test": _many(20, 6), "small.lab.test": _many(2, 6)})
    big = build_answer(zone, _edns_query("big.lab.test", "AAAA", advertised), udp=True)
    assert big.header.tc == 1 and not big.rr
    small = build_answer(zone, _edns_query("small.lab.test", "AAAA", advertised), udp=True)
    assert small.header.tc == 0 and len(small.rr) == 2


async def test_t064_udp_big_answer_over_the_wire_is_truncated() -> None:
    """Safety net only: the zone loader rejects such a zone, so it is built by hand here."""
    zone = Zone({"big.lab.test": _many(20, 6)})
    running = await serve(zone, HOST, 0, 0, enable_dot=False)
    try:
        assert running.udp_port is not None
        reply = await asyncio.to_thread(_ask_udp, running.udp_port, "big.lab.test", "AAAA")
    finally:
        await running.aclose()
    assert reply.header.tc == 1 and not reply.rr


def test_t064_dot_reply_over_65535_bytes_becomes_servfail() -> None:
    zone = Zone({"big.lab.test": _many(5000, 4)})  # about 80 000 bytes: cannot fit one DoT frame
    reply = build_answer(zone, DNSRecord.question("big.lab.test"))
    assert reply.header.rcode == RCODE.SERVFAIL and not reply.rr
    assert len(reply.pack()) <= 65535


async def test_t064_dot_oversized_reply_gets_servfail_and_the_connection_survives() -> None:
    running = await serve(Zone({"big.lab.test": _many(5000, 4), "ok.lab.test": ("192.0.2.1",)}), HOST, 0, 0)
    upstream = _upstream(running)
    try:
        assert running.dot_port is not None
        big = await upstream.query_server(HOST, running.dot_port, DNSRecord.question("big.lab.test"))
        ok = await upstream.query_server(HOST, running.dot_port, DNSRecord.question("ok.lab.test"))
    finally:
        await upstream.aclose()
        await running.aclose()
    assert big.header.rcode == RCODE.SERVFAIL
    assert [str(rr.rdata) for rr in ok.rr] == ["192.0.2.1"]


# ---------------------------------------------------------------------------------------------- wildcard binds


def _zone_file(tmp_path: Path) -> Path:
    zone_file = tmp_path / "zone.txt"
    zone_file.write_text(ZONE_TEXT, encoding="utf-8")
    return zone_file


@pytest.mark.parametrize("wildcard", ["0.0.0.0", "::"])
def test_t064_main_refuses_a_wildcard_listen_address(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], wildcard: str
) -> None:
    assert main(["--listen", wildcard, "--zone-file", str(_zone_file(tmp_path))]) == 2
    captured = capsys.readouterr()
    assert "--allow-wildcard" in captured.err and "Traceback" not in captured.err
    assert "PIN" not in captured.out  # nothing was started


def test_t064_main_accepts_a_wildcard_only_with_the_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[str] = []

    async def fake_run(args: argparse.Namespace, zone: Zone) -> None:
        started.append(args.listen)

    monkeypatch.setattr(lab, "_run", fake_run)  # prove the option check passes without opening any socket
    zone_file = str(_zone_file(tmp_path))
    assert main(["--listen", "0.0.0.0", "--allow-wildcard", "--zone-file", zone_file]) == 0
    assert started == ["0.0.0.0"]


def test_t064_main_refuses_a_listen_value_that_is_not_an_ip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--listen", "localhost", "--zone-file", str(_zone_file(tmp_path))]) == 2
    assert "IP address" in capsys.readouterr().err


# ---------------------------------------------------------------------------------------- one snapshot of the PEM files


async def test_t064_pin_and_listener_come_from_one_read_of_the_pem_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert_file, key_file = _write_pair(tmp_path)
    original_pin = _spki_hex(ssl.PEM_cert_to_DER_cert(cert_file.read_text(encoding="ascii")))
    other_cert, other_key = generate_certificate(HOST)
    original_load = ssl.SSLContext.load_cert_chain

    def load_after_a_swap(self: ssl.SSLContext, *args: object, **kwargs: object) -> None:
        cert_file.write_bytes(other_cert)  # somebody replaces the files just before the context is built
        key_file.write_bytes(other_key)
        original_load(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", load_after_a_swap)
    running = await serve(_zone(tmp_path), HOST, 0, 0, cert_file=cert_file, key_file=key_file)
    try:
        assert running.dot_port is not None
        pem = await asyncio.to_thread(ssl.get_server_certificate, (HOST, running.dot_port))
        assert running.pin_hex == _spki_hex(ssl.PEM_cert_to_DER_cert(pem)) == original_pin
    finally:
        await running.aclose()


async def test_t064_replacing_the_pem_after_start_does_not_change_what_is_served(tmp_path: Path) -> None:
    cert_file, key_file = _write_pair(tmp_path)
    running = await serve(_zone(tmp_path), HOST, 0, 0, cert_file=cert_file, key_file=key_file)
    try:
        other_cert, other_key = generate_certificate(HOST)
        cert_file.write_bytes(other_cert)
        key_file.write_bytes(other_key)
        assert running.dot_port is not None
        pem = await asyncio.to_thread(ssl.get_server_certificate, (HOST, running.dot_port))
        assert running.pin_hex == _spki_hex(ssl.PEM_cert_to_DER_cert(pem))
    finally:
        await running.aclose()


# ---------------------------------------------------------------------------------------------- output order and scope


async def test_t064_no_dot_makes_no_certificate_and_prints_no_pin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(host: str) -> tuple[bytes, bytes]:
        raise AssertionError("a certificate was generated although DoT is off")

    monkeypatch.setattr(lab, "generate_certificate", forbidden)
    running = await serve(_zone(tmp_path), HOST, 0, 0, enable_dot=False)
    try:
        assert running.pin_hex is None
        out = capsys.readouterr().out
        assert "PIN" not in out and "DOT listening" not in out and "UDP listening" in out
    finally:
        await running.aclose()


async def test_t064_a_failed_dot_bind_prints_no_pin(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind((HOST, 0))
        blocker.listen()
        with pytest.raises(OSError):
            await serve(_zone(tmp_path), HOST, blocker.getsockname()[1], 0)
    assert "PIN" not in capsys.readouterr().out


async def test_t064_a_failed_udp_bind_prints_nothing_and_closes_the_dot_listener(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocker:
        blocker.bind((HOST, 0))
        with pytest.raises(OSError):
            await serve(_zone(tmp_path), HOST, 0, blocker.getsockname()[1])
    out = capsys.readouterr().out
    assert "PIN" not in out and "listening" not in out  # automation never sees a half-started lab


def test_t064_main_bind_failure_exits_2_without_a_pin(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind((HOST, 0))
        blocker.listen()
        args = ["--listen", HOST, "--zone-file", str(_zone_file(tmp_path)), "--udp-port", "0"]
        assert main([*args, "--dot-port", str(blocker.getsockname()[1])]) == 2
    captured = capsys.readouterr()
    assert "PIN" not in captured.out and "error" in captured.err


# ---------------------------------------------------------------------------------------------- DoT time limit


class _Transport:
    def __init__(self) -> None:
        self.aborted = False

    def abort(self) -> None:
        self.aborted = True


class _StuckWriter:
    """Stands in for a StreamWriter whose peer stopped reading: `drain()` never returns."""

    def __init__(self) -> None:
        self.transport = _Transport()
        self.written = b""

    def write(self, data: bytes) -> None:
        self.written += data

    async def drain(self) -> None:
        await asyncio.Event().wait()


async def test_t064_dot_handler_drops_a_client_that_stops_reading(tmp_path: Path) -> None:
    reader = asyncio.StreamReader()
    frame = DNSRecord.question("www.lab.test").pack()
    reader.feed_data(struct.pack("!H", len(frame)) + frame)
    writer = _StuckWriter()
    handler = _DotHandler(_zone(tmp_path), idle_seconds=0.2)
    await asyncio.wait_for(handler(reader, cast(asyncio.StreamWriter, writer)), 3)  # returns: the write timed out
    assert writer.written and writer.transport.aborted


async def test_t064_dot_connection_of_a_client_that_never_reads_is_closed() -> None:
    zone = Zone({"big.lab.test": _many(20, 6)})  # built by hand: the zone loader would reject 20 AAAA records
    running = await serve(zone, HOST, 0, 0, enable_udp=False, dot_idle_seconds=0.5)
    try:
        assert running.dot_port is not None
        pem = await asyncio.to_thread(ssl.get_server_certificate, (HOST, running.dot_port))
        ctx = ssl.create_default_context(cadata=pem)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)  # a tiny receive window fills at once
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, (HOST, running.dot_port))
        _reader, writer = await asyncio.open_connection(sock=sock, ssl=ctx, server_hostname=HOST)
        writer.transport.pause_reading()  # from here on the client reads nothing at all
        query = DNSRecord.question("big.lab.test", "AAAA").pack()
        writer.write((struct.pack("!H", len(query)) + query) * 20000)  # about 12 MB of replies, never read
        handler = running._dot_handler
        assert handler is not None
        # The server must give up after its idle timeout. Poll instead of sleeping a fixed time: how long the
        # kernel buffers take to fill depends on the machine, and a slow CI runner needs longer than a laptop.
        for _ in range(100):
            if not handler.writers:
                break
            await asyncio.sleep(0.1)
        assert not handler.writers  # the server gave up on this connection
        writer.transport.abort()
    finally:
        await running.aclose()


# ---------------------------------------------------------------------------------------------- response flags


def _flags(reply: DNSRecord) -> tuple[int, int]:
    return reply.header.aa, reply.header.ra


def test_t064_answers_are_authoritative_and_never_claim_recursion(tmp_path: Path) -> None:
    zone = _zone(tmp_path)
    found = build_answer(zone, DNSRecord.question("www.lab.test"))
    nodata = build_answer(zone, DNSRecord.question("only4.lab.example", "AAAA"))
    nxdomain = build_answer(zone, DNSRecord.question("nope.lab.test"))
    assert found.rr and not nodata.rr and nodata.header.rcode == RCODE.NOERROR
    assert nxdomain.header.rcode == RCODE.NXDOMAIN
    for reply in (found, nodata, nxdomain):
        assert _flags(reply) == (1, 0)  # AA=1 (we own these names), RA=0 (this server never recurses)


def test_t064_refused_reply_is_not_authoritative_and_not_recursive(tmp_path: Path) -> None:
    refused = build_answer(_zone(tmp_path), DNSRecord.question("www.example.com"))
    assert refused.header.rcode == RCODE.REFUSED
    assert _flags(refused) == (0, 0)


async def test_t064_flags_survive_the_wire_on_udp_and_dot(server: RunningServers) -> None:
    assert server.udp_port is not None and server.dot_port is not None
    over_udp = await asyncio.to_thread(_ask_udp, server.udp_port, "www.lab.test")
    over_refused = await asyncio.to_thread(_ask_udp, server.udp_port, "www.example.com")
    upstream = _upstream(server)
    try:
        over_dot = await upstream.query_server(HOST, server.dot_port, DNSRecord.question("nope.lab.test"))
    finally:
        await upstream.aclose()
    assert [_flags(r) for r in (over_udp, over_dot, over_refused)] == [(1, 0), (1, 0), (0, 0)]


# ---------------------------------------------------------------------------------------------- log hygiene


async def test_t064_only_names_from_the_zone_file_are_logged(
    server: RunningServers, capsys: pytest.CaptureFixture[str]
) -> None:
    assert server.udp_port is not None and server.dot_port is not None
    capsys.readouterr()
    await asyncio.to_thread(_ask_udp, server.udp_port, "stray-name.lab.test")  # reserved suffix, not in the zone
    await asyncio.to_thread(_ask_udp, server.udp_port, "www.lab.test")  # declared by the operator
    upstream = _upstream(server)
    try:
        await upstream.query_server(HOST, server.dot_port, DNSRecord.question("other-stray.lab.example", "AAAA"))
    finally:
        await upstream.aclose()
    out = capsys.readouterr().out
    assert "stray" not in out
    queries = [line for line in out.splitlines() if line.startswith("QUERY ")]
    assert queries == ["QUERY udp <unmatched> A", "QUERY udp www.lab.test A", "QUERY dot <unmatched> AAAA"]


@pytest.mark.parametrize(
    "line", ["www.realshop-lab.com 192.0.2.1", "a.test realshop-lab.com", "realshop-lab.test 192.0.2.1 junk"]
)
def test_t064_zone_error_never_echoes_the_rejected_text(tmp_path: Path, line: str) -> None:
    with pytest.raises(ZoneError) as err:
        _zone(tmp_path, f"ok.lab.test 192.0.2.1\n{line}\n")
    message = str(err.value)
    assert "line 2" in message and "realshop" not in message


def test_t064_zone_error_gives_the_line_and_a_fixed_reason(tmp_path: Path) -> None:
    with pytest.raises(ZoneError) as err:
        _zone(tmp_path, "# c\n\nwww.realshop-lab.com 192.0.2.1\n")
    assert str(err.value) == "zone file line 3: name is not under .test, .example or .invalid"


def test_t064_main_does_not_print_a_rejected_zone_name(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.txt"
    bad.write_text("www.realshop-lab.com 192.0.2.1\n", encoding="utf-8")
    assert main(["--listen", HOST, "--zone-file", str(bad)]) == 2
    captured = capsys.readouterr()
    assert "realshop" not in captured.out + captured.err and "line 1" in captured.err


# ---------------------------------------------------------------------------------------------- zone must fit 512 bytes

_NOT_FITTING = re.compile(r"zone file line (\d+): the answers for this name do not fit in a 512-byte UDP reply")


def _aaaa_lines(name: str, count: int) -> str:
    return "".join(f"{name} 2001:db8::{i:x}\n" for i in range(1, count + 1))


def test_t064_zone_rejects_a_name_whose_answers_would_not_fit_a_512_byte_udp_reply(tmp_path: Path) -> None:
    """The lab has no TCP/53 listener, so a truncated UDP reply could never be completed: reject such a zone."""
    with pytest.raises(ZoneError) as err:
        _zone(tmp_path, _aaaa_lines("big.lab.test", 20))
    match = _NOT_FITTING.fullmatch(str(err.value))
    assert match is not None
    first_bad = int(match.group(1))
    zone = _zone(tmp_path, _aaaa_lines("big.lab.test", first_bad - 1))  # one record fewer is accepted
    # ... and that accepted answer really fits, even when the client sent an OPT record (the reply then has one too)
    request = _edns_query("big.lab.test", "AAAA", 4096)
    reply = build_answer(zone, request, udp=True)
    assert reply.header.tc == 0 and len(reply.rr) == first_bad - 1 and len(reply.pack()) <= 512


def test_t064_zone_size_check_uses_the_real_reply_so_a_long_name_allows_fewer_records(tmp_path: Path) -> None:
    long_name = ".".join(["a" * 61] * 3 + ["test"])
    short = _zone(tmp_path, _aaaa_lines("big.lab.test", 16))
    assert len(short.records["big.lab.test"]) == 16  # 16 fit for a short name ...
    with pytest.raises(ZoneError, match="do not fit in a 512-byte UDP reply"):
        _zone(tmp_path, _aaaa_lines("big.lab.test", 17))  # ... 17 do not (the reply may also carry an OPT record)
    assert len(_zone(tmp_path, _aaaa_lines(long_name, 10)).records[long_name]) == 10
    with pytest.raises(ZoneError, match="do not fit in a 512-byte UDP reply"):
        _zone(tmp_path, _aaaa_lines(long_name, 11))  # the long name is repeated in the question and costs bytes


def test_t064_zone_size_message_names_the_line_and_never_the_name(tmp_path: Path) -> None:
    with pytest.raises(ZoneError) as err:
        _zone(tmp_path, _aaaa_lines("secretlab.lab.test", 20))
    assert "secretlab" not in str(err.value) and _NOT_FITTING.fullmatch(str(err.value))


# ---------------------------------------------------------------------------------------------- minimal EDNS


@pytest.mark.parametrize("name", ["www.lab.test", "only4.lab.example", "nope.lab.test", "www.example.com"])
def test_t064_reply_carries_an_opt_record_when_the_request_did(tmp_path: Path, name: str) -> None:
    """Found, NODATA (only4 asked as AAAA below), NXDOMAIN and REFUSED all answer EDNS with EDNS."""
    qtype = "AAAA" if name.startswith("only4") else "A"
    reply = DNSRecord.parse(build_answer(_zone(tmp_path), _edns_query(name, qtype, 4096), udp=True).pack())
    opts = [rr for rr in reply.ar if rr.rtype == QTYPE.OPT]
    assert len(opts) == 1
    opt = opts[0]
    assert opt.rclass == 512  # the UDP size this server advertises: it answers at most 512 bytes
    assert opt.ttl == 0 and opt.rdata == []  # extended rcode 0, version 0, DO bit off, no options


def test_t064_reply_has_no_opt_record_when_the_request_had_none(tmp_path: Path) -> None:
    for name in ("www.lab.test", "nope.lab.test", "www.example.com"):
        reply = build_answer(_zone(tmp_path), DNSRecord.question(name), udp=True)
        assert reply.ar == []


async def test_t064_edns_query_gets_an_opt_reply_over_udp_and_dot(server: RunningServers) -> None:
    assert server.udp_port is not None and server.dot_port is not None
    query = _edns_query("www.lab.test", "A", 1232)
    reply = DNSRecord.parse(await asyncio.to_thread(lambda: query.send(HOST, server.udp_port or 0, timeout=2)))
    assert [rr.rclass for rr in reply.ar if rr.rtype == QTYPE.OPT] == [512]
    assert [str(rr.rdata) for rr in reply.rr] == ["192.0.2.10"]
    plain = await asyncio.to_thread(_ask_udp, server.udp_port, "www.lab.test")
    assert plain.ar == []
    upstream = _upstream(server)
    try:
        over_dot = await upstream.query_server(HOST, server.dot_port, _edns_query("www.lab.test", "A", 1232))
    finally:
        await upstream.aclose()
    assert [rr.rclass for rr in over_dot.ar if rr.rtype == QTYPE.OPT] == [512]


def test_t064_truncated_reply_keeps_its_opt_record() -> None:
    zone = Zone({"big.lab.test": _many(20, 6)})  # safety-net path: built by hand
    reply = build_answer(zone, _edns_query("big.lab.test", "AAAA", 4096), udp=True)
    assert reply.header.tc == 1 and not reply.rr
    assert len([rr for rr in reply.ar if rr.rtype == QTYPE.OPT]) == 1


# ---------------------------------------------------------------------------------------------- honest authority


def test_t064_an_empty_non_terminal_is_nodata_not_nxdomain(tmp_path: Path) -> None:
    zone = _zone(tmp_path, "leaf.branch.test 192.0.2.1\n")
    ancestor = build_answer(zone, DNSRecord.question("branch.test"))
    assert ancestor.header.rcode == RCODE.NOERROR and not ancestor.rr
    assert _flags(ancestor) == (1, 0)
    assert build_answer(zone, DNSRecord.question("branch.test", "AAAA")).header.rcode == RCODE.NOERROR
    missing = build_answer(zone, DNSRecord.question("other.branch.test"))  # a sibling that does not exist
    assert missing.header.rcode == RCODE.NXDOMAIN
    assert build_answer(zone, DNSRecord.question("deeper.leaf.branch.test")).header.rcode == RCODE.NXDOMAIN
    assert build_answer(zone, DNSRecord.question("leaf.branch.test")).rr  # the real name still answers


async def test_t064_an_empty_non_terminal_is_not_logged_by_name(capsys: pytest.CaptureFixture[str]) -> None:
    running = await serve(Zone({"leaf.branch.test": ("192.0.2.1",)}), HOST, 0, 0, enable_dot=False)
    try:
        assert running.udp_port is not None
        capsys.readouterr()
        reply = await asyncio.to_thread(_ask_udp, running.udp_port, "branch.test")
    finally:
        await running.aclose()
    assert reply.header.rcode == RCODE.NOERROR and not reply.rr
    assert [x for x in capsys.readouterr().out.splitlines() if x.startswith("QUERY")] == ["QUERY udp <unmatched> A"]


@pytest.mark.parametrize("qclass", [CLASS.CH, CLASS.CS, 255])
def test_t064_a_query_that_is_not_class_in_is_refused_without_authority(tmp_path: Path, qclass: int) -> None:
    query = DNSRecord(q=DNSQuestion("www.lab.test", QTYPE.A, qclass))
    reply = build_answer(_zone(tmp_path), query)
    assert reply.header.rcode == RCODE.REFUSED and not reply.rr
    assert _flags(reply) == (0, 0)


# ---------------------------------------------------------------------------------------------- zone name messages


def test_t064_zone_name_error_texts_tell_a_wrong_suffix_from_a_bad_label(tmp_path: Path) -> None:
    suffix = "zone file line 2: name is not under .test, .example or .invalid"
    label = "zone file line 2: name has an invalid label or is too long"
    too_long = ".".join(["a" * 60] * 5 + ["test"])  # more than 253 characters in total
    cases = {
        "realshop-lab.com": suffix,
        "test": suffix,
        "realshop$lab.test": label,  # a character a hostname label cannot have
        "realshop..lab.test": label,  # an empty label
        "-".join(["x"] * 40) + "-" * 30 + ".test": label,  # one label longer than 63 characters
        too_long: label,
    }
    for name, expected in cases.items():
        with pytest.raises(ZoneError) as err:
            _zone(tmp_path, f"ok.lab.test 192.0.2.1\n{name} 192.0.2.2\n")
        assert str(err.value) == expected, name
        assert "realshop" not in str(err.value)
