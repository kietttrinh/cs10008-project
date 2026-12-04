"""The lab DoT/UDP resolver: zone rules, the DoT framing, the pin it prints and the lines it logs.

These tests start the server in-process on loopback ephemeral ports and talk to it with the real
`DotUpstream` (the agent's own client), so a pin the server prints is proven to work for the agent.
Only reserved names (`.test`, `.example`, `.invalid`) are used.

Owner: SV-Client · Task: T-064
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import socket
import ssl
import struct
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from devkit.dot_test_server import (
    RunningServers,
    Zone,
    ZoneError,
    generate_certificate,
    load_zone,
    main,
    make_server_context,
    serve,
)
from dnslib import EDNS0, QTYPE, RCODE, DNSRecord, EDNSOption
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


def test_t064_server_context_is_tls12_or_newer(tmp_path: Path) -> None:
    ctx = make_server_context(*_write_pair(tmp_path))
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
