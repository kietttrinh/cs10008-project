"""Owner: SV-Client · Task: T-064 — DotUpstream: one DNS query over TLS (DoT) to one resolver address.

Everything runs on 127.0.0.1 with an OS-chosen port, so no privileges and no packet capture are needed.
The test resolver is a small asyncio TLS server that understands the 2-byte length prefix (RFC 7766) and
records what it receives. A second helper, `Tap`, is a plain TCP pass-through that records the raw bytes
that cross the "network" between the client and the resolver.

Only reserved names are used (*.test, *.example). This file must not contain the TLS-skipping tokens that
the project's forbidden-code guard looks for: the tests check behaviour instead.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import hashlib
import ipaddress
import logging
import socket
import ssl
import struct
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime as dt
from pathlib import Path
from typing import Any

import pytest
import structlog
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from cryptography.x509.oid import NameOID
from dnslib import EDNS0, QTYPE, RR, TXT, A, DNSHeader, DNSLabel, DNSQuestion, DNSRecord, EDNSOption
from ogk_agent.modules.dns_guard import dot_upstream
from ogk_agent.modules.dns_guard.dot_upstream import (
    DotBusyError,
    DotConnectError,
    DotPinMismatchError,
    DotTransportError,
    DotUpstream,
)

HOST = "127.0.0.1"
ERROR_CODES = {
    "dot_connect_failed",
    "dot_handshake_failed",
    "dot_pin_mismatch",
    "dot_framing_failed",
    "dot_reply_invalid",
    "dot_timeout",
}


# ---------------------------------------------------------------- clock and timer helpers


class FakeClock:
    """A clock the test controls: time only moves when the test says so."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    def wall(self) -> dt:
        return dt(2026, 1, 1, tzinfo=datetime.UTC)


class Ticker:
    """Replaces asyncio.sleep for the idle reaper: each sleep() returns only when the test calls fire()."""

    def __init__(self) -> None:
        self.gate = asyncio.Event()
        self.calls: list[float] = []
        self.cancelled = False

    async def sleep(self, seconds: float) -> None:
        self.calls.append(seconds)
        try:
            await self.gate.wait()
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        self.gate.clear()

    def fire(self) -> None:
        self.gate.set()

    def reached(self, count: int) -> Callable[[], bool]:
        """A predicate that is true once sleep() has been called `count` times."""
        return lambda: len(self.calls) == count


async def until(predicate: Callable[[], bool], limit: float = 1.0) -> None:
    """Poll until the predicate is true (short sleeps, hard limit so a bug cannot hang the suite)."""
    deadline = time.monotonic() + limit
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition was not reached in time")
        await asyncio.sleep(0.005)


def free_port() -> int:
    """A port nobody listens on right now (bind, read the number, close)."""
    with socket.socket() as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


# ---------------------------------------------------------------- certificates


@dataclass
class Identity:
    """A key, its certificate and the pin a client would configure for it."""

    key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate
    pin: bytes

    def pem(self) -> tuple[bytes, bytes]:
        cert_pem = self.cert.public_bytes(Encoding.PEM)
        key_pem = self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        return cert_pem, key_pem


def pin_of(cert: x509.Certificate) -> bytes:
    """SHA-256 of the DER SubjectPublicKeyInfo: the value a parent would pin."""
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).digest()


def _validity(expired: bool) -> tuple[datetime.datetime, datetime.datetime]:
    """Validity window: valid now, or already over a day ago."""
    now = datetime.datetime.now(datetime.UTC)
    if expired:
        return now - datetime.timedelta(days=30), now - datetime.timedelta(days=1)
    return now - datetime.timedelta(hours=1), now + datetime.timedelta(days=30)


def _ca_extensions(builder: x509.CertificateBuilder) -> x509.CertificateBuilder:
    """Mark the certificate as a certificate authority that may sign other certificates."""
    builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    usage = x509.KeyUsage(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )
    return builder.add_extension(usage, critical=True)


def _base_builder(
    key: ec.EllipticCurvePrivateKey, name: x509.Name, issuer_name: x509.Name, expired: bool
) -> x509.CertificateBuilder:
    start, end = _validity(expired)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())  # a renewed certificate gets a new serial
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )


def make_cert(
    key: ec.EllipticCurvePrivateKey,
    *,
    cn: str = "dot.test",
    expired: bool = False,
    ca: bool = False,
    issuer: tuple[x509.Name, ec.EllipticCurvePrivateKey] | None = None,
) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_name, issuer_key = issuer or (name, key)
    builder = _base_builder(key, name, issuer_name, expired)
    if ca:
        builder = _ca_extensions(builder)
    if issuer is not None:
        aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key())
        builder = builder.add_extension(aki, critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def make_identity(*, key: ec.EllipticCurvePrivateKey | None = None, expired: bool = False) -> Identity:
    key = key or ec.generate_private_key(ec.SECP256R1())
    cert = make_cert(key, expired=expired)
    return Identity(key, cert, pin_of(cert))


def server_context(tmp_path: Path, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey) -> ssl.SSLContext:
    """TLS server context that serves the given certificate (the library wants files, so write temp files)."""
    cert_file, key_file = tmp_path / f"c{id(cert)}.pem", tmp_path / f"k{id(cert)}.pem"
    cert_file.write_bytes(cert.public_bytes(Encoding.PEM))
    key_file.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_file), str(key_file))
    return ctx


# ---------------------------------------------------------------- test resolver


Behaviour = Callable[["DotTestServer", DNSRecord, asyncio.StreamReader, asyncio.StreamWriter], Awaitable[bool]]


class DotTestServer:
    """A tiny DoT resolver. `behaviour` decides what to do with each query; returning False closes the connection."""

    def __init__(self, ctx: ssl.SSLContext, behaviour: Behaviour | None = None) -> None:
        self.ctx = ctx
        self.behaviour: Behaviour = behaviour or good_reply
        self.port = 0
        self.connections = 0
        self.disconnects = 0
        self.app_bytes = 0  # every application byte received, counted BEFORE a frame is complete
        self.queries: list[DNSRecord] = []
        self.wire_lengths: list[int] = []
        self._server: asyncio.Server | None = None
        self._writers: set[asyncio.StreamWriter] = set()

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, HOST, 0, ssl=self.ctx)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        assert self._server is not None
        self._server.close()
        for writer in list(self._writers):
            writer.transport.abort()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._server.wait_closed(), 1.0)

    async def _read_exact(self, reader: asyncio.StreamReader, n: int) -> bytes:
        try:
            data = await reader.readexactly(n)
        except asyncio.IncompleteReadError as exc:
            self.app_bytes += len(exc.partial)
            raise
        self.app_bytes += len(data)
        return data

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        self._writers.add(writer)
        try:
            while True:
                (length,) = struct.unpack("!H", await self._read_exact(reader, 2))
                body = await self._read_exact(reader, length)
                query = DNSRecord.parse(body)
                self.queries.append(query)
                self.wire_lengths.append(len(body))
                if not await self.behaviour(self, query, reader, writer):
                    break
        except (asyncio.IncompleteReadError, OSError):
            pass  # the client left or reset the connection
        finally:
            self.disconnects += 1
            self._writers.discard(writer)
            # Close politely first: on Windows an immediate abort (RST) can discard a reply the client has not
            # read yet. The abort afterwards only matters when the peer never completes the TLS shutdown.
            with contextlib.suppress(Exception):
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 0.5)
            writer.transport.abort()

    @staticmethod
    def make_reply(query: DNSRecord) -> DNSRecord:
        reply = query.reply()
        reply.add_answer(RR(query.q.qname, QTYPE.A, rdata=A("192.0.2.1"), ttl=60))
        return reply

    @staticmethod
    async def send(writer: asyncio.StreamWriter, message: DNSRecord | bytes) -> None:
        data = message if isinstance(message, bytes) else message.pack()
        writer.write(struct.pack("!H", len(data)) + data)
        await writer.drain()


async def good_reply(
    srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> bool:
    await srv.send(writer, srv.make_reply(query))
    return True


@contextlib.asynccontextmanager
async def running(server: DotTestServer) -> AsyncIterator[DotTestServer]:
    await server.start()
    try:
        yield server
    finally:
        await server.stop()


@contextlib.asynccontextmanager
async def upstream(**kwargs: Any) -> AsyncIterator[DotUpstream]:
    kwargs.setdefault("clock", FakeClock())
    kwargs.setdefault("connect_timeout", 0.5)
    kwargs.setdefault("exchange_timeout", 1.0)
    up = DotUpstream(**kwargs)
    try:
        yield up
    finally:
        await up.aclose()


class Tap:
    """Plain TCP pass-through that records every byte in both directions (a stand-in for 'someone on the path')."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.port = 0
        self.to_server = bytearray()
        self.to_client = bytearray()
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_client, HOST, 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        assert self._server is not None
        self._server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._tasks.add(task)
        up_reader, up_writer = await asyncio.open_connection(HOST, self.target_port)
        pumps = [
            asyncio.create_task(self._pump(reader, up_writer, self.to_server)),
            asyncio.create_task(self._pump(up_reader, writer, self.to_client)),
        ]
        try:
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            up_writer.transport.abort()
            writer.transport.abort()
            self._tasks.discard(task)

    @staticmethod
    async def _pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, record: bytearray) -> None:
        while chunk := await src.read(4096):
            record.extend(chunk)
            dst.write(chunk)
            await dst.drain()


def make_query(name: str = "www.example", qid: int = 0x1234, qtype: str = "A") -> DNSRecord:
    query = DNSRecord.question(name, qtype)
    query.header.id = qid
    return query


def opt_records(query: DNSRecord) -> list[Any]:
    return [rr for rr in query.ar if rr.rtype == QTYPE.OPT]


def spy_open_connection(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Record every call to asyncio.open_connection (what was asked), then run the real one."""
    calls: list[dict[str, Any]] = []
    real = asyncio.open_connection

    async def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append({"args": args, **kwargs})
        return await real(*args, **kwargs)

    monkeypatch.setattr(asyncio, "open_connection", spy)
    return calls


def assert_nothing_open(up: DotUpstream) -> None:
    """After aclose(): no stored connection and no idle-reaper task still running."""
    assert all(endpoint.conn is None for endpoint in up._endpoints.values())
    assert up._reaper is None or up._reaper.done()


def mutate_nth(mutate: Callable[[DNSRecord], None], only: int | None) -> Behaviour:
    """A resolver that answers well, except that query number `only` (1-based; None = every query) is mutated."""

    async def behaviour(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        reply = srv.make_reply(query)
        if only is None or len(srv.queries) == only:
            mutate(reply)
        await srv.send(writer, reply)
        return True

    return behaviour


@pytest.fixture
def stuck_wait_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every polite TLS close hang, like a peer that never answers the close notification."""

    async def stuck(self: asyncio.StreamWriter) -> None:
        await asyncio.sleep(10)

    monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", stuck)


# ---------------------------------------------------------------- basic exchange


async def test_t064_dot_roundtrip(tmp_path: Path) -> None:
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv, upstream() as up:
        query = make_query("www.example", qid=7)
        before = query.pack()
        reply = await up.query_server(HOST, srv.port, query)
        assert reply.header.id == 7  # the caller's id is restored
        assert reply.header.qr == 1
        assert [str(rr.rdata) for rr in reply.rr] == ["192.0.2.1"]
        assert query.pack() == before  # the caller's query is never changed
        # Second query reuses the same TLS connection.
        await up.query_server(HOST, srv.port, make_query("two.example"))
        assert srv.connections == 1
        assert len(srv.queries) == 2


async def test_t064_query_is_sent_inside_tls(tmp_path: Path) -> None:
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        tap = Tap(srv.port)
        await tap.start()
        try:
            async with upstream() as up:
                await up.query_server(HOST, tap.port, make_query("lab-secret.family.test"))
        finally:
            await tap.stop()
        # The resolver really got the name (so the check below is not vacuous) ...
        assert "lab-secret" in str(srv.queries[0].q.qname)
        # ... but the path only saw TLS: a handshake record first, and no readable label anywhere.
        assert tap.to_server[0] == 0x16
        assert len(tap.to_client) > 0
        for wire in (bytes(tap.to_server), bytes(tap.to_client)):
            assert b"lab-secret" not in wire
            assert b"family" not in wire


@pytest.mark.parametrize(
    "name",
    [
        "a.test",
        "www.example",
        "lab-secret.family.test",
        "x" * 60 + "." + "y" * 60 + ".test",
        "m." + "z" * 50 + ".example",
    ],
)
async def test_t064_query_is_padded_to_128(tmp_path: Path, name: str) -> None:
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv, upstream() as up:
        query = make_query(name)
        # The client's own OPT (size 4096 and a cookie option) must be replaced, not kept.
        query.add_ar(EDNS0(udp_len=4096, opts=[EDNSOption(10, b"12345678")]))
        await up.query_server(HOST, srv.port, query)
        assert srv.wire_lengths[0] % 128 == 0
        opts = opt_records(srv.queries[0])
        assert len(opts) == 1
        assert opts[0].rclass == 1232  # EDNS0 UDP size is carried in the class field
        assert [o.code for o in opts[0].rdata] == [12]  # one RFC 8467 padding option, no cookie
        assert set(opts[0].rdata[0].data) <= {0}


async def test_t064_length_prefix_with_split_reads(tmp_path: Path) -> None:
    async def dribble(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        data = srv.make_reply(query).pack()
        frame = struct.pack("!H", len(data)) + data
        for chunk in (frame[:1], frame[1:2], frame[2:10], frame[10:]):  # prefix itself is split too
            writer.write(chunk)
            await writer.drain()
            await asyncio.sleep(0.01)
        return True

    ident = make_identity()
    async with (
        running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), dribble)) as srv,
        upstream() as up,
    ):
        reply = await up.query_server(HOST, srv.port, make_query("www.example", qid=9))
        assert reply.header.id == 9
        assert str(reply.rr[0].rdata) == "192.0.2.1"


# ---------------------------------------------------------------- reply validation and framing


def _wrong_id(reply: DNSRecord) -> None:
    reply.header.id = (reply.header.id + 1) & 0xFFFF


def _not_a_response(reply: DNSRecord) -> None:
    reply.header.qr = 0


def _wrong_qname(reply: DNSRecord) -> None:
    reply.questions = [DNSQuestion("other.example", QTYPE.A, 1)]


def _wrong_qtype(reply: DNSRecord) -> None:
    reply.questions = [DNSQuestion("www.example", QTYPE.AAAA, 1)]


def _wrong_qclass(reply: DNSRecord) -> None:
    reply.questions = [DNSQuestion("www.example", QTYPE.A, 3)]


def _no_questions(reply: DNSRecord) -> None:
    reply.questions = []


@pytest.mark.parametrize(
    "mutate",
    [_wrong_id, _not_a_response, _wrong_qname, _wrong_qtype, _wrong_qclass, _no_questions],
    ids=["wrong_id", "qr_0", "wrong_qname", "wrong_qtype", "wrong_qclass", "zero_questions"],
)
async def test_t064_reply_validation_fields(tmp_path: Path, mutate: Callable[[DNSRecord], None]) -> None:
    async def bad_first(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        reply = srv.make_reply(query)
        if len(srv.queries) == 1:
            mutate(reply)  # only ONE field is wrong, everything else is valid
        await srv.send(writer, reply)
        return True

    ident = make_identity()
    async with (
        running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), bad_first)) as srv,
        upstream() as up,
    ):
        with pytest.raises(DotTransportError) as info:
            await up.query_server(HOST, srv.port, make_query("www.example"))
        assert str(info.value) == "dot_reply_invalid"
        # The connection was thrown away: the next query needs a new one and then works.
        reply = await up.query_server(HOST, srv.port, make_query("www.example"))
        assert reply.header.qr == 1
        assert srv.connections == 2


@pytest.mark.parametrize(
    "payload", [b"\x00" * 5, b"not a dns message at all, just garbage bytes"], ids=["short", "garbage"]
)
async def test_t064_short_or_unparsable_reply_is_invalid(tmp_path: Path, payload: bytes) -> None:
    async def raw(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        await srv.send(writer, payload)
        return True

    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), raw)) as srv, upstream() as up:
        with pytest.raises(DotTransportError) as info:
            await up.query_server(HOST, srv.port, make_query())
        assert str(info.value) == "dot_reply_invalid"


async def test_t064_eof_in_prefix_and_body(tmp_path: Path) -> None:
    async def close_silently(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        return False

    async def half_prefix(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        writer.write(b"\x00")
        await writer.drain()
        return False

    async def half_body(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        writer.write(struct.pack("!H", 100) + b"\x12" * 10)  # promises 100 bytes, delivers 10
        await writer.drain()
        return False

    ident = make_identity()
    ctx = server_context(tmp_path, ident.cert, ident.key)
    for behaviour in (close_silently, half_prefix, half_body):
        async with running(DotTestServer(ctx, behaviour)) as srv, upstream() as up:
            with pytest.raises(DotTransportError) as info:
                await up.query_server(HOST, srv.port, make_query())
            assert str(info.value) == "dot_framing_failed"
            # A failure on a FRESH connection is raised at once: the server saw exactly one connection and query.
            assert srv.connections == 1
            assert len(srv.queries) == 1


async def test_t064_upstream_servfail_is_returned_without_error(tmp_path: Path) -> None:
    async def servfail(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        reply = query.reply()
        reply.header.rcode = 2  # SERVFAIL from the resolver itself: a real answer, not a transport failure
        await srv.send(writer, reply)
        return True

    ident = make_identity()
    async with (
        running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), servfail)) as srv,
        upstream() as up,
    ):
        reply = await up.query_server(HOST, srv.port, make_query(qid=5))
        assert reply.header.rcode == 2
        assert reply.header.id == 5
        await up.query_server(HOST, srv.port, make_query())
        assert srv.connections == 1  # the connection stays usable


async def test_t064_cancel_mid_frame_discards_stream(tmp_path: Path) -> None:
    half_sent = asyncio.Event()

    async def stall_mid_frame(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        if len(srv.queries) == 1:
            data = srv.make_reply(query).pack()
            writer.write(struct.pack("!H", len(data)) + data[:5])  # prefix + part of the body, then silence
            await writer.drain()
            half_sent.set()
            await reader.read()  # wait until the client goes away
            return False
        return await good_reply(srv, query, reader, writer)

    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), stall_mid_frame)) as srv:
        async with upstream() as up:
            task = asyncio.create_task(up.query_server(HOST, srv.port, make_query()))
            await asyncio.wait_for(half_sent.wait(), 1.0)
            await asyncio.sleep(0.05)  # let the client read the partial frame
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await until(lambda: srv.disconnects == 1)  # the half-read connection was closed, not kept
            # A leftover half frame would corrupt this answer. It arrives intact on a new connection.
            reply = await up.query_server(HOST, srv.port, make_query(qid=3))
            assert reply.header.id == 3
            assert srv.connections == 2


# ---------------------------------------------------------------- time budget, single flight, retry


async def test_t064_queue_wait_has_its_own_budget_and_a_queued_query_is_busy_not_timed_out(tmp_path: Path) -> None:
    async def silent(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        await asyncio.sleep(5)  # never answers
        return True

    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), silent)) as srv:
        async with upstream(exchange_timeout=0.5, queue_timeout=0.1) as up:
            first = asyncio.create_task(up.query_server(HOST, srv.port, make_query("one.example")))
            await asyncio.sleep(0.05)  # the first caller now holds the connection
            started = time.monotonic()
            with pytest.raises(DotBusyError) as info:
                await up.query_server(HOST, srv.port, make_query("two.example"))
            waited = time.monotonic() - started
            assert info.value.code == "dot_busy"
            assert not isinstance(info.value, DotConnectError)  # not a failed connection: nothing was tried
            assert 0.05 < waited < 0.4  # the QUEUE budget (0.1 s), not the exchange budget (0.5 s)
            assert len(srv.queries) == 1  # the busy query never reached the wire
            with pytest.raises(DotTransportError) as first_error:
                await first
            assert type(first_error.value) is DotTransportError  # the sender of the query really timed out
            assert first_error.value.code == "dot_timeout"


async def test_t064_waiting_in_the_queue_does_not_use_up_the_exchange_budget(tmp_path: Path) -> None:
    async def slow_reply(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        await asyncio.sleep(0.15)  # a slow but working resolver
        return await good_reply(srv, query, reader, writer)

    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), slow_reply)) as srv:
        # Every exchange needs 0.15 s and fits its 0.35 s budget, but the third caller has waited 0.30 s before it
        # starts: with one shared budget it would have timed out although the resolver is perfectly healthy.
        async with upstream(exchange_timeout=0.35, queue_timeout=3.0) as up:
            results = await asyncio.gather(
                *(up.query_server(HOST, srv.port, make_query(f"q{i}.example")) for i in range(3)),
                return_exceptions=True,
            )
    assert [isinstance(result, DNSRecord) for result in results] == [True, True, True]


async def test_t064_a_successful_connect_clears_the_remembered_connect_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        async with upstream() as up:
            real_open = up._open
            calls = 0

            async def flaky_open(host: str, port: int) -> Any:
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise DotConnectError("dot_connect_failed")
                return await real_open(host, port)

            monkeypatch.setattr(up, "_open", flaky_open)
            with pytest.raises(DotConnectError):
                await up.query_server(HOST, srv.port, make_query("one.example"))
            assert up._endpoints[(HOST, srv.port)].last_error is not None  # remembered for queued callers
            await up.query_server(HOST, srv.port, make_query("two.example"))
            assert up._endpoints[(HOST, srv.port)].last_error is None  # a good connection ends that memory


def test_t064_has_pins_tells_strict_from_opportunistic() -> None:
    assert DotUpstream(clock=FakeClock()).has_pins is False
    assert DotUpstream(clock=FakeClock(), pins=(bytes(32),)).has_pins is True
    assert DotUpstream(clock=FakeClock(), pins=(bytes(32), bytes(range(32)))).has_pins is True


def refuse_connections(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, ...]]:
    """Make every TCP connect fail at once with ConnectionRefusedError and record the attempts.

    A real closed loopback port is refused instantly on Linux and macOS but only after a SYN retry (about one
    second) on Windows, which is longer than the connect budget. The code under test only sees an OSError either
    way, so the test injects it.
    """
    attempts: list[tuple[Any, ...]] = []

    async def refused(*args: Any, **kwargs: Any) -> Any:
        attempts.append(args)
        await asyncio.sleep(0.02)  # a real connect takes a moment: this is when the other callers queue up
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_connection", refused)
    return attempts


async def test_t064_single_flight_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts = refuse_connections(monkeypatch)
    port = free_port()
    async with upstream() as up:
        results = await asyncio.gather(
            *(up.query_server(HOST, port, make_query(f"n{i}.example")) for i in range(3)), return_exceptions=True
        )
        assert all(isinstance(r, DotTransportError) for r in results)
        assert {str(r) for r in results} == {"dot_connect_failed"}
        assert len(attempts) == 1  # the two queued callers reused the failure instead of connecting again
        # A caller that arrives AFTER the failure is a new probe and may connect again.
        with pytest.raises(DotTransportError):
            await up.query_server(HOST, port, make_query("later.example"))
        assert len(attempts) == 2


async def test_t064_failure_on_reused_connection_is_retried_once(tmp_path: Path) -> None:
    async def close_on_second(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        if len(srv.queries) == 2:  # the resolver drops the idle connection while our query is on the way
            return False
        return await good_reply(srv, query, reader, writer)

    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), close_on_second)) as srv:
        async with upstream() as up:
            await up.query_server(HOST, srv.port, make_query("one.example"))
            # The server reads this second query and closes without answering: a failure on a REUSED connection.
            reply = await up.query_server(HOST, srv.port, make_query("two.example", qid=77))
            assert reply.header.id == 77
            assert srv.connections == 2
            assert len(srv.queries) == 3  # one answered, one dropped, one retried on the new connection


async def test_t064_idle_close_then_reconnect_uses_no_other_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def close_after_reply(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        await srv.send(writer, srv.make_reply(query))
        return False  # the resolver closes its idle connection

    opened: list[tuple[Any, ...]] = []
    udp_endpoints = 0
    real_open = asyncio.open_connection
    real_datagram = asyncio.BaseEventLoop.create_datagram_endpoint

    async def counting_open(*args: Any, **kwargs: Any) -> Any:
        opened.append(args)
        return await real_open(*args, **kwargs)

    async def counting_datagram(self: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal udp_endpoints
        udp_endpoints += 1
        return await real_datagram(self, *args, **kwargs)

    monkeypatch.setattr(asyncio, "open_connection", counting_open)
    monkeypatch.setattr(asyncio.BaseEventLoop, "create_datagram_endpoint", counting_datagram)
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), close_after_reply)) as srv:
        async with upstream() as up:
            await up.query_server(HOST, srv.port, make_query("one.example"))
            await asyncio.sleep(0.05)
            reply = await up.query_server(HOST, srv.port, make_query("two.example"))
            assert reply.header.qr == 1
    assert srv.connections == 2
    assert [args[1] for args in opened] == [srv.port, srv.port]  # only the DoT port, twice
    assert udp_endpoints == 0  # no UDP socket (so no port 53 traffic) was ever created


async def test_t064_idle_timer_closes_without_new_query(tmp_path: Path) -> None:
    clock, ticker = FakeClock(), Ticker()
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        async with upstream(clock=clock, sleep=ticker.sleep, idle_seconds=30.0) as up:
            await up.query_server(HOST, srv.port, make_query())
            await until(lambda: len(ticker.calls) == 1)
            assert ticker.calls[0] == 7.5  # the reaper wakes at a quarter of the idle time
            clock.now += 10  # not idle long enough yet
            ticker.fire()
            await until(lambda: len(ticker.calls) == 2)
            await asyncio.sleep(0.05)
            assert srv.disconnects == 0
            clock.now += 25  # now 35 s since last use
            ticker.fire()
            await until(lambda: srv.disconnects == 1)  # closed with NO new query and no real waiting


async def test_t064_idle_close_happens_within_one_and_a_quarter_idle_times(tmp_path: Path) -> None:
    clock, ticker = FakeClock(), Ticker()
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        async with upstream(clock=clock, sleep=ticker.sleep, idle_seconds=30.0) as up:
            clock.now += 1  # the query ends 1 s after the last tick that could have seen it
            await up.query_server(HOST, srv.port, make_query())
            used_at = clock.now
            closed_at = None
            for tick in range(1, 12):
                await until(ticker.reached(tick))
                clock.now += ticker.calls[-1]
                ticker.fire()
                await asyncio.sleep(0.03)
                if srv.disconnects == 1:
                    closed_at = clock.now
                    break
            assert closed_at is not None
            assert 30.0 <= closed_at - used_at <= 37.5  # never sooner than idle, never later than 1.25 x idle


async def test_t064_aclose_closes_everything_and_is_repeatable(tmp_path: Path) -> None:
    ticker = Ticker()
    ident = make_identity()
    ctx = server_context(tmp_path, ident.cert, ident.key)
    async with running(DotTestServer(ctx)) as srv_a, running(DotTestServer(ctx)) as srv_b:
        up = DotUpstream(clock=FakeClock(), sleep=ticker.sleep, connect_timeout=0.5, exchange_timeout=1.0)
        await up.query_server(HOST, srv_a.port, make_query("a.example"))
        await up.query_server(HOST, srv_b.port, make_query("b.example"))
        await until(lambda: len(ticker.calls) == 1)
        await up.aclose()
        await until(lambda: srv_a.disconnects == 1 and srv_b.disconnects == 1)
        assert ticker.cancelled  # the idle reaper is stopped too
        await up.aclose()  # a second call is harmless
        await up.aclose()


# ---------------------------------------------------------------- pin (strict mode)


async def test_t064_pin_match_accepts_either_of_two_pins(tmp_path: Path) -> None:
    ident, other = make_identity(), make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        for pins in ((ident.pin, other.pin), (other.pin, ident.pin), (ident.pin,)):
            async with upstream(pins=pins) as up:
                reply = await up.query_server(HOST, srv.port, make_query())
                assert reply.header.qr == 1


async def test_t064_wrong_key_server_receives_zero_dns_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ident, expected = make_identity(), make_identity()
    dials = spy_open_connection(monkeypatch)
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        async with upstream(pins=(expected.pin,)) as up:
            single = await asyncio.gather(up.query_server(HOST, srv.port, make_query()), return_exceptions=True)
        async with upstream(pins=(expected.pin,)) as up:
            before = len(dials)
            pair = await asyncio.gather(  # two callers at the same time share one failed attempt
                up.query_server(HOST, srv.port, make_query("a.example")),
                up.query_server(HOST, srv.port, make_query("b.example")),
                return_exceptions=True,
            )
            assert len(dials) - before == 1  # exactly ONE connection was opened for the two callers
        for result in (*single, *pair):
            assert isinstance(result, DotPinMismatchError)
            assert str(result) == "dot_pin_mismatch"
        await asyncio.sleep(0.05)  # give the server time to show any byte that was sent
        assert srv.connections <= 2  # one per attempt at most (the server may not even notice an aborted one)
        assert srv.app_bytes == 0
        assert srv.queries == []
        # Not vacuous: with the right pin the very same server does get the query.
        async with upstream(pins=(ident.pin,)) as good:
            await good.query_server(HOST, srv.port, make_query())
        assert srv.app_bytes > 0


async def test_t064_pin_accepts_renewed_certificate_with_same_key(tmp_path: Path) -> None:
    ident = make_identity()
    renewed = make_cert(ident.key)  # same key, new serial and validity dates
    assert renewed.serial_number != ident.cert.serial_number
    async with running(DotTestServer(server_context(tmp_path, renewed, ident.key))) as srv:
        async with upstream(pins=(ident.pin,)) as up:
            assert (await up.query_server(HOST, srv.port, make_query())).header.qr == 1


async def test_t064_pin_accepts_expired_certificate_with_pinned_key(tmp_path: Path) -> None:
    ident = make_identity(expired=True)
    assert ident.cert.not_valid_after_utc < datetime.datetime.now(datetime.UTC)
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        async with upstream(pins=(ident.pin,)) as up:
            # The pin names the key. Validity dates and the chain are deliberately not looked at.
            assert (await up.query_server(HOST, srv.port, make_query())).header.qr == 1


async def test_t064_wrong_cert_with_valid_chain_is_still_rejected(tmp_path: Path) -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = make_cert(ca_key, cn="lab-ca.test", ca=True)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = make_cert(leaf_key, issuer=(ca_cert.subject, ca_key))
    expected = make_identity()  # the key the parent pinned; the server does NOT have it
    async with running(DotTestServer(server_context(tmp_path, leaf, leaf_key))) as srv:
        # Prove the premise: a normal chain-checking client WOULD trust this server.
        trusting = ssl.create_default_context(cadata=ca_cert.public_bytes(Encoding.PEM).decode())
        _reader, writer = await asyncio.open_connection(HOST, srv.port, ssl=trusting, server_hostname=HOST)
        writer.close()
        await asyncio.sleep(0)
        srv.app_bytes = 0
        # The pin check still rejects it, because the key is not the pinned one.
        async with upstream(pins=(expected.pin,)) as up:
            with pytest.raises(DotPinMismatchError):
                await up.query_server(HOST, srv.port, make_query())
            await asyncio.sleep(0.05)
            assert srv.app_bytes == 0


async def test_t064_pin_missing_ssl_object_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = asyncio.StreamWriter.get_extra_info

    def no_ssl_object(self: asyncio.StreamWriter, name: str, default: Any = None) -> Any:
        return None if name == "ssl_object" else real(self, name, default)

    monkeypatch.setattr(asyncio.StreamWriter, "get_extra_info", no_ssl_object)
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        async with upstream(pins=(ident.pin,)) as up:
            with pytest.raises(DotTransportError) as info:
                await up.query_server(HOST, srv.port, make_query())
            assert not isinstance(info.value, DotPinMismatchError)
            assert str(info.value) == "dot_handshake_failed"
            await asyncio.sleep(0.05)
            assert srv.app_bytes == 0  # nothing was sent when the certificate could not be checked


def test_t064_pins_must_be_32_raw_bytes() -> None:
    with pytest.raises(ValueError, match="dot_pin_invalid"):
        DotUpstream(clock=FakeClock(), pins=(b"too short",))


# ---------------------------------------------------------------- TLS context and error hygiene


async def test_t064_ssl_context_is_tls12_plus_with_empty_server_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = dot_upstream._unverified_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.check_hostname is False  # a router has no name we could check
    assert ctx.verify_mode == ssl.VerifyMode(0)  # trust comes from the pin (strict) or is absent by design

    seen: dict[str, Any] = {}
    real = asyncio.open_connection

    async def spy(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return await real(*args, **kwargs)

    monkeypatch.setattr(asyncio, "open_connection", spy)
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv, upstream() as up:
        await up.query_server(HOST, srv.port, make_query())
    assert seen["server_hostname"] == ""  # empty string: asyncio must not default it to the IP address
    used = seen["ssl"]  # the context that open_connection REALLY received, not just the helper's result
    assert isinstance(used, ssl.SSLContext)
    assert used.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert used.protocol == ssl.PROTOCOL_TLS_CLIENT


def test_t064_unverified_context_has_one_caller() -> None:
    package_root = Path(dot_upstream.__file__).parents[2]  # .../ogk_agent
    users = sorted(
        path.relative_to(package_root).as_posix()
        for path in package_root.rglob("*.py")
        if "_unverified_context" in path.read_text(encoding="utf-8")
    )
    assert users == ["modules/dns_guard/dot_upstream.py"]  # no other module imports or calls it
    source = Path(dot_upstream.__file__).read_text(encoding="utf-8")
    assert source.count("_unverified_context(") == 2  # the definition and exactly one call


async def test_t064_logs_and_errors_carry_no_names_or_addresses(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    ident, expected = make_identity(), make_identity()
    queried_name = "lab-secret.family.test"
    errors: list[BaseException] = []
    asyncio.get_running_loop().set_debug(True)  # debug mode makes asyncio itself more talkative
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        with structlog.testing.capture_logs() as events, caplog.at_level(logging.DEBUG):
            async with upstream(pins=(ident.pin,)) as ok:
                await ok.query_server(HOST, srv.port, make_query(queried_name))
            async with upstream(pins=(expected.pin,)) as strict:
                with pytest.raises(DotPinMismatchError) as mismatch:
                    await strict.query_server(HOST, srv.port, make_query(queried_name))
                errors.append(mismatch.value)
            async with upstream() as refused:
                with pytest.raises(DotTransportError) as down:
                    await refused.query_server(HOST, free_port(), make_query(queried_name))
                errors.append(down.value)
    for err in errors:
        assert str(err) in ERROR_CODES
        assert err.args == (str(err),)
    assert any(e["event"] == "dot_connected" for e in events)  # the success IS logged, as a fixed code
    assert all(set(e) <= {"event", "log_level"} for e in events)  # and with no other key
    # Lines written by asyncio itself (logger "asyncio") are the library's, not ours: debug mode makes it print
    # the peer address. Everything else that was logged must be free of names, addresses and ports.
    ours = [r.getMessage() for r in caplog.records if r.name != "asyncio"]
    everything = repr(events) + " ".join(ours) + " ".join(repr(e) for e in errors)
    for secret in (HOST, str(srv.port), "lab-secret", "family", ident.pin.hex(), expected.pin.hex()):
        assert secret not in everything


# ---------------------------------------------------------------- fix round 1: shutdown races, retry rule, input checks


async def test_t064_aclose_during_reused_query_blocks_reconnect(tmp_path: Path) -> None:
    stalled = asyncio.Event()

    async def stall_second(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        if len(srv.queries) == 2:
            stalled.set()
            await reader.read()  # no answer, wait until the client goes away
            return False
        return await good_reply(srv, query, reader, writer)

    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), stall_second)) as srv:
        up = DotUpstream(clock=FakeClock(), connect_timeout=0.5, exchange_timeout=1.0)
        await up.query_server(HOST, srv.port, make_query("one.example"))
        first = asyncio.create_task(up.query_server(HOST, srv.port, make_query("two.example")))
        await asyncio.wait_for(stalled.wait(), 1.0)
        queued = asyncio.create_task(up.query_server(HOST, srv.port, make_query("three.example")))
        await asyncio.sleep(0.02)  # the queued caller now waits for the lock
        await up.aclose()
        results = await asyncio.gather(first, queued, return_exceptions=True)
        # The retry of the first caller and the queued caller must NOT dial a new connection after shutdown.
        assert [str(r) for r in results] == ["dot_connect_failed", "dot_connect_failed"]
        await asyncio.sleep(0.05)
        assert srv.connections == 1
        assert_nothing_open(up)


async def test_t064_aclose_during_connect_drops_the_new_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered, release = asyncio.Event(), asyncio.Event()
    opened: list[asyncio.StreamWriter] = []
    real = asyncio.open_connection

    async def gated(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        await release.wait()
        reader, writer = await real(*args, **kwargs)
        opened.append(writer)
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", gated)
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        up = DotUpstream(clock=FakeClock(), connect_timeout=1.0, exchange_timeout=2.0)
        task = asyncio.create_task(up.query_server(HOST, srv.port, make_query()))
        await asyncio.wait_for(entered.wait(), 1.0)
        await up.aclose()  # shutdown happens while the connect is still in flight
        release.set()
        with pytest.raises(DotTransportError) as info:
            await task
        assert str(info.value) == "dot_connect_failed"
        assert opened[0].transport.is_closing()  # the late connection was dropped, not kept
        assert_nothing_open(up)  # and no idle timer was started for it


async def test_t064_cancelled_aclose_still_leaves_nothing_open(tmp_path: Path, stuck_wait_closed: None) -> None:
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        up = DotUpstream(clock=FakeClock(), connect_timeout=0.5, exchange_timeout=1.0, close_wait=5.0)
        await up.query_server(HOST, srv.port, make_query())
        closing = asyncio.create_task(up.aclose())
        await asyncio.sleep(0.05)  # aclose is now stuck inside the polite close
        closing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await closing
        await until(lambda: srv.disconnects == 1)  # the socket was aborted by the cancelled close
        await asyncio.wait_for(up.aclose(), 0.5)  # a second aclose has nothing left to do
        assert_nothing_open(up)


async def test_t064_close_is_bounded_then_aborted(tmp_path: Path, stuck_wait_closed: None) -> None:
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        up = DotUpstream(clock=FakeClock(), connect_timeout=0.5, exchange_timeout=1.0, close_wait=0.05)
        await up.query_server(HOST, srv.port, make_query())
        started = time.monotonic()
        await asyncio.wait_for(up.aclose(), 0.5)  # the close would hang for 10 s without the bound
        assert time.monotonic() - started < 0.4
        await until(lambda: srv.disconnects == 1)  # and the socket really was aborted
        assert_nothing_open(up)


@pytest.mark.parametrize("mutate", [_wrong_id, _not_a_response, _wrong_qname], ids=["wrong_id", "qr_0", "wrong_qname"])
async def test_t064_invalid_reply_on_reused_connection_is_not_retried(
    tmp_path: Path, mutate: Callable[[DNSRecord], None]
) -> None:
    ident = make_identity()
    ctx = server_context(tmp_path, ident.cert, ident.key)
    async with running(DotTestServer(ctx, mutate_nth(mutate, only=2))) as srv, upstream() as up:
        await up.query_server(HOST, srv.port, make_query("www.example"))
        with pytest.raises(DotTransportError) as info:
            await up.query_server(HOST, srv.port, make_query("www.example"))
        assert str(info.value) == "dot_reply_invalid"  # a forged or confused answer is never "tried again"
        assert srv.connections == 1
        assert len(srv.queries) == 2


async def test_t064_timeout_on_reused_connection_is_not_retried(tmp_path: Path) -> None:
    async def answer_once_then_silent(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        if len(srv.queries) == 1:
            return await good_reply(srv, query, reader, writer)
        await reader.read()
        return False

    ident = make_identity()
    ctx = server_context(tmp_path, ident.cert, ident.key)
    async with running(DotTestServer(ctx, answer_once_then_silent)) as srv:
        async with upstream(exchange_timeout=0.2) as up:
            await up.query_server(HOST, srv.port, make_query("one.example"))
            with pytest.raises(DotTransportError) as info:
                await up.query_server(HOST, srv.port, make_query("two.example"))
            assert str(info.value) == "dot_timeout"
            assert srv.connections == 1


async def test_t064_reply_name_is_compared_label_by_label(tmp_path: Path) -> None:
    def dotted_label(reply: DNSRecord) -> None:
        # Same text "first.second.test" but two labels instead of three: a different name on the wire.
        reply.questions = [DNSQuestion(DNSLabel([b"first.second", b"test"]), QTYPE.A, 1)]

    ident = make_identity()
    async with (
        running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), mutate_nth(dotted_label, 1))) as srv,
        upstream() as up,
    ):
        with pytest.raises(DotTransportError) as info:
            await up.query_server(HOST, srv.port, make_query("first.second.test"))
        assert str(info.value) == "dot_reply_invalid"


async def test_t064_reply_name_is_matched_ignoring_case(tmp_path: Path) -> None:
    def shouting(reply: DNSRecord) -> None:
        reply.questions = [DNSQuestion("WWW.EXAMPLE.TEST", QTYPE.A, 1)]

    ident = make_identity()
    async with (
        running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), mutate_nth(shouting, None))) as srv,
        upstream() as up,
    ):
        reply = await up.query_server(HOST, srv.port, make_query("www.example.test", qid=11))
        assert reply.header.id == 11  # accepted: DNS names are case-insensitive


async def test_t064_reply_with_two_questions_is_rejected(tmp_path: Path) -> None:
    def two_questions(reply: DNSRecord) -> None:
        reply.questions = [*reply.questions, DNSQuestion("extra.example", QTYPE.A, 1)]

    ident = make_identity()
    async with (
        running(DotTestServer(server_context(tmp_path, ident.cert, ident.key), mutate_nth(two_questions, 1))) as srv,
        upstream() as up,
    ):
        with pytest.raises(DotTransportError) as info:
            await up.query_server(HOST, srv.port, make_query())
        assert str(info.value) == "dot_reply_invalid"


async def test_t064_wire_id_is_fresh_and_never_the_callers_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fresh = iter(range(1000, 1020))

    def next_fresh_id(_bits: int) -> int:
        return next(fresh)

    monkeypatch.setattr(dot_upstream.secrets, "randbits", next_fresh_id)
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv, upstream() as up:
        for _ in range(20):
            reply = await up.query_server(HOST, srv.port, make_query(qid=7))
            assert reply.header.id == 7  # the caller always gets its own id back
        assert [q.header.id for q in srv.queries] == list(range(1000, 1020))  # but upstream saw fresh ones
        assert 7 not in [q.header.id for q in srv.queries]


@pytest.mark.parametrize(
    "labels",
    [[b"x" * 64, b"test"], [b"ok", b"y" * 70, b"test"], [b"x" * 60] * 5],
    ids=["label_64", "label_70", "name_too_long"],
)
async def test_t064_unpackable_query_is_a_framing_error_without_text(
    labels: list[bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    # dnslib refuses to pack these names and its error text would contain the label itself.
    query = DNSRecord(DNSHeader(id=5), q=DNSQuestion(DNSLabel(labels)))
    dials = spy_open_connection(monkeypatch)
    async with upstream() as up:
        with pytest.raises(DotTransportError) as info:
            await up.query_server(HOST, free_port(), query)
    assert str(info.value) == "dot_framing_failed"
    assert info.value.args == ("dot_framing_failed",)
    assert "xxxx" not in repr(info.value) + str(info.value.__cause__) + str(info.value.__context__)
    assert dials == []  # the query was refused before any connection
    assert dials == []  # the query was refused before any connection


async def test_t064_oversized_query_is_a_framing_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # The upstream query is now rebuilt from the question only, so a client can no longer make it huge with extra
    # records. The guard is kept as a safety net: shrink the limit so that even a normal padded query is "too big".
    monkeypatch.setattr(dot_upstream, "_MAX_FRAME", 100)
    query = make_query("a.test")
    dials = spy_open_connection(monkeypatch)
    async with upstream() as up:
        with pytest.raises(DotTransportError) as info:
            await up.query_server(HOST, free_port(), query)
    assert str(info.value) == "dot_framing_failed"
    assert info.value.args == ("dot_framing_failed",)
    assert dials == []


@pytest.mark.parametrize(
    "host",
    [
        "example.test",
        "localhost",
        "",
        "127.0.0.1.",
        "1.2.3",
        "::1%",
        "fe80::53%a b",
        "fe80::53%" + "z" * 16,
        "1.2.3.4%1",
    ],
)
async def test_t064_host_must_be_an_ip_literal(host: str, monkeypatch: pytest.MonkeyPatch) -> None:
    dials = spy_open_connection(monkeypatch)
    async with upstream() as up:
        with pytest.raises(DotTransportError) as info:
            await up.query_server(host, 853, make_query())
    assert str(info.value) == "dot_connect_failed"
    assert dials == []  # a name is never resolved and never dialled


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "fe80::53%12", "fe80::53%en0"])
async def test_t064_ip_literals_including_ipv6_zone_are_accepted(host: str, monkeypatch: pytest.MonkeyPatch) -> None:
    dials = spy_open_connection(monkeypatch)
    async with upstream(connect_timeout=0.2) as up:
        with pytest.raises(DotTransportError):  # nothing listens there, but the address was accepted and dialled
            await up.query_server(host, free_port(), make_query())
    assert len(dials) == 1


async def test_t064_forget_server_retires_only_that_address(tmp_path: Path) -> None:
    ident = make_identity()
    ctx = server_context(tmp_path, ident.cert, ident.key)
    async with running(DotTestServer(ctx)) as srv_a, running(DotTestServer(ctx)) as srv_b, upstream() as up:
        await up.query_server(HOST, srv_a.port, make_query("a.example"))
        await up.query_server(HOST, srv_b.port, make_query("b.example"))
        await up.forget_server(HOST, srv_a.port)
        await until(lambda: srv_a.disconnects == 1)  # A's connection was closed
        assert (HOST, srv_a.port) not in up._endpoints
        assert (HOST, srv_b.port) in up._endpoints
        await up.query_server(HOST, srv_b.port, make_query("b2.example"))
        assert srv_b.connections == 1  # B kept its connection and still works
        await up.forget_server(HOST, free_port())  # an unknown address is a no-op
        await up.query_server(HOST, srv_a.port, make_query("a2.example"))  # a forgotten address can come back
        assert srv_a.connections == 2


async def test_t064_forget_server_during_connect_drops_the_new_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered, release = asyncio.Event(), asyncio.Event()
    opened: list[asyncio.StreamWriter] = []
    real = asyncio.open_connection

    async def gated(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        await release.wait()
        reader, writer = await real(*args, **kwargs)
        opened.append(writer)
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", gated)
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv, upstream() as up:
        task = asyncio.create_task(up.query_server(HOST, srv.port, make_query()))
        await asyncio.wait_for(entered.wait(), 1.0)
        await up.forget_server(HOST, srv.port)
        release.set()
        with pytest.raises(DotTransportError):
            await task
        assert opened[0].transport.is_closing()  # a connection to a retired address is not kept


async def test_t064_connect_timeout_when_the_handshake_never_answers() -> None:
    held: list[asyncio.StreamWriter] = []

    def accept_and_stay_silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        held.append(writer)  # TCP is accepted, but no TLS answer ever comes

    server = await asyncio.start_server(accept_and_stay_silent, HOST, 0)
    port = server.sockets[0].getsockname()[1]
    try:
        async with upstream(connect_timeout=0.1, exchange_timeout=1.0) as up:
            started = time.monotonic()
            with pytest.raises(DotTransportError) as info:
                await up.query_server(HOST, port, make_query())
            elapsed = time.monotonic() - started
        assert str(info.value) == "dot_timeout"
        assert 0.08 <= elapsed < 0.5  # limited by connect_timeout, not by the 1 s exchange budget
    finally:
        server.close()
        for writer in held:
            writer.transport.abort()


# ---------------------------------------------------------------- fix round 2: connect errors, rebuilt query, abort_all


async def _garbage_server() -> tuple[asyncio.Server, int]:
    """A TCP server that answers the TLS hello with plain junk and hangs up: the handshake must fail."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"this is not tls\r\n")
        writer.close()

    server = await asyncio.start_server(handle, HOST, 0)
    return server, server.sockets[0].getsockname()[1]


async def test_t064_refused_connection_raises_connect_error(monkeypatch: pytest.MonkeyPatch) -> None:
    refuse_connections(monkeypatch)
    async with upstream() as up:
        with pytest.raises(dot_upstream.DotConnectError) as info:
            await up.query_server(HOST, free_port(), make_query())
    assert info.value.code == "dot_connect_failed"
    assert isinstance(info.value, DotTransportError)  # old callers that catch the base class still work


async def test_t064_failed_handshake_raises_connect_error() -> None:
    server, port = await _garbage_server()
    try:
        async with upstream() as up:
            with pytest.raises(dot_upstream.DotConnectError) as info:
                await up.query_server(HOST, port, make_query())
        assert info.value.code in {"dot_handshake_failed", "dot_connect_failed"}
    finally:
        server.close()


async def test_t064_connect_timeout_raises_connect_error() -> None:
    held: list[asyncio.StreamWriter] = []
    server = await asyncio.start_server(lambda _r, w: held.append(w), HOST, 0)  # TCP is accepted, TLS never answers
    try:
        async with upstream(connect_timeout=0.1, exchange_timeout=1.0) as up:
            with pytest.raises(dot_upstream.DotConnectError) as info:
                await up.query_server(HOST, server.sockets[0].getsockname()[1], make_query())
        assert info.value.code == "dot_timeout"
    finally:
        server.close()
        for writer in held:
            writer.transport.abort()


async def test_t064_single_flight_copy_keeps_the_connect_error_type() -> None:
    port = free_port()
    async with upstream() as up:
        results = await asyncio.gather(
            *(up.query_server(HOST, port, make_query(f"n{i}.example")) for i in range(3)), return_exceptions=True
        )
    assert all(isinstance(r, dot_upstream.DotConnectError) for r in results)  # also the queued callers' copies


async def test_t064_pin_mismatch_is_not_a_connect_error(tmp_path: Path) -> None:
    ident, expected = make_identity(), make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        async with upstream(pins=(expected.pin,)) as up:
            with pytest.raises(DotPinMismatchError) as info:
                await up.query_server(HOST, srv.port, make_query())
    assert not isinstance(info.value, dot_upstream.DotConnectError)


async def test_t064_exchange_failures_are_plain_transport_errors(tmp_path: Path) -> None:
    """Framing, bad reply and the overall budget say nothing about reaching the resolver: no connect error."""

    async def hang_up(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        return False  # connection closed with no answer

    async def silent(
        srv: DotTestServer, query: DNSRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        await asyncio.sleep(5)
        return True

    ident = make_identity()
    ctx = server_context(tmp_path, ident.cert, ident.key)
    cases = [
        (hang_up, "dot_framing_failed"),
        (mutate_nth(_wrong_id, None), "dot_reply_invalid"),
        (silent, "dot_timeout"),
    ]
    for behaviour, code in cases:
        async with running(DotTestServer(ctx, behaviour)) as srv, upstream(exchange_timeout=0.3) as up:
            with pytest.raises(DotTransportError) as info:
                await up.query_server(HOST, srv.port, make_query())
            assert info.value.code == code
            assert type(info.value) is DotTransportError  # exactly the base class


async def test_t064_unframeable_query_and_non_ip_host_are_plain_errors() -> None:
    bad = DNSRecord(DNSHeader(id=5), q=DNSQuestion(DNSLabel([b"x" * 64, b"test"])))
    async with upstream() as up:
        with pytest.raises(DotTransportError) as info:
            await up.query_server(HOST, free_port(), bad)
        assert type(info.value) is DotTransportError
        with pytest.raises(DotTransportError) as not_ip:
            await up.query_server("example.test", 853, make_query())
        assert type(not_ip.value) is DotTransportError


def test_t064_wire_query_is_rebuilt_from_the_question_only() -> None:
    query = make_query("www.example", qid=9)
    query.header.rd = 0
    query.add_auth(RR("evil.example", QTYPE.TXT, rdata=TXT("secret"), ttl=1))
    query.add_ar(RR("extra.example", QTYPE.A, rdata=A("192.0.2.9"), ttl=1))
    query.add_ar(EDNS0(udp_len=4096, flags="do"))  # the client's own OPT is replaced as well
    wire = dot_upstream._build_wire_query(query)
    assert len(wire.questions) == 1 and str(wire.q.qname) == "www.example."
    assert wire.auth == []
    assert [rr.rtype for rr in wire.ar] == [QTYPE.OPT]  # only OUR OPT
    assert wire.ar[0].rclass == 1232
    assert wire.header.rd == 0  # RD is the one header bit that comes from the client
    assert len(wire.pack()) % 128 == 0  # still padded
    assert query.auth and len(query.ar) == 2  # the caller's query was not touched


async def test_t064_extra_records_never_reach_the_resolver(tmp_path: Path) -> None:
    query = make_query("www.example")
    query.add_auth(RR("evil.example", QTYPE.TXT, rdata=TXT("secret"), ttl=1))
    query.add_ar(RR("extra.example", QTYPE.A, rdata=A("192.0.2.9"), ttl=1))
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv, upstream() as up:
        await up.query_server(HOST, srv.port, query)
    assert len(srv.queries[0].questions) == 1
    assert srv.queries[0].auth == []
    assert [rr.rtype for rr in srv.queries[0].ar] == [QTYPE.OPT]


async def test_t064_abort_all_drops_every_socket_and_is_repeatable(tmp_path: Path) -> None:
    ident = make_identity()
    ctx = server_context(tmp_path, ident.cert, ident.key)
    async with running(DotTestServer(ctx)) as srv_a, running(DotTestServer(ctx)) as srv_b:
        up = DotUpstream(clock=FakeClock(), connect_timeout=0.5, exchange_timeout=1.0)
        await up.query_server(HOST, srv_a.port, make_query("a.example"))
        await up.query_server(HOST, srv_b.port, make_query("b.example"))
        up.abort_all()  # synchronous: no await, no loop turn needed for the state to be clean
        assert all(endpoint.conn is None for endpoint in up._endpoints.values())
        await until(lambda: srv_a.disconnects == 1 and srv_b.disconnects == 1)
        up.abort_all()  # repeat is harmless
        await up.aclose()  # and so is aclose() after it
        up.abort_all()  # and abort_all() after aclose()
        assert_nothing_open(up)


async def test_t064_abort_all_blocks_a_connect_that_is_still_in_flight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered, release = asyncio.Event(), asyncio.Event()
    opened: list[asyncio.StreamWriter] = []
    real = asyncio.open_connection

    async def gated(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        await release.wait()
        reader, writer = await real(*args, **kwargs)
        opened.append(writer)
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", gated)
    ident = make_identity()
    async with running(DotTestServer(server_context(tmp_path, ident.cert, ident.key))) as srv:
        up = DotUpstream(clock=FakeClock(), connect_timeout=1.0, exchange_timeout=2.0)
        task = asyncio.create_task(up.query_server(HOST, srv.port, make_query()))
        await asyncio.wait_for(entered.wait(), 1.0)
        up.abort_all()  # shutdown while the connect is still in flight
        release.set()
        with pytest.raises(DotTransportError) as info:
            await task
        assert type(info.value) is DotTransportError  # a refusal because of shutdown, not a failed connect
        assert opened[0].transport.is_closing()
        assert_nothing_open(up)


@pytest.mark.parametrize(("cd", "rd"), [(1, 1), (0, 1), (1, 0), (0, 0)])
def test_t064_dot_wire_query_keeps_the_clients_cd_and_rd_bits(cd: int, rd: int) -> None:
    query = DNSRecord.question("a.example")
    query.header.cd, query.header.rd = cd, rd
    wire = dot_upstream._build_wire_query(query)
    assert (wire.header.cd, wire.header.rd) == (cd, rd)  # "checking disabled" must reach the resolver
