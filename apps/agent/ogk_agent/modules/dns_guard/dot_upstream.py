"""DotUpstream: send one DNS query to one resolver address over TLS (DNS-over-TLS, RFC 7858) (F2.3, T-064).

Why this exists: the plain UDP upstream sends the child's DNS questions in clear text, so anyone on the path between
the PC and the resolver can read them. DoT wraps the same DNS message in a TLS connection (TCP, normally port 853).

What this class does and does not do:
- It talks to ONE address per call and returns the reply untouched. Choosing which address to try, falling back to
  clear text and remembering failures belongs to a wrapper (another class), not here.
- A genuine answer from the resolver, even SERVFAIL, is returned as a normal reply. Only transport problems raise.
- Every error message is one fixed code. Names, addresses, pins and library error text never appear in them,
  because this program must not leak what the child looks up.

Owner: SV-Client · Task: T-064
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import ipaddress
import re
import secrets
import ssl
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import structlog
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dnslib import EDNS0, QTYPE, DNSHeader, DNSLabel, DNSQuestion, DNSRecord, EDNSOption
from ogk_core.domain.clock import Clock

log = structlog.get_logger()

# The only messages an error can carry.
_CONNECT_FAILED = "dot_connect_failed"
_HANDSHAKE_FAILED = "dot_handshake_failed"
_PIN_MISMATCH = "dot_pin_mismatch"
_FRAMING_FAILED = "dot_framing_failed"
_REPLY_INVALID = "dot_reply_invalid"
_TIMEOUT = "dot_timeout"
_BUSY = "dot_busy"

_HEADER_SIZE = 12  # a DNS message is never shorter than its fixed header
_EDNS_UDP_SIZE = 1232  # same value as the UDP path; no effect over TCP/TLS (RFC 6891, 7766), sent for symmetry
_PAD_OPTION_CODE = 12  # RFC 8467 "Padding" EDNS option
_PAD_BLOCK = 128  # RFC 8467 recommends padding queries to a multiple of 128 bytes
_PIN_SIZE = 32  # a SHA-256 digest
_MAX_FRAME = 0xFFFF  # the length prefix has 16 bits, so a DNS message over TCP can be at most 65535 bytes
_ZONE_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")  # an IPv6 zone id such as "12" (Windows) or "en0"


class DotTransportError(Exception):
    """The query could not be carried or the reply could not be trusted. The message is a fixed code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class DotConnectError(DotTransportError):
    """A FRESH connection could not be made (refused, unreachable, handshake failed or timed out).

    Why a separate type: the policy layer starts its "this resolver has no DoT" memory only for this kind of
    failure. A bad reply or a timeout on a connection that already worked says nothing about whether the
    resolver speaks DoT, so those stay plain `DotTransportError` and only that one query falls back.
    """


class DotBusyError(DotTransportError):
    """The query waited too long for its turn on the connection and was NEVER sent.

    Why a separate type: nothing went on the wire, so this says nothing about the resolver. The policy layer must not
    treat it as a failure of DoT: no clear-text fallback (that would leak the name only because we are busy), no
    "this resolver has no DoT" memory and no reset of the connection. That one query simply gets SERVFAIL.
    """

    def __init__(self) -> None:
        super().__init__(_BUSY)


class DotPinMismatchError(DotTransportError):
    """The resolver's key is not one of the configured pins. No DNS byte was sent to it."""

    def __init__(self) -> None:
        super().__init__(_PIN_MISMATCH)


def _unverified_context() -> ssl.SSLContext:
    """TLS client context that does not validate the certificate chain or the host name.

    Why no validation: home routers use self-signed certificates and are reached by IP address, so a normal
    chain and name check would reject every one of them. Trust is therefore NOT decided here:
    - strict mode: `DotUpstream._check_pin` compares the key's hash with the parent's pin before any DNS byte;
    - opportunistic mode: there is no identity check by design (it only hides the questions from a passive
      observer; the documentation says so).
    Order matters: the host-name switch must be turned off first, otherwise Python raises ValueError.

    Owner: SV-Client · Task: T-064
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # never speak the old, broken protocol versions
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _set_padding(query: DNSRecord, pad_bytes: int) -> None:
    """Replace any OPT record with ours: EDNS0 size 1232 plus one padding option of `pad_bytes` zero bytes."""
    query.ar = [rr for rr in query.ar if rr.rtype != QTYPE.OPT]
    query.add_ar(EDNS0(udp_len=_EDNS_UDP_SIZE, opts=[EDNSOption(_PAD_OPTION_CODE, bytes(pad_bytes))]))


def _build_wire_query(query: DNSRecord) -> DNSRecord:
    """Build the upstream query from the QUESTION only: fresh random ID, our own EDNS0 OPT, padded to 128 bytes.

    A new message is built (nothing is copied from the client's one) for two reasons:
    - the client's authority and additional records are never forwarded to a resolver, so a client cannot use
      this proxy to smuggle extra data upstream; only the RD and CD bits are taken from the client's header
      (CD, "checking disabled", changes what a validating resolver may answer, so it must be kept);
    - the caller's request stays untouched (it may still be sent in clear text later).
    Padding hides the real name length, because TLS records otherwise reveal the size of the message.
    """
    if len(query.questions) != 1:
        raise DotTransportError(_FRAMING_FAILED)
    wire: DNSRecord | None = None
    try:
        asked = query.q
        wire = DNSRecord(
            DNSHeader(id=secrets.randbits(16), rd=query.header.rd, cd=query.header.cd),
            q=DNSQuestion(asked.qname, asked.qtype, asked.qclass),
        )
        _set_padding(wire, 0)  # the option header (4 bytes) is already counted in this length
        _set_padding(wire, -len(wire.pack()) % _PAD_BLOCK)
        too_big = len(wire.pack()) > _MAX_FRAME  # refuse before connecting: it can never be framed
    except Exception:  # e.g. a label that is too long: the library error text would contain the name
        wire, too_big = None, True
    # Raised OUTSIDE the except block on purpose: inside it, Python would keep the original error (and the name
    # in its text) attached to ours as __context__.
    if wire is None or too_big:
        raise DotTransportError(_FRAMING_FAILED)
    return wire


def _frame(wire: DNSRecord) -> bytes:
    """The message with its 2-byte length prefix (RFC 7766); a message over 65535 bytes cannot be framed."""
    data: bytes = wire.pack()
    if len(data) > _MAX_FRAME:
        raise DotTransportError(_FRAMING_FAILED)
    return struct.pack("!H", len(data)) + data


def _is_ip_literal(host: str) -> bool:
    """True only for an IPv4/IPv6 address (an IPv6 one may carry a zone such as `fe80::53%12`), never a name.

    DoT goes only to the addresses the proxy already uses, and a name would need a DNS lookup first.
    """
    address, has_zone, zone = host.partition("%")
    if has_zone and not _ZONE_RE.fullmatch(zone):
        return False
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.version == 6 or not has_zone  # a zone id only makes sense for IPv6


def _reply_matches(reply: DNSRecord, sent: DNSRecord) -> bool:
    """A reply is accepted only if it answers exactly the question we asked (anti-spoofing, anti-desync)."""
    if reply.header.qr != 1 or reply.header.id != sent.header.id:
        return False
    if len(reply.questions) != len(sent.questions) or len(reply.questions) != 1:
        return False
    got, asked = reply.q, sent.q
    # Compare label by label: the text "first.second.test" looks the same for three labels and for two
    # labels where the first one contains a dot, but those are different names on the wire.
    return _labels(got.qname) == _labels(asked.qname) and got.qtype == asked.qtype and got.qclass == asked.qclass


def _labels(name: DNSLabel) -> tuple[bytes, ...]:
    """The name as a tuple of lower-case labels (DNS names are case-insensitive)."""
    return tuple(label.lower() for label in name.label)


def _parse_reply(body: bytes, sent: DNSRecord) -> DNSRecord:
    """Parse and validate one reply frame; any problem is `dot_reply_invalid`."""
    if len(body) < _HEADER_SIZE:
        raise DotTransportError(_REPLY_INVALID)
    try:
        reply = DNSRecord.parse(body)
    except Exception:  # the parser can raise many kinds of errors on bad bytes; all mean "invalid"
        raise DotTransportError(_REPLY_INVALID) from None
    if not _reply_matches(reply, sent):
        raise DotTransportError(_REPLY_INVALID)
    return reply


def _copy_error(err: DotTransportError) -> DotTransportError:
    """A fresh exception with the same code (an exception object should not be raised in several tasks)."""
    if isinstance(err, DotPinMismatchError):
        return DotPinMismatchError()
    if isinstance(err, DotConnectError):
        return DotConnectError(err.code)  # keep the type: the policy decides on it
    return DotTransportError(err.code)


@dataclass
class _Conn:
    """One verified TLS connection."""

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    last_used: float

    def alive(self) -> bool:
        return not self.writer.is_closing() and not self.reader.at_eof() and self.reader.exception() is None

    def abort(self) -> None:
        """Drop the socket at once, without a TLS goodbye (safe to call from any error or cancel path)."""
        self.writer.transport.abort()


@dataclass(frozen=True)
class _Job:
    """What one `query_server` call needs while it works (kept together so helpers take few arguments)."""

    host: str
    port: int
    wire: DNSRecord
    epoch: int  # the shutdown counter when the call began: if it changed, we are shutting down
    seen_failures: int  # connect failures already recorded when the call began, before it waited for the lock


@dataclass
class _Endpoint:
    """Everything we keep per resolver address."""

    lock: asyncio.Lock = field(default_factory=asyncio.Lock)  # one query at a time per connection
    conn: _Conn | None = None
    connect_failures: int = 0  # grows by one for every failed connect attempt
    last_error: DotTransportError | None = None
    retired: bool = False  # set by forget_server(): a connect that finishes later must not store its connection


class DotUpstream:
    """One persistent TLS connection per (host, port); one query at a time on each.

    `pins` empty means opportunistic: the traffic is encrypted but the server is not identified.
    `pins` non-empty means strict: the leaf certificate's key (SHA-256 of its SubjectPublicKeyInfo, 32 raw bytes)
    must equal one of the pins, checked right after the handshake and BEFORE any DNS byte is written.

    Owner: SV-Client · Task: T-064
    """

    def __init__(
        self,
        *,
        clock: Clock,
        pins: tuple[bytes, ...] = (),
        connect_timeout: float = 0.8,
        exchange_timeout: float = 2.0,
        queue_timeout: float = 4.0,
        idle_seconds: float = 30.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        close_wait: float = 1.0,
    ) -> None:
        if any(len(pin) != _PIN_SIZE for pin in pins):
            raise ValueError("dot_pin_invalid")  # a wrong-sized pin would silently never match
        self._clock = clock
        self._pins = pins
        self._connect_timeout = connect_timeout
        self._exchange_timeout = exchange_timeout
        self._queue_timeout = queue_timeout  # how long a query may wait for its turn; separate from the exchange
        self._idle_seconds = idle_seconds
        self._sleep = sleep  # injectable so a test can fire the idle timer without waiting
        self._close_wait = close_wait  # a polite TLS close may take this long, then the socket is aborted
        self._endpoints: dict[tuple[str, int], _Endpoint] = {}
        self._reaper: asyncio.Task[None] | None = None
        self._epoch = 0  # grows on aclose(); a connect that began before it must not be kept

    @property
    def has_pins(self) -> bool:
        """True when at least one pin is configured (strict mode); the policy refuses strict without it."""
        return bool(self._pins)

    # ------------------------------------------------------------------ public API

    async def query_server(self, host: str, port: int, query: DNSRecord) -> DNSRecord:
        """Ask ONE address and return its reply untouched (even SERVFAIL). Raises DotTransportError on failure.

        Two separate budgets: `queue_timeout` for waiting for the connection's turn (then `DotBusyError`: the query
        was never sent), and `exchange_timeout` for connecting, writing and reading the full frame once it IS this
        query's turn. Waiting never uses up the exchange time, so a slow but healthy resolver under load does not
        turn the queued queries into timeouts.
        """
        if not _is_ip_literal(host):  # DoT goes to addresses only: a name would need a lookup and an SNI
            raise DotTransportError(_CONNECT_FAILED)
        wire = _build_wire_query(query)
        endpoint = self._endpoints.setdefault((host, port), _Endpoint())
        # Both values are noted BEFORE waiting for the lock, so a queued caller can tell what happened meanwhile.
        job = _Job(host, port, wire, self._epoch, endpoint.connect_failures)
        await self._wait_for_turn(endpoint)
        try:
            async with asyncio.timeout(self._exchange_timeout):
                reply = await self._locked_exchange(endpoint, job)
        except TimeoutError:
            raise DotTransportError(_TIMEOUT) from None
        finally:
            endpoint.lock.release()
        reply.header.id = query.header.id  # give the caller back its own ID
        return reply

    async def _wait_for_turn(self, endpoint: _Endpoint) -> None:
        """Take the endpoint lock within the queue budget; on expiry raise `DotBusyError` (nothing was sent)."""
        try:
            async with asyncio.timeout(self._queue_timeout):
                await endpoint.lock.acquire()
        except TimeoutError:
            raise DotBusyError from None

    async def aclose(self) -> None:
        """Close every connection (each bounded, then aborted) and stop the idle timer. Safe to repeat."""
        self._epoch += 1  # from now on no query that began earlier may open a new connection
        reaper, self._reaper = self._reaper, None
        if reaper is not None:
            reaper.cancel()
            await asyncio.wait({reaper})  # wait() does not re-raise the task's cancellation
        await asyncio.gather(*(self._close_endpoint(endpoint) for endpoint in list(self._endpoints.values())))

    def abort_all(self) -> None:
        """Synchronous emergency stop: no await, so it also works while the caller is being cancelled.

        It does what `aclose()` does but without any polite TLS goodbye: bump the shutdown counter (a connect that
        is still running will refuse to store its socket), cancel the idle timer without waiting for it, and abort
        every socket. Safe to call repeatedly and after `aclose()`.
        """
        self._epoch += 1
        reaper, self._reaper = self._reaper, None
        if reaper is not None:
            reaper.cancel()  # not awaited: the task ends on its next turn of the event loop
        for endpoint in list(self._endpoints.values()):
            self._discard(endpoint)

    async def forget_server(self, host: str, port: int) -> None:
        """Close the connection to one address and drop everything remembered about it (unknown address: no-op)."""
        endpoint = self._endpoints.pop((host, port), None)
        if endpoint is not None:
            endpoint.retired = True  # a connect that is still running for it must not keep its connection
            await self._close_endpoint(endpoint)

    # ------------------------------------------------------------------ one query

    async def _locked_exchange(self, endpoint: _Endpoint, job: _Job) -> DNSRecord:
        """Run the query with the endpoint lock held: reuse the connection or connect, retry a stale one once."""
        if endpoint.conn is not None and not endpoint.conn.alive():
            self._discard(endpoint)  # the resolver already closed it (normal idle close): start fresh
        conn = endpoint.conn
        if conn is None:
            if endpoint.last_error is not None and endpoint.connect_failures != job.seen_failures:
                # Single flight: while we queued, the previous holder tried to connect and failed.
                raise _copy_error(endpoint.last_error)
            return await self._exchange(endpoint, await self._connect(endpoint, job), job.wire)
        try:
            return await self._exchange(endpoint, conn, job.wire)
        except DotTransportError as err:
            if err.code != _FRAMING_FAILED:  # only "the stream ended or broke" can mean a stale idle connection
                raise  # a wrong reply, a bad pin or a timeout must never be tried again
            return await self._exchange(endpoint, await self._connect(endpoint, job), job.wire)

    async def _exchange(self, endpoint: _Endpoint, conn: _Conn, wire: DNSRecord) -> DNSRecord:
        """Send the query, read the reply; on ANY failure (even a cancel) throw the connection away."""
        try:
            reply = await self._roundtrip(conn, wire)
        except BaseException:
            self._discard(endpoint, conn)  # the stream may be half-read: reusing it would mix up answers
            raise
        conn.last_used = self._clock.monotonic()
        return reply

    @staticmethod
    async def _roundtrip(conn: _Conn, wire: DNSRecord) -> DNSRecord:
        """Write one length-prefixed query (RFC 7766) and read one complete, validated reply frame."""
        frame = _frame(wire)
        try:
            conn.writer.write(frame)
            await conn.writer.drain()
            (length,) = struct.unpack("!H", await conn.reader.readexactly(2))
            if length < _HEADER_SIZE:
                raise DotTransportError(_REPLY_INVALID)
            body = await conn.reader.readexactly(length)
        except (asyncio.IncompleteReadError, OSError):
            raise DotTransportError(_FRAMING_FAILED) from None  # EOF inside the prefix or the body, or a reset
        return _parse_reply(body, wire)

    # ------------------------------------------------------------------ connecting and pinning

    async def _connect(self, endpoint: _Endpoint, job: _Job) -> _Conn:
        """Open and verify a new connection. It is only stored (visible to others) once it passed the pin check."""
        self._refuse_if_closing(endpoint, job)  # a retry or a queued caller must not dial after shutdown
        try:
            conn = await self._open_verified(job.host, job.port)
        except DotTransportError as err:
            endpoint.connect_failures += 1
            endpoint.last_error = err
            raise
        try:
            self._refuse_if_closing(endpoint, job)  # shutdown or forget_server() ran while we were connecting
        except DotTransportError:
            conn.abort()
            raise
        endpoint.conn = conn
        endpoint.last_error = None  # a good connection ends the memory of the last failed one
        self._ensure_reaper()
        log.info("dot_connected")  # fixed code only: no address, no name
        return conn

    def _refuse_if_closing(self, endpoint: _Endpoint, job: _Job) -> None:
        if job.epoch != self._epoch or endpoint.retired:
            raise DotTransportError(_CONNECT_FAILED)

    async def _open_verified(self, host: str, port: int) -> _Conn:
        """TCP + TLS handshake, then (strict) the pin check. Nothing is written before the check passes."""
        reader, writer = await self._open(host, port)
        conn = _Conn(reader, writer, self._clock.monotonic())
        if self._pins:
            try:
                self._check_pin(writer)
            except BaseException:
                conn.abort()  # a wrong or unreadable key: drop the socket, zero DNS bytes were sent
                raise
        return conn

    async def _open(self, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Connect and handshake within `connect_timeout`, turning every failure into a fixed code."""
        ctx = _unverified_context()
        try:
            async with asyncio.timeout(self._connect_timeout):
                # server_hostname="" (not None): asyncio would otherwise default it to the host, and we connect
                # to IP addresses, so there is no name to send and nothing to match.
                return await asyncio.open_connection(host, port, ssl=ctx, server_hostname="")
        except TimeoutError:
            raise DotConnectError(_TIMEOUT) from None  # the resolver did not answer in time: a failed connection
        except ssl.SSLError:  # SSLError is a kind of OSError, so it must be caught first
            raise DotConnectError(_HANDSHAKE_FAILED) from None
        except OSError:
            raise DotConnectError(_CONNECT_FAILED) from None

    def _check_pin(self, writer: asyncio.StreamWriter) -> None:
        """Strict mode: SHA-256 of the leaf key must equal one pin. Anything we cannot read counts as a failure.

        Only the key is compared. The certificate's expiry date and its chain are NOT evaluated on purpose:
        the pin identifies the key, so a renewed certificate with the same key still matches and an expired one
        with the pinned key is still accepted.
        """
        ssl_object = writer.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not der:
            raise DotConnectError(_HANDSHAKE_FAILED)  # fail closed: no certificate means no identity
        try:
            cert = x509.load_der_x509_certificate(der)
            spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        except Exception:  # an unreadable certificate or an unsupported key type
            raise DotConnectError(_HANDSHAKE_FAILED) from None
        digest = hashlib.sha256(spki).digest()
        # Compare with every pin (no early exit) using a constant-time compare.
        matches = [hmac.compare_digest(digest, pin) for pin in self._pins]
        if not any(matches):
            raise DotPinMismatchError

    # ------------------------------------------------------------------ closing

    def _discard(self, endpoint: _Endpoint, conn: _Conn | None = None) -> None:
        """Forget a connection and abort its socket (no waiting: safe inside cancellation handling)."""
        target = conn or endpoint.conn
        if target is not None:
            target.abort()
        if endpoint.conn is target:
            endpoint.conn = None

    async def _close_endpoint(self, endpoint: _Endpoint) -> None:
        """Close the endpoint's connection but keep it listed until the close is over, so a cancel cannot lose it."""
        conn = endpoint.conn
        if conn is None:
            return
        try:
            await self._close(conn)
        finally:
            if endpoint.conn is conn:
                endpoint.conn = None

    async def _close(self, conn: _Conn) -> None:
        """Polite close, but never longer than `close_wait`: after that (or on cancel) the socket is aborted."""
        conn.writer.close()
        closed = False
        try:
            with contextlib.suppress(Exception):  # TimeoutError or a transport error: fall through to abort
                async with asyncio.timeout(self._close_wait):
                    await conn.writer.wait_closed()
                closed = True
        finally:
            if not closed:
                conn.abort()

    # ------------------------------------------------------------------ idle timer

    def _ensure_reaper(self) -> None:
        if self._reaper is None or self._reaper.done():
            self._reaper = asyncio.get_running_loop().create_task(self._reap_loop())

    async def _reap_loop(self) -> None:
        """Wake at a quarter of the idle time and close connections nobody used for `idle_seconds`.

        A connection is therefore closed at most 1.25 x `idle_seconds` after its last use.
        """
        while True:
            await self._sleep(self._idle_seconds / 4)
            await self._close_idle()

    async def _close_idle(self) -> None:
        now = self._clock.monotonic()
        for endpoint in list(self._endpoints.values()):
            conn = endpoint.conn
            if conn is None or endpoint.lock.locked():  # never close a connection that is carrying a query
                continue
            if conn.last_used + self._idle_seconds <= now:
                await self._close_endpoint(endpoint)
