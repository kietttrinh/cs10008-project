"""Lab resolver: DNS-over-TLS (TCP) and plain UDP DNS for a small made-up zone, and the pin to give the agent.

Most home routers cannot speak DNS-over-TLS, so the Wireshark / VM lab needs a resolver that can. This tool is
a DEVELOPER tool, not part of the installer. It answers only the names in a zone file and nothing else:
- it has no upstream resolver and makes no outgoing network connection, so no third-party resolver is hard-coded;
- the zone loader refuses any name that is not under `.test`, `.example` or `.invalid` (reserved names that can
  never be real sites), so test data cannot contain a real domain;
- a question for any other name is answered REFUSED and its name is never printed, so a lab machine that
  receives stray traffic cannot collect real browsing history in its log;
- the zone loader also rejects a name whose answers would not fit one 512-byte UDP reply: the lab has no TCP/53
  listener, so a client that got a truncated reply could never complete the query;
- it refuses to listen on a wildcard address (`0.0.0.0` / `::`) unless `--allow-wildcard` is given.

What it prints (the lab reads these lines). Nothing is printed until every listener has bound successfully,
so automation never sees a pin for a lab that failed to start:
    PIN <64 hex>            the value a parent puts in `dot_pin_sha256` (SHA-256 of the certificate's public key);
                            printed only when the DoT listener is on
    DOT listening <ip>:<port>
    UDP listening <ip>:<port>
    QUERY <dot|udp> <name> <type>      one line per question; <name> is shown only for a name from the zone file,
                                       any other question is logged as `<unmatched>` with no name at all

Zone file: one record per line, `name address` (an IPv4 address makes an A record, an IPv6 address an AAAA record;
`name A address` and `name AAAA address` are accepted too). `#` starts a comment, blank lines are ignored.

Example (on the lab machine; run as Administrator / root for ports 853 and 53):
    uv run python apps/agent/devkit/dot_test_server.py --listen 192.0.2.53 --zone-file lab_zone.txt

Owner: SV-Client · Task: T-064
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import ipaddress
import re
import ssl
import struct
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from cryptography.x509.oid import NameOID
from dnslib import AAAA, CLASS, EDNS0, QTYPE, RCODE, RR, A, DNSHeader, DNSQuestion, DNSRecord

# Names under these suffixes can never belong to a real site (RFC 2606 / RFC 6761).
_ALLOWED_SUFFIXES = (".test", ".example", ".invalid")
_RESERVED_LABELS = frozenset(suffix[1:].encode("ascii") for suffix in _ALLOWED_SUFFIXES)  # b"test", ...
_LABEL_RE = re.compile(r"[a-z0-9_-]{1,63}")
_MAX_NAME = 253
_MAX_RECORDS_PER_NAME = 20  # keeps every reply small enough for one UDP datagram in the common case
# This server answers at most 512 bytes over UDP and says so in its OPT record. EDNS only ADVERTISES a size
# (each side tells the other what it can receive); nothing is negotiated, and the client's size is ignored.
_UDP_SIZE = 512
_DOT_MAX_REPLY = 65535  # a DoT frame has a 2-byte length prefix
_TTL = 30  # seconds: short, so a lab change shows up quickly
_HEADER_SIZE = 12  # a DNS message is never shorter than its fixed header
_DOT_IDLE_SECONDS = 30.0  # a silent client is dropped so connections cannot pile up
_HANDSHAKE_TIMEOUT = 5.0
_CERT_DAYS = 30
_CERT_BACKDATE = timedelta(days=1)  # start the validity a day early so a client with a slow clock still accepts it


class LabError(Exception):
    """A problem the operator can fix (bad file, bad option). The message is printed without a stack trace."""


class ZoneError(LabError):
    """The zone file is unusable; the message names the line."""


# ---------------------------------------------------------------------------------------------- the zone


@dataclass(frozen=True)
class Zone:
    """name -> addresses. Names are lower case without the final dot."""

    records: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def lookup(self, name: str, qtype: int) -> list[str] | None:
        """Addresses of the asked type, `[]` when the name exists but has none (NODATA), None when unknown.

        A name that only exists as the parent of a zone name (an "empty non-terminal", such as `branch.test`
        when the zone has `leaf.branch.test`) exists too: asking for it is NODATA, not NXDOMAIN.
        """
        addresses = self.records.get(name)
        if addresses is None:
            return [] if any(other.endswith("." + name) for other in self.records) else None
        version = {QTYPE.A: 4, QTYPE.AAAA: 6}.get(qtype)
        return [a for a in addresses if ipaddress.ip_address(a).version == version]


def _normalize(name: str) -> str:
    return name.rstrip(".").lower()


def _check_name(name: str, lineno: int) -> str:
    """Return the normalized name or refuse it. Real domains must never end up in lab data."""
    clean = _normalize(name)
    # The messages are fixed texts, never the name itself: a real domain pasted by mistake must not be echoed.
    if not any(clean.endswith(s) and len(clean) > len(s) for s in _ALLOWED_SUFFIXES):
        allowed = ", ".join(_ALLOWED_SUFFIXES[:-1]) + " or " + _ALLOWED_SUFFIXES[-1]
        raise ZoneError(f"zone file line {lineno}: name is not under {allowed}")
    if len(clean) > _MAX_NAME or not all(_LABEL_RE.fullmatch(label) for label in clean.split(".")):
        raise ZoneError(f"zone file line {lineno}: name has an invalid label or is too long")
    return clean


def _parse_address(text: str, wanted_type: str | None, lineno: int) -> str:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise ZoneError(f"zone file line {lineno}: the address is not an IPv4 or IPv6 address") from None
    if wanted_type is not None and (wanted_type == "A") != (address.version == 4):
        raise ZoneError(f"zone file line {lineno}: record type {wanted_type} does not match the address family")
    return str(address)


def _parse_line(line: str, lineno: int) -> tuple[str, str] | None:
    """One zone line -> (name, address), or None for a blank / comment-only line."""
    tokens = line.split("#", 1)[0].split()
    if not tokens:
        return None
    if len(tokens) == 2:
        name, wanted, text = tokens[0], None, tokens[1]
    elif len(tokens) == 3 and tokens[1].upper() in ("A", "AAAA"):
        name, wanted, text = tokens[0], tokens[1].upper(), tokens[2]
    else:
        raise ZoneError(f"zone file line {lineno}: expected `name address`, got {len(tokens)} fields")
    return _check_name(name, lineno), _parse_address(text, wanted, lineno)


def load_zone(path: Path) -> Zone:
    """Read the zone file. Any problem raises ZoneError naming the line (no stack trace is needed)."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise ZoneError(f"cannot read zone file {path}: {type(err).__name__}") from None
    records: dict[str, list[str]] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        parsed = _parse_line(line, lineno)
        if parsed is None:
            continue
        addresses = records.setdefault(parsed[0], [])
        addresses.append(parsed[1])
        if len(addresses) > _MAX_RECORDS_PER_NAME:
            raise ZoneError(
                f"zone file line {lineno}: more than {_MAX_RECORDS_PER_NAME} records for one name, "
                "which would not fit a small DNS reply"
            )
        if not _answers_fit_udp(parsed[0], addresses):
            raise ZoneError(
                f"zone file line {lineno}: the answers for this name do not fit in a {_UDP_SIZE}-byte UDP reply"
            )
    if not records:
        raise ZoneError(f"zone file {path} has no records")
    return Zone({name: tuple(addresses) for name, addresses in records.items()})


# ---------------------------------------------------------------------------------------------- answering


def _wire_labels(question: DNSQuestion) -> tuple[bytes, ...]:
    """The question name as its wire labels, lower-cased. A label may itself contain a dot byte."""
    return tuple(label.lower() for label in question.qname.label)


def _zone_key(labels: tuple[bytes, ...]) -> str | None:
    """The zone-file spelling of the name, or None when a label contains a dot (no zone name can match it)."""
    if any(b"." in label for label in labels):
        return None
    return b".".join(labels).decode("latin-1")


def _fit_reply(reply: DNSRecord, udp: bool) -> DNSRecord:
    """Safety net: UDP gets TC and no answers when the reply exceeds 512 bytes, DoT gets SERVFAIL above 65535.

    The zone loader already rejects zones that need this. TC would normally make the client retry over TCP,
    but the lab has no TCP/53 listener, which is exactly why such zones are rejected up front.
    """
    size = len(reply.pack())
    if udp and size > _UDP_SIZE:
        reply.rr = []
        reply.header.tc = 1
    elif not udp and size > _DOT_MAX_REPLY:
        reply.rr = []
        reply.header.rcode = RCODE.SERVFAIL
    return reply


def _answers_fit_udp(name: str, addresses: Sequence[str]) -> bool:
    """Would the real reply for this name, for either address type, fit one 512-byte datagram?

    The check builds the actual reply (as if the client had sent an OPT record, which makes the reply a little
    bigger) instead of estimating, so a long name, which is repeated in the question, is counted correctly.
    """
    zone = Zone({name: tuple(addresses)})
    for qtype in ("A", "AAAA"):
        query = DNSRecord.question(name, qtype)
        query.add_ar(EDNS0(udp_len=_UDP_SIZE))
        if len(build_answer(zone, query).pack()) > _UDP_SIZE:  # udp=False: nothing is cut, so the true size shows
            return False
    return True


def _lookup_reply(zone: Zone, request: DNSRecord) -> DNSRecord:
    """The reply without EDNS and size handling: REFUSED, NXDOMAIN, NODATA or the addresses."""
    reply = request.reply()
    reply.header.aa, reply.header.ra = 0, 0  # set explicitly: this server never recurses (RA=0)
    labels = _wire_labels(request.q)
    if request.q.qclass != CLASS.IN or not labels or labels[-1] not in _RESERVED_LABELS:
        reply.header.rcode = RCODE.REFUSED  # not our class or zone: not authoritative (AA=0)
        return reply
    reply.header.aa = 1  # the reserved names are ours: answers, NODATA and NXDOMAIN are authoritative
    key = _zone_key(labels)
    addresses = None if key is None else zone.lookup(key, request.q.qtype)
    if addresses is None:
        reply.header.rcode = RCODE.NXDOMAIN
        return reply
    for address in addresses:
        rdata = AAAA(address) if request.q.qtype == QTYPE.AAAA else A(address)
        reply.add_answer(RR(request.q.qname, request.q.qtype, ttl=_TTL, rdata=rdata))
    return reply


def build_answer(zone: Zone, request: DNSRecord, *, udp: bool = False) -> DNSRecord:
    """The reply for one parsed query: REFUSED outside the reserved suffixes, else NXDOMAIN, NODATA or addresses.

    Only class IN names under `.test`, `.example` or `.invalid` are answered, compared label by label on the wire
    labels. EDNS is minimal: if the request carries an OPT record, the reply carries one too, advertising the
    512-byte size this server answers with, no options and no DO bit. The client's own size and options
    (for example padding) are ignored. AA is 1 only for reserved names, RA is always 0.
    """
    if len(request.questions) != 1:
        reply = DNSRecord(DNSHeader(id=request.header.id, qr=1, rcode=RCODE.FORMERR))
    else:
        reply = _lookup_reply(zone, request)
    if any(extra.rtype == QTYPE.OPT for extra in request.ar):
        reply.add_ar(EDNS0(udp_len=_UDP_SIZE))  # answer EDNS with EDNS (RFC 6891), counted in the size check
    return _fit_reply(reply, udp)


def _answer_bytes(zone: Zone, transport: str, data: bytes) -> bytes | None:
    """Parse one query, print its QUERY line and return the reply bytes (None if it is not a DNS query)."""
    if len(data) < _HEADER_SIZE:
        return None
    try:
        request = DNSRecord.parse(data)
        if request.header.qr != 0:
            return None  # a reply, not a question: never answer a reply (avoids reflection loops)
        reply = build_answer(zone, request, udp=transport == "udp")
        packed: bytes = reply.pack()
    except Exception:  # garbage on the wire: the parser can raise many kinds of errors
        return None
    if len(request.questions) == 1:
        _log_query(zone, transport, request)
    return packed


def _log_query(zone: Zone, transport: str, request: DNSRecord) -> None:
    """Print one QUERY line. Only a name the operator wrote in the zone file is shown; any other name is not."""
    key = _zone_key(_wire_labels(request.q))
    shown = key if key is not None and key in zone.records else "<unmatched>"
    qtype = QTYPE.get(request.q.qtype, str(request.q.qtype))
    print(f"QUERY {transport} {shown} {qtype}", flush=True)


# ---------------------------------------------------------------------------------------------- TLS identity


def generate_certificate(host: str) -> tuple[bytes, bytes]:
    """A fresh self-signed certificate (EC P-256, valid 30 days) for the IP `host`: (certificate PEM, key PEM)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise LabError(f"--listen must be an IP address, got {host!r}") from None
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ogk-lab-dot-server")])
    now = datetime.now(UTC)  # certificate validity only: this tool never counts time for a decision
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _CERT_BACKDATE)
        .not_valid_after(now + timedelta(days=_CERT_DAYS))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    return cert.public_bytes(Encoding.PEM), key_pem


def make_server_context(cert_pem: bytes, key_pem: bytes) -> ssl.SSLContext:
    """TLS server context from PEM bytes: TLS 1.2 or newer (the old protocol versions are broken)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # ssl can only load a key from a file, so write the bytes to a private temporary folder and delete them at once.
    with tempfile.TemporaryDirectory() as tmp:
        cert_path, key_path = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(key_pem)
        try:
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        except (OSError, ssl.SSLError) as err:
            raise LabError(f"cannot load the certificate and key: {type(err).__name__}") from None
    return ctx


def pin_of_certificate_pem(cert_pem: bytes) -> str:
    """SHA-256 of the leaf certificate's SubjectPublicKeyInfo as 64 lower-case hex: the agent's `dot_pin_sha256`.

    Hashing the KEY (not the whole certificate) means a renewed certificate with the same key keeps its pin.
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)  # the first certificate in a PEM file is the leaf
    except ValueError:
        raise LabError("the certificate file is not a PEM certificate") from None
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()


def _read_pem(path: Path, what: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as err:
        raise LabError(f"cannot read the {what} file: {type(err).__name__}") from None


def _tls_identity(host: str, cert_file: Path | None, key_file: Path | None) -> tuple[ssl.SSLContext, str]:
    """The server context and its pin, both made from ONE read of the PEM files (or from a certificate made now).

    Reading each file once means the printed pin always belongs to the certificate that is served, even if
    somebody replaces the files while the lab starts.
    """
    if cert_file is not None and key_file is not None:
        cert_pem, key_pem = _read_pem(cert_file, "certificate"), _read_pem(key_file, "key")
    else:
        cert_pem, key_pem = generate_certificate(host)
    return make_server_context(cert_pem, key_pem), pin_of_certificate_pem(cert_pem)


# ---------------------------------------------------------------------------------------------- listeners


class _UdpProtocol(asyncio.DatagramProtocol):
    """Plain DNS over UDP: one datagram in, one datagram out."""

    def __init__(self, zone: Zone) -> None:
        self._zone = zone
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        reply = _answer_bytes(self._zone, "udp", data)
        if reply is not None and self._transport is not None:
            self._transport.sendto(reply, addr)


class _DotHandler:
    """DoT connections: RFC 7766 framing (2-byte length, then the message), many queries per connection."""

    def __init__(self, zone: Zone, idle_seconds: float = _DOT_IDLE_SECONDS) -> None:
        self._zone = zone
        self._idle = idle_seconds
        self.writers: set[asyncio.StreamWriter] = set()  # kept so shutdown can close connections that are open

    async def __call__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.writers.add(writer)
        try:
            while await self._serve_one(reader, writer):
                pass
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError, ssl.SSLError, OSError):
            pass  # the client left, reset or went silent: nothing to report
        finally:
            self.writers.discard(writer)
            writer.transport.abort()

    async def _serve_one(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
        """Read one framed query and answer it. False means: close this connection.

        The WHOLE exchange (read, write, drain) shares one time limit: a client that sends a query and then
        stops reading would otherwise keep this connection, and its memory, open for ever.
        """
        async with asyncio.timeout(self._idle):
            (length,) = struct.unpack("!H", await reader.readexactly(2))
            if length < _HEADER_SIZE:
                return False
            reply = _answer_bytes(self._zone, "dot", await reader.readexactly(length))
            if reply is None:
                return False
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
        return True


@dataclass
class RunningServers:
    """What `serve` started. A listener that was switched off has port None (and no DoT means no pin)."""

    pin_hex: str | None = None  # None when the DoT listener is off: there is no certificate to pin
    dot_port: int | None = None
    udp_port: int | None = None
    _dot_server: asyncio.Server | None = None
    _dot_handler: _DotHandler | None = None
    _udp_transport: asyncio.DatagramTransport | None = None

    async def aclose(self) -> None:
        """Stop listening and drop every open connection. Safe to call twice."""
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
        server, self._dot_server = self._dot_server, None
        if server is not None and self._dot_handler is not None:
            server.close()
            for writer in list(self._dot_handler.writers):
                writer.transport.abort()  # wait_closed() would otherwise wait for idle clients forever
            with contextlib.suppress(Exception):
                await server.wait_closed()


def _endpoint(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


async def serve(
    zone: Zone,
    host: str,
    dot_port: int,
    udp_port: int,
    *,
    enable_dot: bool = True,
    enable_udp: bool = True,
    cert_file: Path | None = None,
    key_file: Path | None = None,
    dot_idle_seconds: float = _DOT_IDLE_SECONDS,
) -> RunningServers:
    """Start the listeners, then print the PIN and listening lines. Port 0 means "pick a free port".

    Nothing is printed until every listener has bound: automation that reads the PIN line can trust it.
    """
    running = RunningServers()
    try:
        if enable_dot:
            ctx, running.pin_hex = _tls_identity(host, cert_file, key_file)
            await _start_dot(running, zone, host, dot_port, ctx, dot_idle_seconds)
        if enable_udp:
            await _start_udp(running, zone, host, udp_port)
    except BaseException:
        await running.aclose()  # do not leave the first listener open if the second one failed to bind
        raise
    _print_banner(running, host)
    return running


def _print_banner(running: RunningServers, host: str) -> None:
    if running.pin_hex is not None:
        print(f"PIN {running.pin_hex}", flush=True)
    if running.dot_port is not None:
        print(f"DOT listening {_endpoint(host, running.dot_port)}", flush=True)
    if running.udp_port is not None:
        print(f"UDP listening {_endpoint(host, running.udp_port)}", flush=True)


async def _start_dot(
    running: RunningServers, zone: Zone, host: str, port: int, ctx: ssl.SSLContext, idle_seconds: float
) -> None:
    handler = _DotHandler(zone, idle_seconds)
    server = await asyncio.start_server(handler, host, port, ssl=ctx, ssl_handshake_timeout=_HANDSHAKE_TIMEOUT)
    running._dot_server, running._dot_handler = server, handler
    running.dot_port = int(server.sockets[0].getsockname()[1])


async def _start_udp(running: RunningServers, zone: Zone, host: str, port: int) -> None:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: _UdpProtocol(zone), local_addr=(host, port))
    running._udp_transport = transport
    running.udp_port = int(transport.get_extra_info("sockname")[1])


# ---------------------------------------------------------------------------------------------- command line


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lab resolver: DNS-over-TLS and UDP DNS for a made-up zone.")
    parser.add_argument("--listen", required=True, metavar="IP", help="address to listen on")
    parser.add_argument("--dot-port", type=int, default=853, help="TCP port for DNS-over-TLS (default 853)")
    parser.add_argument("--udp-port", type=int, default=53, help="UDP port for plain DNS (default 53)")
    parser.add_argument("--zone-file", required=True, type=Path, help="lines of `name address`")
    parser.add_argument(
        "--allow-wildcard",
        action="store_true",
        help="allow --listen 0.0.0.0 or :: (answers on EVERY interface; off by default)",
    )
    parser.add_argument("--no-dot", action="store_true", help="UDP only (simulates a stopped TLS listener)")
    parser.add_argument("--no-udp", action="store_true", help="DoT only")
    parser.add_argument("--cert-file", type=Path, help="PEM certificate (default: make a self-signed one)")
    parser.add_argument("--key-file", type=Path, help="PEM private key for --cert-file")
    return parser


def _check_listen_address(listen: str, allow_wildcard: bool) -> None:
    """Refuse a wildcard address unless asked: a lab resolver must not become an open resolver by accident."""
    try:
        address = ipaddress.ip_address(listen)
    except ValueError:
        raise LabError(f"--listen must be an IP address, got {listen!r}") from None
    if address.is_unspecified and not allow_wildcard:
        raise LabError(
            f"--listen {listen} would answer on every network interface; "
            "give one specific address, or add --allow-wildcard if that is really what you want"
        )


def _check_options(args: argparse.Namespace) -> None:
    _check_listen_address(args.listen, args.allow_wildcard)
    if args.no_dot and args.no_udp:
        raise LabError("--no-dot and --no-udp together leave nothing to serve")
    if (args.cert_file is None) != (args.key_file is None):
        raise LabError("--cert-file and --key-file must be given together")


async def _run(args: argparse.Namespace, zone: Zone) -> None:
    running = await serve(
        zone,
        args.listen,
        args.dot_port,
        args.udp_port,
        enable_dot=not args.no_dot,
        enable_udp=not args.no_udp,
        cert_file=args.cert_file,
        key_file=args.key_file,
    )
    try:
        await asyncio.Event().wait()  # run until Ctrl+C
    finally:
        await running.aclose()


def main(argv: Sequence[str] | None = None) -> int:
    """Run the server until Ctrl+C. Returns 0 on a normal stop, 2 when the operator must fix something."""
    args = _build_parser().parse_args(argv)
    try:
        _check_options(args)
        zone = load_zone(args.zone_file)
        asyncio.run(_run(args, zone))
    except KeyboardInterrupt:
        print("stopped", flush=True)
    except (LabError, OSError) as err:  # for example a port already in use, or no permission for port 853
        print(f"dot_test_server: error: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
