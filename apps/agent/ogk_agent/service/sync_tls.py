"""Build the pinned TLS context shared by HTTPS and WebSocket clients.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import socket
import ssl

import httpx
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ogk_agent.service.config import AgentConfig, ConfigError


class PinMismatch(httpx.TransportError):
    """The verified peer does not have a configured public key.

    Owner: SV-Client · Task: T-014
    """


class _PinnedContext(ssl.SSLContext):
    pins: tuple[bytes, ...]

    def wrap_socket(
        self,
        sock: socket.socket,
        server_side: bool = False,
        do_handshake_on_connect: bool = True,
        suppress_ragged_eofs: bool = True,
        server_hostname: str | bytes | None = None,
        session: ssl.SSLSession | None = None,
    ) -> ssl.SSLSocket:
        # Prevent OpenSSL from doing an implicit handshake during the first socket write.
        if not do_handshake_on_connect:
            raise ValueError("tls_handshake_required")
        return super().wrap_socket(sock, server_side, True, suppress_ragged_eofs, server_hostname, session)


def _check_peer(context: ssl.SSLContext, certificate: bytes | None) -> None:
    if not isinstance(context, _PinnedContext) or not certificate:
        raise PinMismatch("tls_pin_mismatch")
    try:
        key = x509.load_der_x509_certificate(certificate).public_key()
        spki = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except (ValueError, UnsupportedAlgorithm):
        raise PinMismatch("tls_pin_mismatch") from None
    digest = hashlib.sha256(spki).digest()
    if not any(hmac.compare_digest(digest, pin) for pin in context.pins):
        raise PinMismatch("tls_pin_mismatch")


class _PinnedObject(ssl.SSLObject):
    def do_handshake(self) -> None:
        # The HTTP transport and asyncio both wait for this method before exposing the stream.
        super().do_handshake()
        _check_peer(self.context, self.getpeercert(binary_form=True))


class _PinnedSocket(ssl.SSLSocket):
    def do_handshake(self, block: bool = False) -> None:
        super().do_handshake(block)
        try:
            _check_peer(self.context, self.getpeercert(binary_form=True))
        except PinMismatch:
            self.close()
            raise


def make_tls_context(config: AgentConfig, *, ca_pem: bytes | None = None) -> ssl.SSLContext:
    """Check the leaf pin before the client can write HTTP or WebSocket data."""
    if config.ca_file is None or not config.spki_pins:
        raise ConfigError("config_bad_value")
    # A fresh context has no system roots and does not read SSL_CERT_FILE.
    context = _PinnedContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_pem is None:
        context.load_verify_locations(cafile=config.ca_file)
    else:
        # The SSL API needs ASCII text for PEM data. Escape non-ASCII bytes so
        # OpenSSL can skip the surrounding text and still read the certificates.
        context.load_verify_locations(cadata=ca_pem.decode("ascii", errors="backslashreplace"))
    context.pins = tuple(base64.b64decode(pin, validate=True) for pin in config.spki_pins)
    context.sslobject_class = _PinnedObject
    context.sslsocket_class = _PinnedSocket
    return context


def make_client(config: AgentConfig, agent_version: str, *, ca_pem: bytes | None = None) -> httpx.AsyncClient:
    """Create a direct HTTP client for the configured server API."""
    if config.server_url is None:
        raise ConfigError("config_bad_value")
    origin = httpx.URL(config.server_url)
    verify = make_tls_context(config, ca_pem=ca_pem) if origin.scheme == "https" else True
    return httpx.AsyncClient(
        base_url=origin.copy_with(path="/api/v1/", query=None, fragment=None),
        headers={"X-OGK-Agent": agent_version, "Accept-Encoding": "identity"},
        verify=verify,
        timeout=httpx.Timeout(connect=5, read=10, write=10, pool=5),
        limits=httpx.Limits(max_connections=2, max_keepalive_connections=1, keepalive_expiry=300),
        http2=ca_pem is None,  # Pairing needs just one request on a fresh connection.
        trust_env=False,
        follow_redirects=False,
    )
