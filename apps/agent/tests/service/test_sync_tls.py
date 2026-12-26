"""Exercise pinning on the request connection. Owner: SV-Client · Task: T-014."""

from __future__ import annotations

import asyncio
import errno
import socket
import ssl
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from anyio.abc import SocketStream
from devkit.make_dev_ca import DevCaBundle, generate_dev_ca
from httpcore._backends.anyio import AnyIOBackend, AnyIOStream
from ogk_agent.service.config import AgentConfig
from ogk_agent.service.sync_tls import PinMismatch, make_client, make_tls_context


@asynccontextmanager
async def tls_peer(
    bundle: DevCaBundle, monkeypatch: pytest.MonkeyPatch, *, loopback: bool, prefer_http2: bool = False
) -> AsyncIterator[tuple[int, asyncio.Future[bytes]]]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # In TLS 1.2 the server completes its handshake before the client checks the pin.
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(bundle.server_pem, bundle.server_key)
    if prefer_http2:
        context.set_alpn_protocols(["h2", "http/1.1"])
    received = asyncio.get_running_loop().create_future()

    async def receive(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await reader.read(4096)
            if not received.done():
                received.set_result(data)
            if data:
                writer.write(b"HTTP/1.1 302 Found\r\nLocation: /redirected\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    if loopback:
        try:
            server = await asyncio.start_server(receive, "127.0.0.1", 0, ssl=context)
        except PermissionError as error:
            if error.errno not in {errno.EPERM, errno.EACCES}:
                raise
            pytest.skip("environment prohibits binding a loopback socket")
        async with server:
            yield server.sockets[0].getsockname()[1], received
    else:
        async with socket_pair(context, receive, monkeypatch):
            yield 443, received


@asynccontextmanager
async def socket_pair(
    context: ssl.SSLContext,
    receive: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Coroutine[Any, Any, None]],
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[None]:
    # Replace TCP dialing only so sandboxed runs still exercise the real HTTPX TLS transport.
    local, peer = socket.socketpair()
    loop = asyncio.get_running_loop()
    protocol = asyncio.StreamReaderProtocol(asyncio.StreamReader(), client_connected_cb=receive)
    accepted = asyncio.create_task(loop.connect_accepted_socket(lambda: protocol, peer, ssl=context))

    async def connect_tcp(self: AnyIOBackend, host: str, port: int, **options: object) -> AnyIOStream:
        assert (host, port) == ("127.0.0.1", 443)
        return AnyIOStream(await SocketStream.from_socket(local))

    create_connection = loop.create_connection

    async def connect_websocket(
        factory: Callable[[], asyncio.BaseProtocol], host: str | None = None, port: int | None = None, **options: Any
    ) -> tuple[asyncio.BaseTransport, asyncio.BaseProtocol]:
        if host is None:
            return await create_connection(factory, **options)
        assert (host, port) == ("127.0.0.1", 443)
        return await create_connection(factory, sock=local, **options)

    monkeypatch.setattr(AnyIOBackend, "connect_tcp", connect_tcp)
    monkeypatch.setattr(loop, "create_connection", connect_websocket)
    try:
        yield
    finally:
        local.close()
        try:
            transport, _ = await asyncio.wait_for(accepted, 5)
        except (OSError, TimeoutError):
            pass  # The CA test deliberately aborts the handshake.
        else:
            transport.close()
        peer.close()


@pytest.mark.parametrize("loopback", [True, False], ids=["loopback", "socketpair"])
async def test_f5_spki_mismatch_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, loopback: bool) -> None:
    bundle = generate_dev_ca(tmp_path / "ca")
    other_pin = generate_dev_ca(tmp_path / "other").pin
    async with tls_peer(bundle, monkeypatch, loopback=loopback) as (port, received):
        cfg = AgentConfig(server_url=f"https://127.0.0.1:{port}", ca_file=str(bundle.ca_pem), spki_pins=[other_pin])
        async with make_client(cfg, "1.0") as client:
            with pytest.raises(PinMismatch):
                await client.post("heartbeat", content=b"private", headers={"Authorization": "Bearer private"})
        # EOF from the same completed handshake proves that no HTTP headers or body arrived.
        assert await asyncio.wait_for(received, 5) == b""


async def test_f5_matching_spki_sends_directly_without_following_redirect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = generate_dev_ca(tmp_path / "ca")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    async with tls_peer(bundle, monkeypatch, loopback=False) as (port, received):
        cfg = AgentConfig(server_url=f"https://127.0.0.1:{port}", ca_file=str(bundle.ca_pem), spki_pins=[bundle.pin])
        context = make_tls_context(cfg)
        assert context.check_hostname
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.minimum_version == ssl.TLSVersion.TLSv1_2
        assert context.cert_store_stats()["x509_ca"] == 1
        async with make_client(cfg, "1.0") as client:
            assert (await client.post("heartbeat", content=b"body")).status_code == 302
        assert (await asyncio.wait_for(received, 5)).startswith(b"POST /api/v1/heartbeat HTTP/1.1\r\n")


async def test_f5_matching_spki_cannot_replace_ca_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = generate_dev_ca(tmp_path / "ca")
    untrusted = generate_dev_ca(tmp_path / "untrusted")
    async with tls_peer(bundle, monkeypatch, loopback=False) as (port, received):
        cfg = AgentConfig(server_url=f"https://127.0.0.1:{port}", ca_file=str(untrusted.ca_pem), spki_pins=[bundle.pin])
        async with make_client(cfg, "1.0") as client:
            with pytest.raises(httpx.ConnectError):
                await client.post("heartbeat")
        assert not received.done()


def test_f5_blocking_tls_cannot_defer_the_pin_check(tmp_path: Path) -> None:
    bundle = generate_dev_ca(tmp_path / "ca")
    cfg = AgentConfig(server_url="https://127.0.0.1", ca_file=str(bundle.ca_pem), spki_pins=[bundle.pin])
    context = make_tls_context(cfg)
    local, peer = socket.socketpair()
    with local, peer, pytest.raises(ValueError, match="tls_handshake_required"):
        context.wrap_socket(local, server_hostname="localhost", do_handshake_on_connect=False)


@pytest.mark.parametrize("loopback", [True, False], ids=["loopback", "socketpair"])
async def test_wrong_websocket_pin_sends_no_application_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, loopback: bool
) -> None:
    from ogk_agent.modules.command_channel import websocket_connect
    from ogk_agent.service.connected_wiring import command_url, make_transport

    bundle = generate_dev_ca(tmp_path / "server")
    wrong = generate_dev_ca(tmp_path / "wrong")
    async with tls_peer(bundle, monkeypatch, loopback=loopback) as (port, received):
        config = AgentConfig(server_url=f"https://127.0.0.1:{port}", ca_file=str(bundle.ca_pem), spki_pins=[wrong.pin])
        client, context = make_transport(config, "1.0")
        async with client:
            with pytest.raises(PinMismatch, match="tls_pin_mismatch"):
                async with websocket_connect(
                    command_url(config), ssl_context=context, headers={"Authorization": "Bearer test"}
                ):
                    pytest.fail("a mismatched leaf pin allowed the WebSocket to open")
        assert await asyncio.wait_for(received, 5) == b""


async def test_plain_websocket_requires_explicit_loopback_development() -> None:
    from ogk_agent.service.config import ConfigError
    from ogk_agent.service.connected_wiring import command_url

    assert command_url(AgentConfig(server_url="http://[::1]:8443", allow_insecure_dev=True)) == (
        "ws://[::1]:8443/api/v1/ws/agent"
    )
    with pytest.raises(ConfigError):
        command_url(AgentConfig(server_url="http://127.0.0.1"))
    with pytest.raises(ConfigError):
        command_url(AgentConfig(server_url="http://example.test", allow_insecure_dev=True))


async def test_http_client_may_use_http2_while_the_websocket_context_stays_http11(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ogk_agent.service.connected_wiring import make_transport

    bundle = generate_dev_ca(tmp_path / "server")
    async with tls_peer(bundle, monkeypatch, loopback=True, prefer_http2=True) as (port, received):
        config = AgentConfig(server_url=f"https://127.0.0.1:{port}", ca_file=str(bundle.ca_pem), spki_pins=[bundle.pin])
        client, context = make_transport(config, "1.0")
        assert context is not None
        async with client:
            task = asyncio.create_task(client.post("heartbeat"))
            try:
                # The HTTP client multiplexes over HTTP/2 when the server offers it.
                assert (await asyncio.wait_for(received, 5)).startswith(b"PRI * HTTP/2.0")
            finally:
                await asyncio.gather(task, return_exceptions=True)
        # The WebSocket context asks for HTTP/1.1 only, because an upgrade does not exist in HTTP/2.
        _reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context, server_hostname="127.0.0.1")
        try:
            assert writer.get_extra_info("ssl_object").selected_alpn_protocol() == "http/1.1"
        finally:
            writer.close()


def test_in_memory_ca_accepts_non_ascii_text_before_the_certificate(tmp_path: Path) -> None:
    """A certificate loads the same way from the saved file and from its bytes."""
    bundle = generate_dev_ca(tmp_path / "server")
    ca_pem = "Chứng chỉ máy chủ\n".encode() + bundle.ca_pem.read_bytes()
    bundle.ca_pem.write_bytes(ca_pem)
    config = AgentConfig(server_url="https://127.0.0.1", ca_file=str(bundle.ca_pem), spki_pins=[bundle.pin])
    saved = make_tls_context(config).get_ca_certs(binary_form=True)
    assert saved and make_tls_context(config, ca_pem=ca_pem).get_ca_certs(binary_form=True) == saved


@pytest.mark.parametrize("wrong_ca", [False, True], ids=["pin", "ca"])
async def test_f4_5_wrong_pin_sends_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wrong_ca: bool) -> None:
    """Check TLS on the actual enrollment connection before any HTTP is sent."""
    from ogk_agent.setup.connection import validate_connection_folder
    from ogk_agent.setup.enroll import EnrollmentError, enroll

    bundle = generate_dev_ca(tmp_path / "server")
    wrong = generate_dev_ca(tmp_path / "wrong")
    trust = wrong if wrong_ca else bundle
    pin = bundle.pin if wrong_ca else wrong.pin
    async with tls_peer(bundle, monkeypatch, loopback=False) as (port, received):
        (trust.ca_pem.parent / "config.toml").write_text(
            f'server_url = "https://127.0.0.1:{port}"\nca_file = "ca.pem"\nspki_pins = ["{pin}"]\n',
            encoding="utf-8",
        )
        connection = validate_connection_folder(trust.ca_pem.parent)
        with pytest.raises(EnrollmentError, match=r"^untrusted$"):
            await enroll(connection, "K7QM-2XPA", "a" * 64, bundle.pin)
        if wrong_ca:
            assert not received.done()
        else:
            assert await asyncio.wait_for(received, 5) == b""
