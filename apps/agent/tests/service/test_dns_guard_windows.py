"""Owner: SV-Client — F2.3 on a real Windows network stack (T-005).

These checks need the real Windows socket behaviour on the real port 53, so they run only on Windows
(the `windows-latest` CI runner and the manual test machine). They are skipped everywhere else, and skipped
with a clear reason when something else already holds port 53 (Internet Connection Sharing, Hyper-V, Docker,
a VPN client): the production guard fails loudly in that case, see docs/specs/T-005.md section 8.
"""

import asyncio
import contextlib
import socket
import sys

import dns.asyncquery
import dns.message
import pytest
from dnslib import QTYPE, RR, A
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.clock import TrustedTime

pytestmark = [
    pytest.mark.windows,
    pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows network stack"),
]


async def _upstream(ctx):
    reply = ctx.req.reply()
    reply.add_answer(RR(ctx.qname, QTYPE.A, rdata=A("93.184.0.7"), ttl=60))
    return reply


def _make_guard(tmp_path, listen):
    clock = FakeClock()
    ctx = AgentContext(clock=clock, trusted_time=TrustedTime(clock), data_dir=tmp_path)
    return DnsGuard(EventBus(), ctx, upstream=_upstream, listen=listen)


def _port_53_is_free() -> bool:
    """True if nobody holds 127.0.0.1:53 on UDP or TCP right now."""
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        with socket.socket(socket.AF_INET, kind) as probe:
            try:
                probe.bind(("127.0.0.1", 53))
            except OSError:
                return False
    return True


@pytest.fixture
def port_53():
    if not _port_53_is_free():
        pytest.skip("port 53 on 127.0.0.1 is already in use on this machine (ICS, Hyper-V, Docker or a VPN client)")


async def test_f2_3_guard_serves_on_real_port_53_and_rebinds_at_once(tmp_path, port_53):
    """Start on 127.0.0.1:53 (and [::1]:53 if IPv6 is on), answer over UDP and TCP, stop, rebind immediately."""
    guard = _make_guard(tmp_path, (("127.0.0.1", 53), ("::1", 53)))
    await guard.start()
    try:
        health = await guard.health()
        assert health.ok, health
        query = dns.message.make_query("www.example.test", "A")
        udp = await dns.asyncquery.udp(query, "127.0.0.1", port=53, timeout=2)
        tcp = await dns.asyncquery.tcp(query, "127.0.0.1", port=53, timeout=2)
        assert udp.answer[0][0].address == tcp.answer[0][0].address == "93.184.0.7"
    finally:
        await guard.stop()
    # Windows can keep a socket in a half-closed state; an EXCLUSIVE bind right after stop() proves it is gone.
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        with socket.socket(socket.AF_INET, kind) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)  # type: ignore[attr-defined]
            sock.bind(("127.0.0.1", 53))


async def test_f2_3_stop_returns_with_an_idle_tcp_client_on_port_53(tmp_path, port_53):
    """An idle TCP client must not keep stop() waiting (asyncio's Server.wait_closed() would)."""
    guard = _make_guard(tmp_path, (("127.0.0.1", 53),))
    await guard.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", 53)  # connected, sends nothing
    try:
        await asyncio.wait_for(guard.stop(), 5)
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    assert reader is not None


async def test_f2_3_start_fails_clearly_when_port_53_is_taken(tmp_path, port_53):
    """If another process holds TCP :53, start() raises OSError and leaves UDP :53 free (no half start)."""
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 53))
    blocker.listen()
    guard = _make_guard(tmp_path, (("127.0.0.1", 53),))
    try:
        with pytest.raises(OSError):
            await guard.start()
    finally:
        blocker.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 53))  # UDP :53 was released by the rollback
