"""Test DNS usage from a built reply to the outbox. Owner: SV-Client · Task: T-103."""

from __future__ import annotations

import ast
import asyncio
import re
import socket
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from unittest.mock import Mock
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dnslib import CLASS, OPCODE, RCODE, DNSLabel, DNSRecord
from ogk_agent.modules.command_registry import Command, CommandRegistry
from ogk_agent.modules.dns_guard import pipeline as dns_pipeline
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Ctx, DnsServer, Pipeline
from ogk_agent.modules.domain_query_usage import DomainQueryUsage
from ogk_agent.modules.event_recorder import EventRecorder
from ogk_agent.modules.reporting_gate import ReportingGate
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service import connected_wiring
from ogk_agent.service.bus_messages import (
    PolicyActivated,
    PowerEvent,
    SessionChanged,
    TrayConnected,
    TrayLost,
    UserInput,
)
from ogk_agent.service.config import AgentConfig
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.resources import find_public_suffixes
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.state_store import StateStore
from ogk_core.domain.domain_matcher import SuffixTrie
from ogk_core.domain.events import UsageEvent
from ogk_core.domain.policy import DomainRule, Policy, Verdict, safe_default_policy
from ogk_core.domain.registrable import registrable_domain
from ogk_core.domain.usage_buckets import BucketContext, ClosedBucket
from structlog.testing import capture_logs

from apps.agent.tests.modules.test_policy_engine import EngineSetup

_CHILD = UUID(int=1)
_DEVICE = UUID(int=2)
_POLICY = UUID(int=3)
_START = datetime(2026, 12, 1, 9, tzinfo=UTC)
_SITE = "news.example"
_SNAPSHOT = "public_suffix_snapshot.dat"
_CANARY = "use-application-dns.net"  # The protocol specifies this exact name.


async def test_reporting_gate_needs_an_unlocked_session_tray_and_recent_input(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    gate = ReportingGate(setup.bus, setup.clock.monotonic)
    assert not gate.open()
    await setup.bus.publish(UserInput(0))
    assert not gate.open()
    await setup.bus.publish(TrayConnected(1))
    # Input from before this tray attached cannot show that its session is active.
    assert not gate.open()
    await setup.bus.publish(UserInput(290))
    assert gate.open()
    setup.clock.advance(10)
    assert gate.open()
    setup.clock.advance(1)
    assert not gate.open()
    await setup.bus.publish(UserInput(0))
    await setup.bus.publish(SessionChanged("lock", 1))
    await setup.bus.publish(UserInput(0))
    assert not gate.open()
    await setup.bus.publish(SessionChanged("unlock", 1))
    assert not gate.open()
    await setup.bus.publish(UserInput(0))
    assert gate.open()
    await setup.bus.publish(TrayLost())
    assert not gate.open()


@pytest.mark.parametrize(("departure", "arrival"), [("logoff", "logon"), ("console_disconnect", "console_connect")])
async def test_reporting_gate_requires_input_after_a_session_returns(
    tmp_path: Path,
    departure: Literal["logoff", "console_disconnect"],
    arrival: Literal["logon", "console_connect"],
) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    gate = ReportingGate(setup.bus, setup.clock.monotonic)
    await setup.bus.publish(TrayConnected(1))
    await setup.bus.publish(UserInput(0))
    await setup.bus.publish(SessionChanged(departure, 1))
    assert not gate.open()
    await setup.bus.publish(SessionChanged(arrival, 1))
    await setup.bus.publish(TrayConnected(1))
    await setup.bus.publish(UserInput(0))
    if arrival == "console_connect":
        assert not gate.open()
        await setup.bus.publish(SessionChanged("unlock", 1))
        await setup.bus.publish(UserInput(0))
    assert gate.open()


async def test_reporting_gate_requires_input_from_the_replacement_tray(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    gate = ReportingGate(setup.bus, setup.clock.monotonic)
    await setup.bus.publish(TrayConnected(1))
    await setup.bus.publish(UserInput(0))
    assert gate.open()
    await setup.bus.publish(TrayConnected(2))
    assert not gate.open()
    await setup.bus.publish(UserInput(0))
    assert gate.open()


@pytest.mark.parametrize("kind", ["suspend", "resume"])
async def test_reporting_gate_requires_fresh_input_after_power_events(
    tmp_path: Path, kind: Literal["suspend", "resume"]
) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    gate = ReportingGate(setup.bus, setup.clock.monotonic)
    await setup.bus.publish(TrayConnected(1))
    await setup.bus.publish(UserInput(0))
    assert gate.open()
    await setup.bus.publish(PowerEvent(kind))
    assert not gate.open()
    await setup.bus.publish(UserInput(0))
    assert gate.open()


async def test_reporting_gate_only_accepts_the_active_console_session(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    sessions = FakeSessionInfo(active=1)
    gate = ReportingGate(setup.bus, setup.clock.monotonic, session_info=sessions)
    await setup.bus.publish(TrayConnected(2))
    await setup.bus.publish(UserInput(0))
    assert not gate.open()

    await setup.bus.publish(TrayConnected(1))
    await setup.bus.publish(UserInput(0))
    assert gate.open()
    await setup.bus.publish(SessionChanged("lock", 1))
    # A different session's unlock must leave the console locked.
    await setup.bus.publish(SessionChanged("unlock", 2))
    await setup.bus.publish(UserInput(0))
    assert not gate.open()
    await setup.bus.publish(SessionChanged("unlock", 1))
    await setup.bus.publish(UserInput(0))
    assert gate.open()
    sessions.set_active(2)
    assert not gate.open()


async def _upstream(context: Ctx) -> DNSRecord:
    return context.req.reply()


class _Datagrams:
    """Capture what would be sent to the client without binding a port."""

    def __init__(self) -> None:
        self.packets: list[bytes] = []

    def is_closing(self) -> bool:
        return False

    def sendto(self, data: bytes, _addr: tuple[str, int]) -> None:
        self.packets.append(data)


async def test_dns_reply_precedes_the_observer_and_survives_its_failure() -> None:
    transport = _Datagrams()
    request = DNSRecord.question(_SITE)
    observed: list[tuple[str, str, bool, bool, object | None]] = []

    def fail(name: str, kind: str, blocked: bool, nt6: bool, ticket: object | None) -> None:
        assert transport.packets == [request.reply().pack()]
        observed.append((name, kind, blocked, nt6, ticket))
        raise ValueError(_SITE)

    pipeline = Pipeline([], _upstream)
    pipeline.admit = lambda: 7  # the ticket travels from arrival to the observer unchanged
    pipeline.observer = fail
    with capture_logs() as logs:
        await DnsServer(pipeline)._handle_udp(
            cast(asyncio.DatagramTransport, transport), request.pack(), ("127.0.0.1", 53)
        )
    assert observed == [(f"{_SITE}.", "A", False, False, 7)]
    assert logs == [{"event": "dns_usage_observe_failed", "log_level": "warning"}]


async def test_tcp_dns_reply_is_drained_before_observer_runs() -> None:
    request = DNSRecord.question(_SITE)
    packet = request.pack()
    reader = asyncio.StreamReader()
    reader.feed_data(struct.pack("!H", len(packet)) + packet)
    reader.feed_eof()
    writer = Mock(spec=asyncio.StreamWriter)
    order: list[str] = []
    writer.write.side_effect = lambda _packet: order.append("write")
    observer = Mock(side_effect=lambda *_args: order.append("observe"))

    async def drain() -> None:
        # Yield once so the test can tell when the write has finished draining.
        await asyncio.sleep(0)
        order.append("drain")

    writer.drain.side_effect = drain
    pipeline = Pipeline([], _upstream)
    pipeline.observer = observer
    server = DnsServer(pipeline)
    server._running = True  # Use the real client handler without binding a port.
    await server._on_tcp_client(reader, writer)

    reply = request.reply().pack()
    writer.write.assert_called_once_with(struct.pack("!H", len(reply)) + reply)
    assert order == ["write", "drain", "observe"]
    observer.assert_called_once_with(f"{_SITE}.", "A", False, False, None)


@pytest.mark.parametrize(
    ("opcode", "qclass", "rcode", "ordinary"),
    [
        pytest.param(OPCODE.QUERY, CLASS.IN, RCODE.NOERROR, True, id="ordinary"),
        pytest.param(OPCODE.STATUS, CLASS.IN, RCODE.NOERROR, False, id="non-query-opcode"),
        pytest.param(OPCODE.QUERY, CLASS.CH, RCODE.NOERROR, False, id="non-in-class"),
        pytest.param(OPCODE.QUERY, CLASS.IN, RCODE.FORMERR, False, id="formerr-reply"),
    ],
)
async def test_dns_observer_only_receives_ordinary_questions(
    opcode: int, qclass: int, rcode: int, ordinary: bool
) -> None:
    request = DNSRecord.question(_SITE)
    request.header.opcode = opcode
    request.q.qclass = qclass

    async def answer(context: Ctx) -> DNSRecord:
        reply = context.req.reply()
        reply.header.rcode = rcode
        return reply

    observer = Mock()
    pipeline = Pipeline([], answer)
    pipeline.observer = observer
    transport = _Datagrams()
    await DnsServer(pipeline)._handle_udp(cast(asyncio.DatagramTransport, transport), request.pack(), ("127.0.0.1", 53))
    (reply,) = transport.packets
    assert DNSRecord.parse(reply).header.rcode == rcode
    if ordinary:
        observer.assert_called_once_with(f"{_SITE}.", "A", False, False, None)
    else:
        observer.assert_not_called()


async def test_dns_observer_ignores_a_packet_that_is_itself_a_response() -> None:
    """A packet with the response bit set is not a question, so it never makes site activity (T-103 review)."""
    request = DNSRecord.question(_SITE)
    request.header.qr = 1
    observer = Mock()
    pipeline = Pipeline([], _upstream)
    pipeline.observer = observer
    transport = _Datagrams()
    await DnsServer(pipeline)._handle_udp(cast(asyncio.DatagramTransport, transport), request.pack(), ("127.0.0.1", 53))
    observer.assert_not_called()


async def test_dns_reply_survives_a_failing_admit_and_passes_no_ticket() -> None:
    request = DNSRecord.question(_SITE)

    def broken() -> object:
        raise ValueError(_SITE)

    observer = Mock()
    pipeline = Pipeline([], _upstream)
    pipeline.admit = broken
    pipeline.observer = observer
    transport = _Datagrams()
    with capture_logs() as logs:
        await DnsServer(pipeline)._handle_udp(
            cast(asyncio.DatagramTransport, transport), request.pack(), ("127.0.0.1", 53)
        )
    assert transport.packets == [request.reply().pack()]
    observer.assert_called_once_with(f"{_SITE}.", "A", False, False, None)  # no ticket: usage will not count it
    assert logs == [{"event": "dns_usage_admit_failed", "log_level": "warning"}]


async def test_dns_response_packet_is_refused_by_the_real_filter_chain(tmp_path: Path) -> None:
    """A packet whose header says "I am a response" gets FORMERR before policy, cache or upstream (T-103 review)."""
    rules = SuffixTrie()
    rules.add("blocked.example", {"verdict": "block", "category": "games", "set_by": "parent"})
    on_block, observer, upstream = Mock(), Mock(), Mock(side_effect=_upstream)
    guard = DnsGuard(
        EventBus(), EngineSetup(tmp_path / "policy.json").ctx, upstream=upstream, rules=rules, on_block=on_block
    )
    guard._pipeline.observer = observer
    request = DNSRecord.question("blocked.example")
    request.header.qr = 1
    transport = _Datagrams()
    await DnsServer(guard._pipeline)._handle_udp(
        cast(asyncio.DatagramTransport, transport), request.pack(), ("127.0.0.1", 53)
    )
    (packet,) = transport.packets
    assert DNSRecord.parse(packet).header.rcode == RCODE.FORMERR
    on_block.assert_not_called()
    upstream.assert_not_called()
    observer.assert_not_called()


async def test_dns_reply_survives_failure_while_preparing_observer_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = _Datagrams()
    request = DNSRecord.question(_SITE)
    pipeline = Pipeline([], _upstream)

    def fail(*_args: object) -> bool:
        raise ValueError(_SITE)

    def unexpected(*_args: object) -> None:
        pytest.fail("A query with unverified metadata reached the observer")

    pipeline.observer = unexpected
    monkeypatch.setattr(dns_pipeline, "_ordinary_question", fail)
    with capture_logs() as logs:
        await DnsServer(pipeline)._handle_udp(
            cast(asyncio.DatagramTransport, transport), request.pack(), ("127.0.0.1", 53)
        )
    assert transport.packets == [request.reply().pack()]
    assert logs == [{"event": "dns_usage_observe_failed", "log_level": "warning"}]


class _HeldUpstream:
    """An upstream that can keep one reply back, so a test decides what happens while a lookup is in flight."""

    def __init__(self) -> None:
        self.holding = False
        self.arrived = asyncio.Event()  # set when a held lookup has reached the upstream
        self.release = asyncio.Event()

    async def __call__(self, context: Ctx) -> DNSRecord:
        if self.holding:
            self.arrived.set()
            await self.release.wait()
        return context.req.reply()


@dataclass
class _Wired:
    setup: EngineSetup
    usage: DomainQueryUsage
    server: DnsServer
    recorder: EventRecorder
    purge: Callable[[], Awaitable[None]]
    upstream: _HeldUpstream

    def rows(self) -> list[UsageEvent]:
        reader = Outbox(self.setup.ctx.data_dir / "outbox.sqlite3")
        try:
            return reader.batch()
        finally:
            reader.close()

    async def query(self, name: str | DNSLabel, kind: str = "A") -> None:
        request = DNSRecord.question(name, kind)
        transport = cast(asyncio.DatagramTransport, _Datagrams())
        await self.server._handle_udp(transport, request.pack(), ("127.0.0.1", 53))

    async def held_query(self, name: str) -> tuple[asyncio.Task[None], _Datagrams]:
        """Start a lookup and stop it at the upstream; `finish_held` lets the reply go out."""
        self.upstream.holding = True
        self.upstream.arrived.clear()
        self.upstream.release.clear()
        transport = _Datagrams()
        request = DNSRecord.question(name)
        task = asyncio.create_task(
            self.server._handle_udp(cast(asyncio.DatagramTransport, transport), request.pack(), ("127.0.0.1", 53))
        )
        await self.upstream.arrived.wait()
        return task, transport

    def receive_datagram(self, name: str) -> _Datagrams:
        """Deliver one datagram through the listener's receive callback; the handler task has NOT run yet."""
        transport = _Datagrams()
        protocol = DnsServer._Udp(self.server)
        protocol.connection_made(cast(asyncio.DatagramTransport, transport))
        protocol.datagram_received(DNSRecord.question(name).pack(), ("127.0.0.1", 53))
        return transport

    async def settle_datagrams(self) -> None:
        await asyncio.gather(*list(self.server._udp_tasks))

    async def finish_held(self, task: asyncio.Task[None]) -> None:
        self.upstream.release.set()
        await task
        self.upstream.holding = False

    async def input(self, idle: int = 0) -> None:
        await self.setup.bus.publish(UserInput(idle))

    async def activate(self, policy: Policy | None = None) -> None:
        policy = policy or replace(
            safe_default_policy(child_id=str(_CHILD), now=_START),
            policy_id=str(_POLICY),
            domain_rules=(DomainRule("block", "games", Verdict.BLOCK, "Parent", suffix="block.example"),),
        )
        await self.setup.bus.publish(PolicyActivated(policy))


@pytest.fixture
async def wired(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_Wired]:
    setup = EngineSetup(tmp_path / "policy.json", start=_START)
    (tmp_path / _SNAPSHOT).write_text("example\nlocal\narpa\n1\nnet", encoding="utf-8")
    bus, ctx = setup.bus, setup.ctx
    gate = EnforcementGate()
    gate.attach(bus)
    meter = ScreenTimeMeter(bus, ctx, gate=gate, store=StateStore(tmp_path / "state.json"), standalone=False)
    upstream = _HeldUpstream()
    guard = DnsGuard(bus, ctx, upstream=upstream, allowlist=("allow.example",))
    config = AgentConfig(
        device_id=str(_DEVICE), child_id=str(_CHILD), server_url="http://127.0.0.1:1", allow_insecure_dev=True
    )
    captured = _capture_purge(monkeypatch)
    key = Ed25519PrivateKey.generate().public_key()
    early, _ = connected_wiring.build_connected_modules(
        bus,
        ctx,
        config,
        platform="darwin",
        keys={"test": key},
        meter=meter,
        engine=setup.engine,
        gate=gate,
        secrets=None,
        dns_guard=guard,
    )
    _, recorder, usage, _requests = early
    assert isinstance(usage, DomainQueryUsage)
    assert isinstance(recorder, EventRecorder)
    async with AsyncExitStack() as cleanup:
        for module in (*early, meter):
            await module.start()
            cleanup.push_async_callback(module.stop)
        await bus.publish(TrayConnected(1))
        yield _Wired(setup, usage, DnsServer(guard._pipeline), recorder, captured[0], upstream)


def _capture_purge(monkeypatch: pytest.MonkeyPatch) -> list[Callable[[], Awaitable[None]]]:
    """Keep the real registry while exposing the same purge callback it receives."""
    captured: list[Callable[[], Awaitable[None]]] = []
    registry = connected_wiring.bus_registry

    def capture(
        bus: EventBus, *, clear_outbox: Callable[[], Awaitable[None]], direct: tuple[Command, ...] = ()
    ) -> CommandRegistry:
        captured.append(clear_outbox)
        return registry(bus, clear_outbox=clear_outbox, direct=direct)

    monkeypatch.setattr(connected_wiring, "bus_registry", capture)
    return captured


async def test_f3_1_wired_dns_writes_domain_query_to_the_outbox(wired: _Wired) -> None:
    clock = wired.setup.clock
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    for _ in range(7):
        await wired.input()
        await wired.query("www.news.example")
        await wired.query("img.news.example", "AAAA")
        clock.advance(60)
    clock.advance(53 * 60)
    wired.usage.close_due()
    (event,) = wired.rows()
    assert (event.type, event.subject, event.duration_sec, event.ts) == ("domain_query", _SITE, 420, _START)
    assert (event.child_id, event.policy_id, event.device_id) == (_CHILD, _POLICY, _DEVICE)


async def test_domain_query_gates(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.query("no-input.example")
    await wired.input()
    for kind in ("PTR", "TXT", "SRV", "HTTPS", "SVCB", "MX"):
        await wired.query(f"{kind.lower()}.example", kind)
    for name in ("reverse.arpa", "host.local", "localname", "127.0.0.1", "x.allow.example", "x.block.example"):
        await wired.query(name)
    await wired.query(DNSLabel((b"inside.label", b"example")))
    for kind in ("A", "AAAA", "CNAME"):
        await wired.query(_SITE, kind)
    await wired.setup.bus.publish(SessionChanged("lock", 1))
    await wired.query("locked.example")
    await wired.setup.bus.publish(SessionChanged("unlock", 1))
    await wired.input(301)
    await wired.query("idle.example")
    await wired.setup.bus.publish(TrayLost())
    await wired.input()
    await wired.query("tray-lost.example")
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert [(row.subject, row.duration_sec) for row in wired.rows()] == [(_SITE, 60)]


async def test_f3_1_domain_query_lookup_received_while_locked_is_not_counted(wired: _Wired) -> None:
    """A lookup that arrived on a locked screen stays unreported even if its slow answer returns after an unlock."""
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    await wired.setup.bus.publish(SessionChanged("lock", 1))
    task, transport = await wired.held_query(_SITE)
    await wired.setup.bus.publish(SessionChanged("unlock", 1))
    await wired.input()  # the gate is open again by the time the reply goes out
    await wired.finish_held(task)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert wired.rows() == []
    assert len(transport.packets) == 1  # the child still gets the answer


async def test_f3_1_domain_query_lookup_locked_before_the_reply_is_not_counted(wired: _Wired) -> None:
    """A lock that happens while the reply is in flight also stops the count."""
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    task, transport = await wired.held_query(_SITE)
    await wired.setup.bus.publish(SessionChanged("lock", 1))
    await wired.finish_held(task)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert wired.rows() == []
    assert len(transport.packets) == 1


async def test_f3_1_domain_query_reply_after_purge_is_not_counted(wired: _Wired) -> None:
    """A reply that was in flight during a purge must not bring the purged site back."""
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    task, transport = await wired.held_query(_SITE)
    await wired.purge()
    await wired.finish_held(task)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert wired.rows() == []
    assert len(transport.packets) == 1


async def test_f3_1_domain_query_datagram_received_while_locked_is_not_counted(wired: _Wired) -> None:
    """The ticket is taken in the listener callback, so opening the gate before the task runs does not help."""
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    transport = wired.receive_datagram(_SITE)  # no input yet: the gate is closed
    await wired.input()  # opens before the handler task has had a turn
    await wired.settle_datagrams()
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert wired.rows() == []
    assert len(transport.packets) == 1


async def test_f3_1_domain_query_datagram_received_open_counts_despite_a_lock_before_the_task(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    wired.upstream.holding = True
    transport = wired.receive_datagram(_SITE)  # received with the gate open
    await wired.setup.bus.publish(SessionChanged("lock", 1))
    await wired.upstream.arrived.wait()  # the handler task starts while the screen is locked
    await wired.setup.bus.publish(SessionChanged("unlock", 1))
    await wired.input()  # open again when the reply goes out
    wired.upstream.release.set()
    await wired.settle_datagrams()
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert [(row.subject, row.duration_sec) for row in wired.rows()] == [(_SITE, 60)]
    assert len(transport.packets) == 1


async def test_f3_1_domain_query_datagram_received_before_a_purge_is_not_counted(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    transport = wired.receive_datagram(_SITE)
    await wired.purge()  # between receipt and the start of the handler task
    await wired.settle_datagrams()
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert wired.rows() == []
    assert len(transport.packets) == 1


async def test_f3_1_domain_query_lookup_received_before_the_first_server_sync_is_not_counted(wired: _Wired) -> None:
    await wired.activate()
    await wired.input()
    task, transport = await wired.held_query(_SITE)  # no server time yet
    wired.setup.ctx.trusted_time.sync(_START)  # the clock meets the server while the lookup is in flight
    await wired.finish_held(task)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert wired.rows() == []
    assert len(transport.packets) == 1


@pytest.mark.parametrize(("purges", "ticket"), [(0, False), (1, True)])
async def test_f3_1_domain_query_bool_ticket_never_matches_the_epoch(wired: _Wired, purges: int, ticket: bool) -> None:
    """`False == 0` and `True == 1` in Python, so a bool must not pass for a purge epoch."""
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    for _ in range(purges):
        await wired.purge()
    wired.usage.observe(_SITE, "A", False, False, ticket)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert wired.rows() == []


async def test_f3_1_domain_query_failing_admit_is_never_counted(wired: _Wired) -> None:
    """With the production wiring, a broken admit callback means the lookup is answered but not counted."""
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()

    def broken() -> object:
        raise ValueError(_SITE)

    wired.server.p.admit = broken
    await wired.query(_SITE)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert wired.rows() == []


async def test_f3_1_domain_query_lookup_after_purge_counts(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    await wired.purge()
    await wired.query(_SITE)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert [(row.subject, row.duration_sec) for row in wired.rows()] == [(_SITE, 60)]


async def test_f3_1_domain_query_lookup_received_and_answered_unlocked_counts(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    task, _ = await wired.held_query(_SITE)
    await wired.finish_held(task)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert [(row.subject, row.duration_sec) for row in wired.rows()] == [(_SITE, 60)]


async def test_domain_query_does_not_count_the_doh_canary(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    await wired.query(_CANARY)
    await wired.query(_SITE)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert [(row.subject, row.duration_sec) for row in wired.rows()] == [(_SITE, 60)]


async def test_domain_query_after_resume_needs_fresh_input(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    # Resume can arrive on its own, so it must clear input even without a suspend event.
    await wired.setup.bus.publish(PowerEvent("resume"))
    await wired.query("stale-input.example")
    await wired.input()
    await wired.query(_SITE)
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert [(row.subject, row.duration_sec) for row in wired.rows()] == [(_SITE, 60)]


@pytest.mark.parametrize("first_after_step", ["flush", "query", "ignored-query"])
async def test_domain_query_clock_step_back_discards_unwritten_rows(
    wired: _Wired, monkeypatch: pytest.MonkeyPatch, first_after_step: str
) -> None:
    trusted = wired.setup.ctx.trusted_time
    trusted.sync(_START.replace(hour=10))
    await wired.activate()
    await wired.input()
    await wired.query("closed.example")
    wired.setup.clock.advance(65 * 60)
    await wired.input()
    await wired.query("open.example")
    assert wired.rows() == []

    # Supply the correction at the time port so the test can keep reporting enabled.
    now = _START.replace(minute=30)
    monkeypatch.setattr(trusted, "now", lambda: now)
    if first_after_step == "flush":
        wired.usage.close_due()
        assert wired.rows() == []
    else:
        await wired.query(_SITE, "A" if first_after_step == "query" else "TXT")

    # Catch up to the old time so any stale open bucket would also be written.
    now = _START.replace(hour=12)
    wired.usage.close_due()
    expected = [(_SITE, 60)] if first_after_step == "query" else []
    assert [(row.subject, row.duration_sec) for row in wired.rows()] == expected


@pytest.mark.parametrize("missing", ["clock", "policy"])
async def test_domain_query_needs_server_time_and_a_policy(wired: _Wired, missing: str) -> None:
    if missing == "clock":
        await wired.activate()
    else:
        wired.setup.ctx.trusted_time.sync(_START)
    await wired.input()
    await wired.query("unreportable.example")
    wired.setup.clock.advance(60)
    wired.setup.ctx.trusted_time.sync(wired.setup.clock.wall())
    await wired.usage.stop()
    assert wired.rows() == []


async def test_domain_query_purge_discards_open_activity(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    await wired.query(_SITE)
    wired.setup.clock.advance(60)
    await wired.purge()
    await wired.usage.stop()
    assert wired.rows() == []


async def test_domain_query_lifecycle_freezes_policy_and_flushes_on_suspend(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    await wired.query(_SITE)
    wired.setup.clock.advance(60)
    next_policy = UUID(int=4)
    policy = replace(safe_default_policy(child_id=str(_CHILD), now=_START), policy_id=str(next_policy), version=2)
    await wired.activate(policy)
    assert [(row.policy_id, row.subject) for row in wired.rows()] == [(_POLICY, _SITE)]
    await wired.query("next.example")
    wired.setup.clock.advance(60)
    await wired.setup.bus.publish(PowerEvent("suspend"))
    await wired.query("asleep.example")
    wired.setup.clock.advance(60)
    await wired.usage.stop()
    assert {(row.policy_id, row.subject) for row in wired.rows()} == {(_POLICY, _SITE), (next_policy, "next.example")}


async def test_domain_query_flushes_on_policy_activation_with_the_same_id(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    initial = replace(safe_default_policy(child_id=str(_CHILD), now=_START), policy_id=str(_POLICY), version=1)
    await wired.activate(initial)
    await wired.input()
    await wired.query(_SITE)
    wired.setup.clock.advance(60)
    await wired.activate(replace(initial, version=2))
    assert [(row.policy_id, row.subject, row.duration_sec) for row in wired.rows()] == [(_POLICY, _SITE, 60)]


async def test_domain_query_cardinality_log_has_only_a_count(wired: _Wired) -> None:
    wired.setup.ctx.trusted_time.sync(_START)
    await wired.activate()
    await wired.input()
    with capture_logs() as logs:
        for index in range(202):
            await wired.query(f"site{index}.example")
        wired.usage.close_due()
        wired.usage.close_due()
    assert logs == [{"event": "dns_usage_sites_dropped", "count": 2, "log_level": "warning"}]


def test_domain_recorder_skips_invalid_subjects(wired: _Wired) -> None:
    context = BucketContext(str(_CHILD), str(_POLICY), "UTC")
    invalid = ("bad/path", "localhost", "127.0.0.1", "::1")
    wired.recorder.record_domain_usage([ClosedBucket(context, subject, _START, 60) for subject in invalid])
    assert wired.rows() == []


def test_f3_1_etld_first_lookup_opens_no_socket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Offline suffix matching opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    suffixes = find_public_suffixes(tmp_path)
    assert suffixes is not None
    assert registrable_domain("a.b.co.uk", suffixes) == "b.co.uk"
    assert list(tmp_path.iterdir()) == []


def test_domain_query_fixtures_use_reserved_names() -> None:
    root = Path(__file__).resolve().parents[4]
    paths = [
        Path(__file__),
        *(root / "packages" / "ogk_core" / "tests" / f"test_{name}.py" for name in ("registrable", "query_tally")),
    ]
    algorithm = {"a.b.co.uk", "b.co.uk", "x.github.io", "www.ck", "a.b.ck", "b.ck"}
    fixtures = {"reverse.arpa", "host.local", _CANARY}  # These names are required to test the exclusions.
    reserved = {"example", "test", "invalid"}
    candidate = re.compile(r"(?<![\w.])(?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w.])", re.IGNORECASE)
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for match in candidate.finditer(node.value.rstrip(".")):
                    name = match.group().lower()
                    if name.endswith((".py", ".dat", ".json", ".sqlite")):
                        continue  # Python filenames and the fixture's local data paths are not DNS inputs.
                    assert name in algorithm | fixtures or name.rsplit(".", 1)[1] in reserved, (path.name, name)
