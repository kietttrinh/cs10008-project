"""Test DNS usage from a built reply to the outbox. Owner: SV-Client · Task: T-103."""

from __future__ import annotations

import ast
import asyncio
import re
import socket
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dnslib import DNSLabel, DNSRecord
from ogk_agent.modules.command_registry import CommandRegistry
from ogk_agent.modules.dns_guard import pipeline as dns_pipeline
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Ctx, DnsServer, Pipeline
from ogk_agent.modules.domain_query_usage import DomainQueryUsage
from ogk_agent.modules.event_recorder import EventRecorder
from ogk_agent.modules.reporting_gate import ReportingGate
from ogk_agent.modules.screen_time import ScreenTimeMeter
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
    observed: list[tuple[str, str, bool, bool]] = []

    def fail(name: str, kind: str, blocked: bool, nt6: bool) -> None:
        assert transport.packets == [request.reply().pack()]
        observed.append((name, kind, blocked, nt6))
        raise ValueError(_SITE)

    pipeline = Pipeline([], _upstream)
    pipeline.observer = fail
    with capture_logs() as logs:
        await DnsServer(pipeline)._handle_udp(
            cast(asyncio.DatagramTransport, transport), request.pack(), ("127.0.0.1", 53)
        )
    assert observed == [(f"{_SITE}.", "A", False, False)]
    assert logs == [{"event": "dns_usage_observe_failed", "log_level": "warning"}]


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


@dataclass
class _Wired:
    setup: EngineSetup
    usage: DomainQueryUsage
    server: DnsServer
    recorder: EventRecorder
    purge: Callable[[], None]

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
    (tmp_path / _SNAPSHOT).write_text("example\nlocal\narpa\n1", encoding="utf-8")
    bus, ctx = setup.bus, setup.ctx
    gate = EnforcementGate()
    gate.attach(bus)
    meter = ScreenTimeMeter(bus, ctx, gate=gate, store=StateStore(tmp_path / "state.json"), standalone=False)
    guard = DnsGuard(bus, ctx, upstream=_upstream, allowlist=("allow.example",))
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
    _, recorder, usage = early
    assert isinstance(usage, DomainQueryUsage)
    assert isinstance(recorder, EventRecorder)
    async with AsyncExitStack() as cleanup:
        for module in (*early, meter):
            await module.start()
            cleanup.push_async_callback(module.stop)
        await bus.publish(TrayConnected(1))
        yield _Wired(setup, usage, DnsServer(guard._pipeline), recorder, captured[0])


def _capture_purge(monkeypatch: pytest.MonkeyPatch) -> list[Callable[[], None]]:
    """Keep the real registry while exposing the same purge callback it receives."""
    captured: list[Callable[[], None]] = []
    registry = connected_wiring.bus_registry

    def capture(bus: EventBus, *, clear_outbox: Callable[[], None]) -> CommandRegistry:
        captured.append(clear_outbox)
        return registry(bus, clear_outbox=clear_outbox)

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
    wired.purge()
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
    fixtures = {"reverse.arpa", "host.local"}  # These suffixes are injected to test the exclusions.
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
