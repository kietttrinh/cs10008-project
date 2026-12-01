"""Check policy acceptance through the bus and verify what survives on disk.

Owner: SV-Client · Task: T-010
"""

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from ogk_agent.modules import policy_engine
from ogk_agent.modules.base import AgentContext, HealthReport
from ogk_agent.modules.policy_verifier import PolicyVerifier
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import PolicyActivated, PolicyReceived, PolicyRejected
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.policy_cache import PolicyCache
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.offline import DegradedSafe
from ogk_core.domain.policy import DomainRule, Policy, Verdict, safe_default_policy
from ogk_core.domain.policy_parser import ParseResult
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import SignedEnvelope
from structlog.testing import capture_logs

from apps.agent.tests.modules.test_policy_verifier import CHILD, KID, _signed, _verifier


def policy_body(now: datetime, version: int = 42) -> dict[str, Any]:
    """Share valid wire settings so the engine and DNS tests can vary individual rules."""
    schedule = Schedule.all_open().to_b64()
    return {
        "policy_id": "pol-abcdef",
        "child_id": CHILD,
        "version": version,
        "issued_at": (now - timedelta(days=1)).isoformat(),
        "expires_at": now.isoformat(),
        "tz": "UTC",
        "quota_min": {"weekday": 90, "weekend": 150},
        "schedule": {"weekday": schedule, "weekend": schedule},
        "budgets": [],
        "apps": [],
        "domains": [],
        "category_verdicts": {},
        "safesearch": "strict",
        "set_by": {"display": "Parent", "at": now.isoformat()},
    }


class EngineSetup:
    """Share the real cache and signed policies so tests can observe both sides of activation."""

    def __init__(
        self,
        path: Path,
        *,
        standalone: bool = False,
        start: datetime | None = None,
        interval: float = 60.0,
        pinned: bool = True,
        fallback_block_suffixes: Iterable[str] = (),
    ) -> None:
        self.path = path
        self.cache = PolicyCache(path)
        self.clock = FakeClock(start)
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), path.parent)
        self.bus = EventBus()
        self.engine = policy_engine.PolicyEngine(
            self.bus,
            self.ctx,
            verifier=_verifier() if pinned else None,
            child_id=CHILD if pinned else None,
            cache=self.cache,
            strategy=DegradedSafe(),
            standalone=standalone,
            exempt_domains=iter(("school.example",)),
            offline_check_interval_sec=interval,
            fallback_block_suffixes=fallback_block_suffixes,
        )
        self.activated: list[PolicyActivated] = []
        self.rejected: list[PolicyRejected] = []
        self.bus.subscribe(PolicyActivated, self.record_activation)
        self.bus.subscribe(PolicyRejected, self.record_rejection)

    async def record_activation(self, event: PolicyActivated) -> None:
        self.activated.append(event)

    async def record_rejection(self, event: PolicyRejected) -> None:
        self.rejected.append(event)

    def envelope(self, version: int = 42, *, kid: str = KID, **changes: Any) -> SignedEnvelope:
        """Use the fake clock so the expiry tests can advance the same timeline."""
        now = self.clock.wall()
        return _signed(policy_body(now, version) | changes, kid)

    async def receive(self, envelope: SignedEnvelope) -> None:
        await self.bus.publish(PolicyReceived(envelope, "server"))

    def version(self) -> int:
        active = self.engine.active_policy
        assert active is not None
        return active.version

    @asynccontextmanager
    async def running(self) -> AsyncIterator[None]:
        """Always cancel the ticker, even if a test fails partway through."""
        try:
            await self.engine.start()
            yield
        finally:
            await self.engine.stop()


@pytest.fixture
async def setup(tmp_path: Path) -> AsyncIterator[EngineSetup]:
    setup = EngineSetup(tmp_path / "policy.json")
    async with setup.running():
        setup.activated.clear()
        yield setup


async def test_f4_3_tampered_policy_rejected_keeps_old(setup: EngineSetup) -> None:
    await setup.receive(setup.envelope(41))
    original = setup.path.read_bytes()
    envelope = setup.envelope(42)
    tampered = envelope.model_copy(update={"body": envelope.body | {"policy_id": "pol-abcdeX"}})
    await setup.receive(tampered)

    assert setup.rejected == [PolicyRejected("bad_signature", None)]
    assert setup.version() == 41
    assert setup.path.read_bytes() == original
    assert setup.engine.last_policy_error == "bad_signature"


async def test_f4_3_unknown_kid(setup: EngineSetup) -> None:
    await setup.receive(setup.envelope(kid="unpinned"))
    assert setup.rejected == [PolicyRejected("unknown_kid", None)]
    assert setup.version() == 0
    assert not setup.path.exists()


@pytest.mark.parametrize("version", [41, 40])
async def test_f4_3_rollback_rejected(setup: EngineSetup, version: int) -> None:
    await setup.receive(setup.envelope(41))
    original = setup.path.read_bytes()
    await setup.receive(setup.envelope(version))
    assert setup.rejected == [PolicyRejected("rollback", version)]
    assert setup.version() == 41
    assert setup.path.read_bytes() == original


async def test_f4_3_wrong_child(setup: EngineSetup) -> None:
    await setup.receive(setup.envelope(child_id="other-child"))
    assert setup.rejected == [PolicyRejected("wrong_child", 42)]
    assert setup.version() == 0
    assert not setup.path.exists()


async def test_f4_3_activated_once_and_cached_atomically(setup: EngineSetup) -> None:
    cached_when_activated: list[SignedEnvelope | None] = []
    floors_when_activated: list[int] = []

    async def record_at_activation(event: PolicyActivated) -> None:
        cached_when_activated.append(setup.cache.load())
        floor = setup.path.with_name("policy.floor")
        if floor.exists():
            floors_when_activated.append(json.loads(floor.read_bytes())["version"])

    setup.bus.subscribe(PolicyActivated, record_at_activation)
    await setup.receive(setup.envelope(kid="unpinned"))
    envelope = setup.envelope()
    await setup.receive(envelope)

    assert setup.activated == [PolicyActivated(setup.engine.active_policy)]
    assert setup.version() == 42
    assert cached_when_activated == [envelope]
    assert floors_when_activated == [42]
    assert setup.cache.load() == envelope
    assert not list(setup.path.parent.glob("*.tmp"))
    assert setup.engine.last_policy_error is None
    assert "policy_invalid" not in setup.engine.flags()


async def test_f4_3_startup_reverifies_cache(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    valid = EngineSetup(path)
    envelope = valid.envelope()
    valid.cache.save(envelope)
    original = path.read_bytes() + b"\n"
    path.write_bytes(original)
    async with valid.running():
        assert valid.version() == 42
        assert valid.activated == [PolicyActivated(valid.engine.active_policy)]
        assert valid.rejected == []
        assert not valid.engine.flags()
        assert path.read_bytes() == original

    tampered = original.replace(b"pol-abcdef", b"pol-abcdeX")
    path.write_bytes(tampered)
    refused = EngineSetup(path)
    async with refused.running():
        assert refused.rejected == [PolicyRejected("bad_signature", None)]
        assert refused.engine.last_policy_error == "bad_signature"
        assert refused.version() == 0
        assert refused.activated == [PolicyActivated(refused.engine.active_policy)]
        assert refused.engine.flags() == frozenset({"policy_invalid"})
        assert path.read_bytes() == tampered


async def test_f4_3_no_cache_first_start_uses_safe_default_without_rejection(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    assert await setup.engine.health() == HealthReport(False, "not_started")
    async with setup.running():
        assert await setup.engine.health() == HealthReport(True)
        assert setup.version() == 0
        assert setup.activated == [PolicyActivated(setup.engine.active_policy)]
        assert setup.rejected == []
        assert setup.engine.flags() == frozenset({"policy_invalid"})
        assert setup.engine.last_policy_error is None
        assert not setup.path.exists()


async def test_f4_3_unreadable_envelope_uses_safe_default(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(b"{")
    setup = EngineSetup(path)
    async with setup.running():
        assert setup.rejected == [PolicyRejected("malformed", None)]
        assert setup.engine.last_policy_error == "malformed"
        assert setup.version() == 0
        assert setup.engine.flags() == frozenset({"policy_invalid"})


async def test_f4_3_malformed_body_rejected_not_cached(setup: EngineSetup) -> None:
    await setup.receive(setup.envelope(unexpected_key="extra setting"))
    assert setup.rejected == [PolicyRejected("malformed", 42)]
    assert setup.version() == 0
    assert setup.activated == []
    assert not setup.path.exists()


async def test_f4_3_cache_write_failure_still_activates(setup: EngineSetup, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_save(envelope: SignedEnvelope) -> None:
        raise OSError("cannot write cache")

    with monkeypatch.context() as patch, capture_logs() as logs:
        patch.setattr(setup.cache, "save", fail_save)
        await setup.receive(setup.envelope())
    assert setup.version() == 42
    assert setup.activated == [PolicyActivated(setup.engine.active_policy)]
    assert setup.rejected == []
    assert setup.engine.flags() == frozenset({"policy_cache_error"})
    assert not setup.path.exists()
    assert any(log["event"] == "policy_cache_write_failed" for log in logs)

    await setup.receive(setup.envelope(43))
    assert setup.cache.load() == setup.envelope(43)
    assert setup.engine.flags() == frozenset()


async def test_f4_3_handler_never_raises(setup: EngineSetup, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_check(self: PolicyVerifier, envelope: SignedEnvelope, current_version: int) -> None:
        raise RuntimeError("unexpected verifier failure")

    monkeypatch.setattr(PolicyVerifier, "check", fail_check)
    with capture_logs() as logs:
        await setup.receive(setup.envelope())
    assert not any(log["event"] == "bus_handler_failed" for log in logs)
    assert setup.rejected == [PolicyRejected("malformed", None)]
    assert setup.version() == 0
    assert not setup.path.exists()


async def test_f4_3_start_is_idempotent_no_double_subscribe(setup: EngineSetup) -> None:
    await setup.engine.start()
    assert setup.activated == []
    await setup.engine.stop()
    await setup.engine.stop()
    assert await setup.engine.health() == HealthReport(False, "not_started")
    await setup.receive(setup.envelope())
    assert not setup.path.exists()

    await setup.engine.start()
    setup.activated.clear()
    await setup.receive(setup.envelope())
    assert setup.activated == [PolicyActivated(setup.engine.active_policy)]
    assert setup.rejected == []
    assert setup.version() == 42


async def test_nt6_policy_cannot_block_exempt_rule_dropped_and_count_logged(setup: EngineSetup) -> None:
    names = ("school.example", "blocked-1.example")
    domains = [{"suffix": name, "verdict": "block", "category": "games"} for name in names]
    with capture_logs() as logs:
        await setup.receive(setup.envelope(domains=domains))

    active = setup.engine.active_policy
    assert active is not None
    assert active.domain_trie().longest_match("school.example") is None
    assert active.domain_trie().longest_match("blocked-1.example")["verdict"] == "block"
    assert [log for log in logs if log["event"] == "nt6_rule_ignored"] == [
        {"event": "nt6_rule_ignored", "count": 1, "log_level": "warning"}
    ]


async def test_f4_3_no_pinned_keys_rejects_every_envelope(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json", pinned=False)
    async with setup.running():
        await setup.receive(setup.envelope())
        assert setup.rejected == [PolicyRejected("unknown_kid", None)]
        assert setup.version() == 0
        assert not setup.path.exists()


async def test_f4_3_replacement_during_startup_rejection_does_not_announce_stale_default(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(b"{")
    setup = EngineSetup(path)

    async def send_replacement(event: PolicyRejected) -> None:
        await setup.receive(setup.envelope())

    setup.bus.subscribe(PolicyRejected, send_replacement)
    async with setup.running():
        assert setup.version() == 42
        assert setup.activated == [PolicyActivated(setup.engine.active_policy)]
        assert setup.engine.last_policy_error is None


async def test_f4_3_old_cache_rejected_after_restart(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    first_run = EngineSetup(path)
    async with first_run.running():
        await first_run.receive(first_run.envelope(5))
        assert first_run.version() == 5

    old = first_run.envelope(1)
    first_run.cache.save(old)
    restarted = EngineSetup(path)
    async with restarted.running():
        assert restarted.rejected == [PolicyRejected("rollback", 1)]
        assert restarted.engine.last_policy_error == "rollback"
        assert restarted.version() == 0
        assert restarted.cache.load() == old
        assert restarted.cache.load_floor() == 5


async def test_f4_3_rollback_after_safe_default(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    first_run = EngineSetup(path)
    async with first_run.running():
        await first_run.receive(first_run.envelope(5))
    path.write_bytes(b"{")
    restarted = EngineSetup(path)

    async with restarted.running():
        assert restarted.version() == 0
        await restarted.receive(restarted.envelope(3))
        assert restarted.rejected[-1] == PolicyRejected("rollback", 3)
        assert restarted.version() == 0
        assert path.read_bytes() == b"{"
        for version in (5, 6):
            envelope = restarted.envelope(version)
            await restarted.receive(envelope)
            assert restarted.version() == version
            assert restarted.cache.load() == envelope
            assert restarted.cache.load_floor() == version

    replay = EngineSetup(path)
    async with replay.running():
        assert replay.version() == 6
        assert replay.rejected == []


async def test_f4_3_max_size_policy_roundtrips_through_cache(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    setup = EngineSetup(path)
    tail = ".".join(["a" * 63, "b" * 63, "c" * 63, "example"])
    domains = [{"suffix": f"rule-{i}.{tail}", "category": "games", "verdict": "block"} for i in range(20_000)]
    envelope = setup.envelope(domains=domains)
    assert len(envelope.model_dump_json().encode("utf-8")) > 2 * 1024 * 1024

    async with setup.running():
        await setup.receive(envelope)
        assert setup.version() == 42
        assert setup.cache.load() == envelope

    restarted = EngineSetup(path)
    async with restarted.running():
        assert restarted.version() == 42
        assert restarted.rejected == []
        active = restarted.engine.active_policy
        assert active is not None
        assert len(active.domain_rules) == 20_000


async def test_f4_3_oversize_envelope_refused(setup: EngineSetup, monkeypatch: pytest.MonkeyPatch) -> None:
    await setup.receive(setup.envelope(41))
    original = setup.path.read_bytes()
    parsed_versions: list[int] = []
    parse = policy_engine.parse_policy_body_with_report

    def record_parse(body: dict[str, Any], *, exempt_domains: Iterable[str]) -> ParseResult:
        parsed_versions.append(body["version"])
        return parse(body, exempt_domains=exempt_domains)

    monkeypatch.setattr(policy_engine, "parse_policy_body_with_report", record_parse)
    # The text fits by character count but exceeds the cache limit in UTF-8 bytes.
    oversize = setup.envelope(padding="é" * (4 * 1024 * 1024))
    await setup.receive(oversize.model_copy(update={"sig": "c2ln"}))
    await setup.receive(oversize)

    assert setup.rejected == [PolicyRejected("bad_signature", None), PolicyRejected("malformed", 42)]
    assert parsed_versions == []
    assert setup.version() == 41
    assert setup.path.read_bytes() == original


async def test_f4_3_subscribers_see_concurrent_updates_in_arrival_order(setup: EngineSetup) -> None:
    first_entered, release_first, second_entered = asyncio.Event(), asyncio.Event(), asyncio.Event()
    versions: list[int] = []

    async def hold_first(event: PolicyActivated) -> None:
        if event.policy.version == 42:
            first_entered.set()
            await release_first.wait()

    async def record_later(event: PolicyActivated) -> None:
        versions.append(event.policy.version)

    async def receive_second() -> None:
        second_entered.set()
        await setup.receive(setup.envelope(43))

    setup.bus.subscribe(PolicyActivated, hold_first)
    setup.bus.subscribe(PolicyActivated, record_later)
    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(setup.receive(setup.envelope(42)))
        try:
            await asyncio.wait_for(first_entered.wait(), timeout=2)
            tasks.create_task(receive_second())
            await asyncio.wait_for(second_entered.wait(), timeout=2)
        finally:
            release_first.set()

    assert versions == [42, 43]
    assert setup.version() == 43
    assert setup.cache.load() == setup.envelope(43)


async def test_interleaved_start_stop_start_leaves_one_ticker(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    start_entered, release_start = asyncio.Event(), asyncio.Event()
    completions: list[str] = []
    existing_tasks = asyncio.all_tasks()

    async def hold_first_start(event: PolicyActivated) -> None:
        if not start_entered.is_set():
            start_entered.set()
            await release_start.wait()

    async def run_call(label: str, call: Callable[[], Awaitable[None]], entered: asyncio.Event | None = None) -> None:
        if entered is not None:
            entered.set()
        await call()
        completions.append(label)

    setup.bus.subscribe(PolicyActivated, hold_first_start)
    try:
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(run_call("first start", setup.engine.start))
            try:
                await asyncio.wait_for(start_entered.wait(), timeout=2)
                for label, call in (
                    ("duplicate start", setup.engine.start),
                    ("stop", setup.engine.stop),
                    ("restart", setup.engine.start),
                ):
                    entered = asyncio.Event()
                    tasks.create_task(run_call(label, call, entered))
                    await asyncio.wait_for(entered.wait(), timeout=2)
            finally:
                release_start.set()
        assert completions == ["first start", "duplicate start", "stop", "restart"]
        assert len(setup.activated) == 2
        assert await setup.engine.health() == HealthReport(True)
        assert setup.engine._ticker is not None
        assert asyncio.all_tasks() - existing_tasks == {setup.engine._ticker}
    finally:
        await setup.engine.stop()


def test_constructor_requires_exempt_domains(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    with pytest.raises(TypeError, match="exempt_domains"):
        policy_engine.PolicyEngine(
            setup.bus,
            setup.ctx,
            verifier=_verifier(),
            child_id=CHILD,
            cache=setup.cache,
            strategy=DegradedSafe(),
            standalone=True,
        )


def test_constructor_rejects_a_verifier_for_another_child(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    with pytest.raises(ValueError, match="child"):
        policy_engine.PolicyEngine(
            setup.bus,
            setup.ctx,
            verifier=_verifier(),
            child_id="other-child",
            cache=setup.cache,
            strategy=DegradedSafe(),
            standalone=True,
            exempt_domains=(),
        )


async def test_safe_default_uses_configured_block_suffixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def default_with_suffixes(*, child_id: str, now: datetime, tz: ZoneInfo, block_suffixes: Iterable[str]) -> Policy:
        # Use the upcoming domain interface so the engine can be tested before it is merged.
        policy = safe_default_policy(child_id=child_id, now=now, tz=tz)
        rules = tuple(DomainRule(suffix, "adult", Verdict.BLOCK, "OGK", suffix=suffix) for suffix in block_suffixes)
        return replace(policy, domain_rules=rules)

    monkeypatch.setattr(policy_engine, "safe_default_policy", default_with_suffixes)
    setup = EngineSetup(tmp_path / "policy.json", fallback_block_suffixes=iter(("restricted.example",)))
    for _ in range(2):
        async with setup.running():
            active = setup.engine.active_policy
            assert active is not None
            assert active.domain_trie().longest_match("www.restricted.example")["verdict"] == "block"


async def test_policy_event_logs_only_code_and_version(setup: EngineSetup) -> None:
    with capture_logs() as logs:
        await setup.receive(setup.envelope(42))
        await setup.receive(setup.envelope(41))

    assert logs == [
        {"event": "policy_activated", "version": 42, "log_level": "info"},
        {"event": "policy_rejected", "code": "rollback", "version": 41, "log_level": "warning"},
    ]


async def test_f4_3_policy_loaded_from_disk_writes_the_floor(tmp_path: Path) -> None:
    """A policy put on disk by hand (or by the dev signer) has no floor file: start-up must create it."""
    path = tmp_path / "policy.json"
    seed = EngineSetup(path)
    seed.cache.save(seed.envelope(5))
    assert seed.cache.load_floor() == 0
    async with EngineSetup(path).running():
        pass
    assert seed.cache.load_floor() == 5
    # An older but validly signed copy dropped in afterwards is now refused at the next start.
    seed.cache.save(seed.envelope(1))
    restarted = EngineSetup(path)
    async with restarted.running():
        assert restarted.rejected == [PolicyRejected("rollback", 1)]
        assert restarted.version() == 0


async def test_f4_3_floor_is_kept_in_memory_when_the_floor_file_vanishes(setup: EngineSetup) -> None:
    """The same engine object restarts on a broken cache and a lost floor file: it still remembers version 7."""
    await setup.receive(setup.envelope(7))
    await setup.engine.stop()
    setup.path.write_text("not json", encoding="utf-8")
    setup.cache._floor_path.unlink()
    await setup.engine.start()  # safe default (version 0) is active now
    assert setup.version() == 0
    await setup.receive(setup.envelope(3))
    assert setup.version() == 0
    assert setup.rejected[-1] == PolicyRejected("rollback", 3)


async def test_f4_3_subscriber_publishing_a_policy_from_a_handler_does_not_deadlock(setup: EngineSetup) -> None:
    """A rejection handler that answers with a replacement policy must not wait on the engine's own lock."""
    replaced = asyncio.Event()

    async def retry_with_valid_policy(event: PolicyRejected) -> None:
        if event.code == "bad_signature" and not replaced.is_set():
            replaced.set()
            await setup.receive(setup.envelope(50))

    setup.bus.subscribe(PolicyRejected, retry_with_valid_policy)
    broken = setup.envelope(49).model_copy(update={"sig": "AAAA" + setup.envelope(49).sig[4:]})
    await asyncio.wait_for(setup.receive(broken), timeout=2)
    for _ in range(50):
        if setup.version() == 50:
            break
        await asyncio.sleep(0.01)
    assert setup.version() == 50
