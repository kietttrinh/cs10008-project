"""Check policy acceptance through the bus and verify what survives on disk.

Owner: SV-Client · Task: T-010
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from ogk_agent.modules import policy_engine
from ogk_agent.modules.base import AgentContext, HealthReport
from ogk_agent.modules.policy_verifier import PolicyVerifier
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_events import PolicyActivated, PolicyReceived, PolicyRejected
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.policy_cache import PolicyCache
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.offline import DegradedSafe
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
        interval: float = 60.0,
        pinned: bool = True,
    ) -> None:
        self.path = path
        self.cache = PolicyCache(path)
        self.clock = FakeClock()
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

    async def record_at_activation(event: PolicyActivated) -> None:
        cached_when_activated.append(setup.cache.load())

    setup.bus.subscribe(PolicyActivated, record_at_activation)
    await setup.receive(setup.envelope(kid="unpinned"))
    envelope = setup.envelope()
    await setup.receive(envelope)

    assert setup.activated == [PolicyActivated(setup.engine.active_policy)]
    assert setup.version() == 42
    assert cached_when_activated == [envelope]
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
