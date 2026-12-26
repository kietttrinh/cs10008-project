"""One policy slot per child on a shared PC.

Owner: SV-Client · Task: T-084
"""

from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.policy_verifier import PolicyVerifier
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    PolicyActivated,
    PolicyReceived,
    PolicyRejected,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.policy_cache import PolicyCache
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.offline import DegradedSafe

from apps.agent.tests.modules.test_policy_engine import policy_body
from apps.agent.tests.modules.test_policy_verifier import KID, SK, _signed

AN, MINH = "child-an", "child-minh"


class Shared:
    """Two bound children, their own caches, and what the engine announced."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.clock = FakeClock()
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), root)
        self.bus = EventBus()
        self.engine = PolicyEngine(
            self.bus,
            self.ctx,
            strategy=DegradedSafe(),
            standalone=False,
            exempt_domains=(),
            slot_for=self.slot_for,
            children=(AN, MINH),
        )
        self.activated: list[PolicyActivated] = []
        self.rejected: list[PolicyRejected] = []
        self.bus.subscribe(PolicyActivated, self._activated)
        self.bus.subscribe(PolicyRejected, self._rejected)

    def slot_for(self, child_id: str) -> tuple[PolicyVerifier, PolicyCache]:
        return PolicyVerifier({KID: SK.public_key()}, child_id), PolicyCache(self.root / f"{child_id}.json")

    async def _activated(self, event: PolicyActivated) -> None:
        self.activated.append(event)

    async def _rejected(self, event: PolicyRejected) -> None:
        self.rejected.append(event)

    async def receive(self, child_id: str, version: int, **changes: Any) -> None:
        body = policy_body(self.clock.wall(), version) | {"child_id": child_id} | changes
        await self.bus.publish(PolicyReceived(_signed(body, KID), "server"))

    async def switch(self, child_id: str | None, *, resolved: bool = True) -> None:
        await self.bus.publish(ActiveProfileChanged(child_id, resolved))


@pytest.fixture
async def shared(tmp_path: Path) -> AsyncIterator[Shared]:
    shared = Shared(tmp_path)
    await shared.engine.start()
    yield shared
    await shared.engine.stop()


async def test_no_child_is_active_until_the_resolver_says_so(shared: Shared) -> None:
    assert shared.engine.active_child is None
    assert shared.engine.active_policy is None
    assert shared.engine.children() == frozenset({AN, MINH})
    assert shared.engine.policy_versions() == {AN: 0, MINH: 0}
    assert shared.activated == []


async def test_background_update_does_not_activate_other_child(shared: Shared) -> None:
    await shared.switch(AN)
    shared.activated.clear()
    await shared.receive(MINH, 5)
    assert shared.activated == []
    assert shared.engine.policy_versions() == {AN: 0, MINH: 5}
    assert shared.engine.active_policy is not None
    assert shared.engine.active_policy.child_id == AN
    await shared.switch(MINH)
    assert [(e.policy.child_id, e.policy.version) for e in shared.activated] == [(MINH, 5)]


async def test_policy_floor_is_per_child(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.receive(AN, 10)
    await shared.receive(MINH, 2)
    assert shared.rejected == []
    assert PolicyCache(shared.root / f"{AN}.json").load_floor() == 10
    assert PolicyCache(shared.root / f"{MINH}.json").load_floor() == 2
    await shared.receive(MINH, 1)
    assert [(r.code, r.version, r.child_id) for r in shared.rejected] == [("rollback", 1, MINH)]
    await shared.switch(MINH)
    assert shared.engine.active_policy is not None
    assert shared.engine.active_policy.version == 2
    assert shared.engine.last_policy_error == "rollback"


async def test_policy_of_an_unbound_child_is_refused(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.receive("child-stranger", 99)
    assert [r.code for r in shared.rejected] == ["wrong_child"]
    assert shared.engine.policy_versions() == {AN: 0, MINH: 0}


async def test_tampered_unbound_envelope_is_a_bad_signature(shared: Shared) -> None:
    envelope = _signed(policy_body(shared.clock.wall(), 3) | {"child_id": AN}, KID)
    forged = envelope.model_copy(update={"body": envelope.body | {"child_id": "child-stranger"}})
    await shared.switch(AN)
    await shared.bus.publish(PolicyReceived(forged, "server"))
    assert [r.code for r in shared.rejected] == ["bad_signature"]


async def test_cached_policy_of_each_child_survives_a_restart(tmp_path: Path) -> None:
    first = Shared(tmp_path)
    await first.engine.start()
    await first.receive(AN, 7)
    await first.receive(MINH, 3)
    await first.engine.stop()
    second = Shared(tmp_path)
    await second.engine.start()
    assert second.engine.policy_versions() == {AN: 7, MINH: 3}
    assert second.activated == []
    await second.engine.stop()


async def test_parent_means_no_policy_and_the_same_child_is_not_announced_twice(shared: Shared) -> None:
    await shared.switch(AN)
    await shared.switch(AN)
    assert len(shared.activated) == 1
    await shared.switch(None)
    assert shared.engine.active_child is None
    assert shared.engine.active_policy is None
    assert shared.engine.flags() == frozenset()


async def test_switch_while_stopped_is_applied_at_start(tmp_path: Path) -> None:
    shared = Shared(tmp_path)
    await shared.engine.start()
    await shared.engine.stop()
    await shared.switch(MINH)
    await shared.engine.start()
    assert shared.engine.active_child == MINH
    assert [e.policy.child_id for e in shared.activated] == [MINH]
    await shared.engine.stop()


async def test_add_and_remove_child(shared: Shared) -> None:
    await shared.switch(AN)
    shared.engine.add_child("child-lan")
    assert shared.engine.policy_versions()["child-lan"] == 0
    await shared.receive("child-lan", 4)
    await shared.engine.remove_child(AN)
    assert shared.engine.children() == frozenset({MINH, "child-lan"})
    assert shared.engine.active_child is None
    assert shared.engine.active_policy is None
    await shared.receive(AN, 50)
    assert shared.rejected[-1].code == "wrong_child"
    assert not (shared.root / f"{AN}.json").exists()


async def test_the_new_child_is_judged_with_his_own_offline_mode(shared: Shared) -> None:
    await shared.receive(AN, 1)
    old = shared.clock.wall() - timedelta(days=60)
    await shared.receive(MINH, 1, issued_at=old.isoformat(), expires_at=(old + timedelta(days=1)).isoformat())
    seen: list[tuple[str, str, str]] = []

    async def record(event: PolicyActivated) -> None:
        engine = shared.engine
        seen.append((event.policy.child_id, engine.offline_mode, engine.effective_rules().mode))

    shared.bus.subscribe(PolicyActivated, record)
    await shared.switch(AN)
    await shared.switch(MINH)
    await shared.switch(AN)
    assert seen == [(AN, "normal", "normal"), (MINH, "degraded_safe", "degraded_safe"), (AN, "normal", "normal")]
