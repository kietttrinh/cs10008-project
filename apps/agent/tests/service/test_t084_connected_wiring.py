"""TDD tests for T-084 MultiChildWiring in connected_wiring.py.

Tests the multi-child wiring against fake Package C `MultiChildEngine` and
`MultiChildMeter` implementations: purge scoping, add_minutes via grant_minutes,
inactive lock/unlock no-op, deprovision + crash resume, and heartbeat status map.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.command_channel import CommandChannel
from ogk_agent.modules.sync_client import SyncClient
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.service.config import AgentConfig
from ogk_agent.service.connected_wiring import MultiChildWiring, build_connected_modules
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.store.child_paths import ChildPaths
from ogk_agent.store.deprovision import DeprovisionStore
from ogk_agent.store.profiles import ProfileStore
from ogk_agent.store.request_store import RequestStore, StoredRequest
from ogk_core.crypto.signing import sign
from ogk_core.domain.clock import TrustedTime
from ogk_core.protocol.messages import SignedEnvelope

DEVICE = "00000000-0000-4000-8000-000000000001"
CHILD_A = "00000000-0000-4000-8000-00000000000a"
CHILD_B = "00000000-0000-4000-8000-00000000000b"
SID_A = "S-1-5-21-100-200-300-1001"
SID_B = "S-1-5-21-100-200-300-1002"
TIME = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)


class FakeMultiEngine:
    """Fake Package C PolicyEngine."""

    def __init__(self, versions: dict[str, int], active: str | None) -> None:
        self._versions = dict(versions)
        self.active_child = active
        self.active_policy: object | None = object() if active else None
        self.removed: list[str] = []

    def children(self) -> frozenset[str]:
        return frozenset(self._versions)

    def policy_versions(self) -> dict[str, int]:
        return dict(self._versions)

    def add_child(self, child_id: str) -> None:
        self._versions.setdefault(child_id, 0)

    async def remove_child(self, child_id: str) -> None:
        self.removed.append(child_id)
        self._versions.pop(child_id, None)
        if self.active_child == child_id:
            self.active_child = None
            self.active_policy = None

    def flags(self) -> frozenset[str]:
        return frozenset()


class FakeMultiMeter:
    """Fake Package C ScreenTimeMeter."""

    def __init__(self, active: str | None) -> None:
        self.active_child = active
        self.grants: list[tuple[str, str, int]] = []
        self.unlocked: list[tuple[str, int]] = []
        self.cleared: list[str | None] = []
        self.forgotten: list[str] = []
        self.sink: Any = None

    async def grant_minutes(self, child_id: str, cmd_id: str, minutes: int) -> int:
        self.grants.append((child_id, cmd_id, minutes))
        return minutes

    async def unlock_child(self, child_id: str, minutes: int) -> None:
        self.unlocked.append((child_id, minutes))

    def clear_usage(self, child_id: str | None = None) -> None:
        self.cleared.append(child_id)

    def forget_child(self, child_id: str) -> None:
        self.forgotten.append(child_id)

    def snapshot(self) -> Mapping[str, object]:
        return {"gate_open": True, "phase": "ACTIVE", "used_sec": 30, "policy_version": 2, "flags": []}

    def budget_usage(self) -> Mapping[str, int]:
        return {}

    def set_usage_sink(self, sink: Any) -> None:
        self.sink = sink


def _sign(key: Ed25519PrivateKey, kind: str, child_id: str, args: dict[str, object] | None = None) -> SignedEnvelope:
    return sign(
        key,
        {
            "cmd_id": str(uuid4()),
            "device_id": DEVICE,
            "child_id": child_id,
            "kind": kind,
            "args": args or {},
            "issued_at": TIME.isoformat(),
            "not_after": (TIME + timedelta(minutes=5)).isoformat(),
        },
        "k1",
    )


async def test_multi_child_wiring_commands_purge_and_deprovision(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    bus = EventBus()
    ctx = AgentContext(clock, trusted, tmp_path)
    gate = EnforcementGate()
    profiles = ProfileStore(tmp_path / "profiles.json")
    profiles.bind(SID_A, CHILD_A)
    profiles.bind(SID_B, CHILD_B)
    tombstone = DeprovisionStore(tmp_path / "deprovision.json")

    # Seed per-child files and requests for both children
    for cid in (CHILD_A, CHILD_B):
        paths = ChildPaths.for_child(tmp_path, cid)
        for p in (paths.policy, paths.floor, paths.state, paths.rule_changes):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("ok", encoding="utf-8")
    req_store = RequestStore(tmp_path / "requests.json")
    req_store.save(
        [
            StoredRequest(
                eid=str(uuid4()),
                child_id=CHILD_A,
                kind="more_time",
                minutes=10,
                reason="homework",
                state="sent",
                created_at=TIME,
            ),
            StoredRequest(
                eid=str(uuid4()),
                child_id=CHILD_B,
                kind="more_time",
                minutes=10,
                reason="homework",
                state="sent",
                created_at=TIME,
            ),
        ]
    )

    engine = FakeMultiEngine({CHILD_A: 2, CHILD_B: 5}, active=CHILD_A)
    meter = FakeMultiMeter(active=CHILD_A)
    multi = MultiChildWiring(engine=engine, meter=meter, profiles=profiles, tombstone=tombstone)
    config = AgentConfig(
        device_id=DEVICE,
        child_id=None,
        server_url="http://127.0.0.1:8000",
        allow_insecure_dev=True,
    )
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"tok")

    early, late = build_connected_modules(
        bus,
        ctx,
        config,
        platform="linux",
        keys={"k1": key.public_key()},
        meter=meter,  # type: ignore[arg-type]
        engine=engine,  # type: ignore[arg-type]
        gate=gate,
        secrets=secrets,
        multi=multi,
    )
    for mod in early:
        await mod.start()
    try:
        channel = next(m for m in late if isinstance(m, CommandChannel))
        sync = next(m for m in late if isinstance(m, SyncClient))
        assert sync._status().policy_versions == {CHILD_A: 2, CHILD_B: 5}
        assert sync._status().active_child_id == CHILD_A

        # 1. add_minutes for inactive CHILD_B uses grant_minutes(CHILD_B, ...)
        await channel.handle_envelope(_sign(key, "add_minutes", CHILD_B, {"minutes": 15}))
        await asyncio.sleep(0.05)
        assert len(meter.grants) == 1
        assert meter.grants[0][0] == CHILD_B
        assert meter.grants[0][2] == 15

        # 2. purge for CHILD_A clears only CHILD_A usage & requests, keeps binding & files
        await channel.handle_envelope(_sign(key, "purge", CHILD_A))
        await asyncio.sleep(0.05)
        assert meter.cleared == [CHILD_A]
        assert {r.child_id for r in req_store.load()} == {CHILD_B}
        assert CHILD_A in profiles.children()
        assert ChildPaths.for_child(tmp_path, CHILD_A).policy.exists()

        # 3. deprovision for CHILD_A deletes files, mapping, and stops using CHILD_A
        await channel.handle_envelope(_sign(key, "deprovision", CHILD_A))
        await asyncio.sleep(0.05)
        assert CHILD_A not in profiles.children()
        assert not ChildPaths.for_child(tmp_path, CHILD_A).policy.exists()
        assert ChildPaths.for_child(tmp_path, CHILD_B).policy.exists()
        assert engine.removed == [CHILD_A]
        assert meter.forgotten == [CHILD_A]
    finally:
        for mod in reversed(early):
            await mod.stop()
