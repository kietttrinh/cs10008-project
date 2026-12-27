"""TDD tests for T-084 multi-child commands and crash-safe deprovisioning.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import get_args
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_agent.modules.command_body import CommandArgs
from ogk_agent.modules.command_intake import AckResult, CommandIntake
from ogk_agent.modules.command_registry import (
    CommandKind,
    DeprovisionCommand,
    PurgeCommand,
    ScopedLockCommand,
    bus_registry,
)
from ogk_agent.modules.command_verifier import CommandRejected, CommandVerifier
from ogk_agent.modules.deprovision import Deprovisioner
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.child_paths import ChildPaths
from ogk_agent.store.deprovision import DeprovisionStore
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.profiles import ProfileStore
from ogk_agent.store.seen_commands import SeenCommands
from ogk_core.crypto.signing import sign
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import SignedEnvelope

DEVICE = "00000000-0000-4000-8000-000000000001"
CHILD_A = "00000000-0000-4000-8000-00000000000a"
CHILD_B = "00000000-0000-4000-8000-00000000000b"
CHILD_GONE = "00000000-0000-4000-8000-00000000000c"
SID_A = "S-1-5-21-100-200-300-1001"
SID_B = "S-1-5-21-100-200-300-1002"
TIME = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)


class FakeEngine:
    """Minimal multi-child PolicyEngine fake matching Package C protocol."""

    def __init__(self, children: set[str], active: str | None = None) -> None:
        self._children = set(children)
        self.active_child = active
        self.removed: list[str] = []

    def children(self) -> frozenset[str]:
        return frozenset(self._children)

    def policy_versions(self) -> dict[str, int]:
        return {cid: 1 for cid in self._children}

    def add_child(self, child_id: str) -> None:
        self._children.add(child_id)

    async def remove_child(self, child_id: str) -> None:
        self.removed.append(child_id)
        self._children.discard(child_id)
        if self.active_child == child_id:
            self.active_child = None


class FakeMeter:
    """Minimal multi-child ScreenTimeMeter fake matching Package C protocol."""

    def __init__(self, active: str | None = None) -> None:
        self.active_child = active
        self.grants: list[tuple[str, str, int]] = []
        self.cleared: list[str | None] = []
        self.forgotten: list[str] = []

    async def grant_minutes(self, child_id: str, cmd_id: str, minutes: int) -> int:
        self.grants.append((child_id, cmd_id, minutes))
        return minutes

    def clear_usage(self, child_id: str | None = None) -> None:
        self.cleared.append(child_id)

    def forget_child(self, child_id: str) -> None:
        self.forgotten.append(child_id)


def _sign_cmd(
    key: Ed25519PrivateKey,
    *,
    kind: str,
    child_id: str | None,
    cmd_id: str | None = None,
    args: dict[str, object] | None = None,
    kid: str = "k1",
) -> SignedEnvelope:
    body: dict[str, object] = {
        "cmd_id": cmd_id or str(uuid4()),
        "device_id": DEVICE,
        "kind": kind,
        "args": args or {},
        "issued_at": TIME.isoformat(),
        "not_after": (TIME + timedelta(minutes=5)).isoformat(),
    }
    if child_id is not None:
        body["child_id"] = child_id
    return sign(key, body, kid)


def _seed_child_files(data_dir: Path, child_id: str) -> ChildPaths:
    paths = ChildPaths.for_child(data_dir, child_id)
    for path in (paths.policy, paths.floor, paths.state, paths.rule_changes):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("data", encoding="utf-8")
    return paths


def _event(child_id: str) -> UsageEvent:
    return UsageEvent(
        eid=uuid4(),
        ts=TIME,
        device_id=UUID(DEVICE),
        child_id=UUID(child_id),
        type="blocked_app",
        subject="game.exe",
        duration_sec=0,
        policy_id=uuid4(),
    )


def test_command_kind_unchanged() -> None:
    assert get_args(CommandKind) == ("lock", "unlock", "add_minutes", "refresh_policy", "purge")


def test_verifier_checks_local_bound_children_except_deprovision(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    seen = SeenCommands(tmp_path / "seen.json", trusted.now)
    bound = frozenset({CHILD_A})
    verifier = CommandVerifier(
        {"k1": key.public_key()},
        device_id=DEVICE,
        trusted_time=trusted,
        seen=seen,
        knows_kind=lambda k: k in {"lock", "purge", "deprovision"},
        bound_children=lambda: bound,
    )

    # Bound child lock accepted
    ok = verifier.check(_sign_cmd(key, kind="lock", child_id=CHILD_A))
    assert not isinstance(ok, CommandRejected)

    # Unbound child lock rejected with wrong_child
    bad_lock = verifier.check(_sign_cmd(key, kind="lock", child_id=CHILD_B))
    assert isinstance(bad_lock, CommandRejected)
    assert bad_lock.code == "wrong_child"
    assert bad_lock.report is True

    # Missing child_id on purge rejected with wrong_child
    bad_purge = verifier.check(_sign_cmd(key, kind="purge", child_id=None))
    assert isinstance(bad_purge, CommandRejected)
    assert bad_purge.code == "wrong_child"

    # Deprovision for an already-removed child is ACCEPTED by verifier
    dep_gone = verifier.check(_sign_cmd(key, kind="deprovision", child_id=CHILD_GONE))
    assert not isinstance(dep_gone, CommandRejected)


async def test_bad_signature_deprovision_ignored_and_replay_rejected(tmp_path: Path) -> None:
    good_key = Ed25519PrivateKey.generate()
    wrong_key = Ed25519PrivateKey.generate()
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    seen = SeenCommands(tmp_path / "seen.json", trusted.now)
    acks: list[tuple[str, AckResult, str]] = []
    wiped: list[str] = []

    async def ack(cmd_id: str, res: AckResult, code: str) -> None:
        acks.append((cmd_id, res, code))

    async def dep(cid: str) -> None:
        wiped.append(cid)

    registry = bus_registry(EventBus(), clear_outbox=lambda _cid=None: None, direct=[DeprovisionCommand(dep)])
    verifier = CommandVerifier(
        {"k1": good_key.public_key()},
        device_id=DEVICE,
        trusted_time=trusted,
        seen=seen,
        knows_kind=registry.knows,
        bound_children=lambda: frozenset({CHILD_A}),
    )
    intake = CommandIntake(verifier=verifier, seen=seen, registry=registry, acknowledge=ack)

    # Forged signature -> ignored completely
    await intake.handle(_sign_cmd(wrong_key, kind="deprovision", child_id=CHILD_A))
    await asyncio.sleep(0)
    assert wiped == []
    assert acks == []

    # Valid deprovision -> executed once and acked done
    cmd_id = str(uuid4())
    valid = _sign_cmd(good_key, kind="deprovision", child_id=CHILD_A, cmd_id=cmd_id)
    await intake.handle(valid)
    await asyncio.sleep(0)
    assert wiped == [CHILD_A]
    assert acks == [(cmd_id, "done", "")]

    # Replay of same cmd_id -> refused, NOT executed again
    await intake.handle(valid)
    await asyncio.sleep(0)
    assert wiped == [CHILD_A]
    assert len(acks) == 1


async def test_lock_and_unlock_for_inactive_child_acked_done_without_effect(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    seen = SeenCommands(tmp_path / "seen.json", trusted.now)
    bus = EventBus()
    received: list[CommandReceived] = []

    async def on_cmd(ev: CommandReceived) -> None:
        received.append(ev)

    bus.subscribe(CommandReceived, on_cmd)
    acks: list[tuple[str, AckResult, str]] = []

    async def ack(cmd_id: str, res: AckResult, code: str) -> None:
        acks.append((cmd_id, res, code))

    active = CHILD_A
    registry = bus_registry(
        bus,
        clear_outbox=lambda _cid=None: None,
        direct=[
            ScopedLockCommand("lock", bus, active_child=lambda: active),
            ScopedLockCommand("unlock", bus, active_child=lambda: active),
        ],
    )
    verifier = CommandVerifier(
        {"k1": key.public_key()},
        device_id=DEVICE,
        trusted_time=trusted,
        seen=seen,
        knows_kind=registry.knows,
        bound_children=lambda: frozenset({CHILD_A, CHILD_B}),
    )
    intake = CommandIntake(verifier=verifier, seen=seen, registry=registry, acknowledge=ack)

    # lock & unlock for inactive CHILD_B -> acked done, nothing published
    lock_b = str(uuid4())
    unlock_b = str(uuid4())
    await intake.handle(_sign_cmd(key, kind="lock", child_id=CHILD_B, cmd_id=lock_b))
    await intake.handle(_sign_cmd(key, kind="unlock", child_id=CHILD_B, cmd_id=unlock_b))
    await asyncio.sleep(0)
    assert received == []
    assert acks == [(lock_b, "done", ""), (unlock_b, "done", "")]

    # lock for active CHILD_A -> published
    lock_a = str(uuid4())
    await intake.handle(_sign_cmd(key, kind="lock", child_id=CHILD_A, cmd_id=lock_a))
    await asyncio.sleep(0)
    assert len(received) == 1
    assert received[0].cmd_id == lock_a


async def test_explicit_unbind_wipes_and_stops_and_already_removed_answers_done(tmp_path: Path) -> None:
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    profiles = ProfileStore(tmp_path / "profiles.json")
    profiles.bind(SID_A, CHILD_A)
    profiles.bind(SID_B, CHILD_B)
    tombstone = DeprovisionStore(tmp_path / "deprovision.json")
    outbox = Outbox(tmp_path / "outbox.db")
    try:
        outbox.add_many([_event(CHILD_A), _event(CHILD_B)])
        paths_a = _seed_child_files(tmp_path, CHILD_A)
        paths_b = _seed_child_files(tmp_path, CHILD_B)
        engine = FakeEngine({CHILD_A, CHILD_B}, active=CHILD_A)
        meter = FakeMeter(active=CHILD_A)
        cleared_requests: list[str] = []
        last_removed: list[bool] = []
        refreshed: list[bool] = []

        async def clear_req(cid: str) -> None:
            cleared_requests.append(cid)

        async def on_last() -> None:
            last_removed.append(True)

        deprovisioner = Deprovisioner(
            data_dir=tmp_path,
            profiles=profiles,
            tombstone=tombstone,
            outbox=outbox,
            engine=engine,
            meter=meter,
            clear_requests=clear_req,
            now=trusted.now,
            refresh_profile=lambda: refreshed.append(True),
            on_last_profile_removed=on_last,
        )

        # Deprovision CHILD_A -> deletes A only, keeps B, clears tombstone
        await deprovisioner.deprovision(CHILD_A)
        assert not any(p.exists() for p in (paths_a.policy, paths_a.floor, paths_a.state, paths_a.rule_changes))
        assert all(p.exists() for p in (paths_b.policy, paths_b.floor, paths_b.state, paths_b.rule_changes))
        assert profiles.children() == frozenset({CHILD_B})
        assert outbox.count() == 1
        assert cleared_requests == [CHILD_A]
        assert engine.removed == [CHILD_A]
        assert meter.forgotten == [CHILD_A]
        assert tombstone.list() == ()
        assert last_removed == []

        # Deprovision already-gone child -> no-op, answers done
        await deprovisioner.deprovision(CHILD_GONE)
        assert tombstone.list() == ()

        # Deprovision last child CHILD_B -> deletes B and triggers on_last_profile_removed
        await deprovisioner.deprovision(CHILD_B)
        assert profiles.children() == frozenset()
        assert outbox.count() == 0
        assert tombstone.list() == ()
        assert last_removed == [True]
    finally:
        outbox.close()


async def test_wipe_resumes_after_crash(tmp_path: Path) -> None:
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    profiles = ProfileStore(tmp_path / "profiles.json")
    profiles.bind(SID_A, CHILD_A)
    profiles.bind(SID_B, CHILD_B)
    tombstone = DeprovisionStore(tmp_path / "deprovision.json")
    outbox = Outbox(tmp_path / "outbox.db")
    try:
        outbox.add_many([_event(CHILD_A), _event(CHILD_B)])
        paths_a = _seed_child_files(tmp_path, CHILD_A)
        engine = FakeEngine({CHILD_A, CHILD_B}, active=CHILD_A)
        meter = FakeMeter(active=CHILD_A)

        async def fail_requests(_cid: str) -> None:
            raise OSError("simulated_crash_mid_cleanup")

        crashing = Deprovisioner(
            data_dir=tmp_path,
            profiles=profiles,
            tombstone=tombstone,
            outbox=outbox,
            engine=engine,
            meter=meter,
            clear_requests=fail_requests,
            now=trusted.now,
        )
        with pytest.raises(OSError, match="simulated_crash_mid_cleanup"):
            await crashing.deprovision(CHILD_A)

        # Tombstone MUST still be on disk after the crash!
        assert tombstone.list() == (CHILD_A,)

        # After restart, resume_pending() completes the cleanup and clears tombstone
        cleared: list[str] = []

        async def ok_requests(cid: str) -> None:
            cleared.append(cid)

        resumed = Deprovisioner(
            data_dir=tmp_path,
            profiles=profiles,
            tombstone=tombstone,
            outbox=outbox,
            engine=engine,
            meter=meter,
            clear_requests=ok_requests,
            now=trusted.now,
        )
        await resumed.resume_pending()
        assert tombstone.list() == ()
        assert not paths_a.policy.exists()
        assert profiles.children() == frozenset({CHILD_B})
        assert outbox.count() == 1
        assert cleared == [CHILD_A]
    finally:
        outbox.close()


async def test_purge_command_passes_child_id_to_clearer() -> None:
    cleared: list[str | None] = []
    cmd = PurgeCommand(lambda cid=None: cleared.append(cid))
    await cmd.execute(str(uuid4()), CommandArgs(), child_id=CHILD_A)
    assert cleared == [CHILD_A]


async def test_a_stray_removal_left_by_a_crash_leaves_the_only_child_alone(tmp_path: Path) -> None:
    """A PC paired for CHILD_A has no profiles.json; creating one would end its protection."""
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    tombstone = DeprovisionStore(tmp_path / "deprovision.json")
    tombstone.add(CHILD_GONE, scope="profile", started_at=TIME)
    engine = FakeEngine({CHILD_A}, active=CHILD_A)
    torn_down: list[bool] = []
    outbox = Outbox(tmp_path / "outbox.db")

    async def clear_requests(_cid: str) -> None:
        return None

    async def teardown() -> None:
        torn_down.append(True)

    removal = Deprovisioner(
        data_dir=tmp_path,
        profiles=ProfileStore(tmp_path / "profiles.json"),
        tombstone=tombstone,
        outbox=outbox,
        engine=engine,
        meter=FakeMeter(active=CHILD_A),
        clear_requests=clear_requests,
        now=trusted.now,
        on_last_profile_removed=teardown,
        legacy_child=CHILD_A,
    )
    try:
        await removal.resume_pending()
        assert torn_down == [] and not (tmp_path / "profiles.json").exists()
        assert tombstone.list() == ()
        await removal.deprovision(CHILD_A)  # the real removal still ends the protection
        assert torn_down == [True] and (tmp_path / "profiles.json").exists()
    finally:
        outbox.close()
