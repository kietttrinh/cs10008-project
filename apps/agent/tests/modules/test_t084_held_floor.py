"""A rollback floor that a scanner holds open must neither lose a version nor stop a child's rules.

Owner: SV-Client · Task: T-084
"""

import json
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest
from ogk_agent.modules.sync_client import HeartbeatStatus
from ogk_agent.service.bus_messages import PolicyActivated, PolicyReceived
from ogk_agent.store import policy_cache
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.policy_cache import PolicyCache
from ogk_core.protocol.messages import SignedEnvelope

from apps.agent.tests.modules.test_multi_child_engine import AN, MINH, Shared
from apps.agent.tests.modules.test_policy_engine import policy_body
from apps.agent.tests.modules.test_policy_verifier import KID, _signed
from apps.agent.tests.modules.test_t084_sync_multi_profile import CHILD_A, TIME, _http_client, _make_sync
from apps.agent.tests.service.test_shared_pc import eventually


class Scanner:
    """Holds one child's floor file whenever `holds` answers True."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, child: str = AN) -> None:
        self.holds: Callable[[], bool] = lambda: False
        self.name = f"{child}.floor"
        self._read = policy_cache.read_bytes_with_retry
        monkeypatch.setattr(policy_cache, "read_bytes_with_retry", self.read)

    def read(self, path: Path, *, limit: int) -> bytes:
        if path.name == self.name and self.holds():
            raise PermissionError("held by a scanner")
        return self._read(path, limit=limit)


@pytest.fixture
def scanner(monkeypatch: pytest.MonkeyPatch) -> Scanner:
    return Scanner(monkeypatch)


@pytest.fixture
def outbox(tmp_path: Path) -> Iterator[Outbox]:
    box = Outbox(tmp_path / "outbox.db")
    try:
        yield box
    finally:
        box.close()


def quick(root: Path) -> Shared:
    """Two children and an engine that ticks often enough for a test."""
    shared = Shared(root)
    shared.engine._offline_check_interval_sec = 0.01
    return shared


def seed(shared: Shared, child: str, version: int, floor: int | None = None) -> None:
    cache = PolicyCache(shared.root / f"{child}.json")
    cache.save(_signed(policy_body(shared.clock.wall(), version) | {"child_id": child}, KID))
    cache.save_floor(version if floor is None else floor)


def stored(root: Path, name: str) -> int:
    data = json.loads((root / name).read_text(encoding="utf-8"))
    return int(data.get("version") or data["body"]["version"])


async def test_a_floor_that_could_not_be_stored_is_reported_and_stored_later(tmp_path: Path, scanner: Scanner) -> None:
    shared = quick(tmp_path)
    seed(shared, AN, 5)
    await shared.engine.start()
    try:
        await shared.switch(AN)
        held = [True]
        scanner.holds = lambda: held[0] and stored(tmp_path, f"{AN}.json") == 6  # taken once v6 is written
        await shared.receive(AN, 6)
        assert shared.engine.policy_versions()[AN] == 6  # used in memory
        assert stored(tmp_path, f"{AN}.floor") == 5
        assert "policy_cache_error" in shared.engine.flags()
        held[0] = False
        await eventually(lambda: stored(tmp_path, f"{AN}.floor") == 6)
        assert "policy_cache_error" not in shared.engine.flags()
    finally:
        await shared.engine.stop()


async def test_the_floor_never_passes_the_policy_that_is_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The saved v5 must stay usable after a restart when v6 itself could not be written."""
    shared = quick(tmp_path)
    seed(shared, AN, 5)
    await shared.engine.start()

    def full(_cache: PolicyCache, _envelope: SignedEnvelope) -> None:
        raise OSError("disk full")

    try:
        with monkeypatch.context() as disk:
            disk.setattr(PolicyCache, "save", full)
            await shared.receive(AN, 6)
        await shared.engine.retry_storage()
        assert "policy_cache_error" in shared.engine.flags()
        assert stored(tmp_path, f"{AN}.floor") == 5
    finally:
        await shared.engine.stop()


@pytest.mark.parametrize("held_read", [1, 2, 3, 4])
async def test_a_short_lock_of_the_floor_never_makes_the_sync_client_give_up(
    tmp_path: Path, scanner: Scanner, outbox: Outbox, held_read: int
) -> None:
    child = str(CHILD_A)
    shared = Shared(tmp_path)
    shared.engine.add_child(child)
    seed(shared, child, 5)
    scanner.name = f"{child}.floor"
    await shared.engine.start()
    offered = _signed(policy_body(shared.clock.wall(), 6) | {"child_id": child}, KID)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("policy"):
            if request.headers["If-None-Match"] == f'"{child}:v6"':
                return httpx.Response(304)
            return httpx.Response(200, json=offered.model_dump(mode="json"))
        body = {"server_time": TIME.isoformat(), "latest_policy_version": 6, "latest_policy_versions": {child: 6}}
        return httpx.Response(200, json=body)

    def status() -> HeartbeatStatus:
        version = shared.engine.policy_versions()[child]
        return HeartbeatStatus("IDLE", 0, {}, 0, frozenset(), policy_versions={child: version})

    sync, _bus, _clock = _make_sync(tmp_path, _http_client(handler), outbox, status=status, bus=shared.bus)
    reads = [0]

    def one_read() -> bool:
        reads[0] += 1
        return reads[0] == held_read

    scanner.holds = one_read
    try:
        await sync.sync_once()
        assert shared.rejected == [] and sync._last_refused_by_child == {}
        await sync.sync_once()  # the next heartbeat
        await shared.engine.retry_storage()
        assert shared.engine.policy_versions()[child] == 6
        assert stored(tmp_path, f"{child}.floor") == 6
    finally:
        await shared.engine.stop()


async def test_an_offline_pc_gets_the_rules_back_when_the_floor_can_be_read(tmp_path: Path, scanner: Scanner) -> None:
    shared, held = quick(tmp_path), [True]
    seed(shared, AN, 5)
    scanner.holds = lambda: held[0]
    await shared.engine.start()
    try:
        await shared.switch(AN)
        assert shared.engine.active_policy is not None and shared.engine.active_policy.version == 0
        shared.activated.clear()
        held[0] = False
        await eventually(lambda: bool(shared.activated))
        assert [(event.policy.child_id, event.policy.version) for event in shared.activated] == [(AN, 5)]
        assert shared.engine.active_policy.version == 5
    finally:
        await shared.engine.stop()


async def test_a_switch_reads_the_saved_rules_again(tmp_path: Path, scanner: Scanner) -> None:
    shared, held = Shared(tmp_path), [True]  # no tick: only the switch can read them
    seed(shared, AN, 5)
    scanner.holds = lambda: held[0]
    await shared.engine.start()
    try:
        await shared.switch(MINH)
        held[0] = False
        await shared.switch(AN)
        assert [(event.policy.child_id, event.policy.version) for event in shared.activated][-1] == (AN, 5)
    finally:
        await shared.engine.stop()


async def test_a_late_read_still_refuses_a_policy_below_the_floor(tmp_path: Path, scanner: Scanner) -> None:
    shared, held = Shared(tmp_path), [True]
    seed(shared, AN, 5, floor=9)
    scanner.holds = lambda: held[0]
    await shared.engine.start()
    try:
        await shared.switch(AN)
        shared.activated.clear()
        held[0] = False
        await shared.engine.retry_storage()
        assert shared.activated == [] and shared.engine.policy_versions()[AN] == 0
        assert shared.engine.last_policy_error == "rollback"
    finally:
        await shared.engine.stop()


async def test_a_late_read_does_not_replace_a_newer_policy_from_the_server(tmp_path: Path, scanner: Scanner) -> None:
    shared, held = Shared(tmp_path), [True]
    seed(shared, AN, 5)
    scanner.holds = lambda: held[0]
    await shared.engine.start()
    try:
        await shared.switch(AN)
        held[0] = False
        await shared.receive(AN, 6)
        await shared.engine.retry_storage()
        assert shared.engine.policy_versions()[AN] == 6
        assert [event.policy.version for event in shared.activated] == [0, 6]
    finally:
        await shared.engine.stop()


async def test_a_subscriber_may_publish_a_policy_while_the_rules_come_back(tmp_path: Path, scanner: Scanner) -> None:
    """The retry holds the update lock, so an update from inside its announcement must be queued."""
    shared, held = quick(tmp_path), [True]
    seed(shared, AN, 5)
    scanner.holds = lambda: held[0]

    async def answer(event: PolicyActivated) -> None:
        if event.policy.version == 5:
            body = policy_body(shared.clock.wall(), 6) | {"child_id": AN}
            await shared.bus.publish(PolicyReceived(_signed(body, KID), "server"))

    shared.bus.subscribe(PolicyActivated, answer)
    await shared.engine.start()
    try:
        await shared.switch(AN)
        held[0] = False
        await eventually(lambda: shared.engine.policy_versions()[AN] == 6)
    finally:
        await shared.engine.stop()
