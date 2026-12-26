"""Findings of the T-084 sync review, each with the smallest test that shows it.

Owner: SV-Client · Task: T-084
"""

import asyncio
from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from ogk_agent.modules.app_guard import AppGuard, FileHasher, SystemPathGuard
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.child_requests import ChildRequestService
from ogk_agent.modules.deprovision import Deprovisioner
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.event_recorder import EventRecorder
from ogk_agent.modules.lock_coordinator import LockCoordinator
from ogk_agent.modules.profile_resolver import ProfileResolver
from ogk_agent.modules.reporting_gate import ReportingGate
from ogk_agent.modules.sync_client import HeartbeatStatus
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.lock_screen import FakeLockPresenter
from ogk_agent.platform.fake.process_monitor import FakeProcessMonitor
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    ChildRequested,
    CommandReceived,
    LockRequested,
    PolicyActivated,
    RequestAnswered,
    TrayConnected,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.store.deprovision import DeprovisionStore
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.policy_cache import PolicyCache
from ogk_agent.store.profiles import ProfileStore
from ogk_agent.store.request_store import RequestStore
from ogk_core.domain.clock import TrustedTime

from apps.agent.tests.modules.test_multi_child_engine import Shared as EngineShared
from apps.agent.tests.modules.test_multi_child_meter import AN, MINH, Shared
from apps.agent.tests.modules.test_t084_requests_and_events import (
    CHILD_A,
    CHILD_B,
    DEVICE,
    POLICY_A,
    POLICY_B,
    TIME,
    FakeRequestApi,
    _policy,
    _stored,
)
from apps.agent.tests.modules.test_t084_sync_multi_profile import CHILD_A as SYNC_A
from apps.agent.tests.modules.test_t084_sync_multi_profile import CHILD_B as SYNC_B
from apps.agent.tests.modules.test_t084_sync_multi_profile import _event, _http_client, _make_sync


@pytest.fixture
def outbox(tmp_path: Path) -> Iterator[Outbox]:
    box = Outbox(tmp_path / "outbox.db")
    try:
        yield box
    finally:
        box.close()


def requests_service(tmp_path: Path, bus: EventBus, refused: set[str], **options: object) -> ChildRequestService:
    clock = FakeClock(TIME)
    ctx = AgentContext(clock, TrustedTime(clock), tmp_path)
    return ChildRequestService(
        bus,
        ctx,
        RequestStore(tmp_path / "requests.json"),
        child_id=None,
        api=FakeRequestApi(),
        bound_children=lambda: frozenset({CHILD_A, CHILD_B}) - refused,
        **options,  # type: ignore[arg-type]
    )


async def test_a_purge_before_start_keeps_the_siblings_requests(tmp_path: Path) -> None:
    store = RequestStore(tmp_path / "requests.json")
    store.save([_stored(CHILD_A), _stored(CHILD_B)])
    service = requests_service(tmp_path, EventBus(), set())
    await service.clear(CHILD_A)  # a resumed removal runs before `start`
    assert [entry.child_id for entry in store.load()] == [CHILD_B]


async def test_nothing_is_stored_for_a_child_being_removed(tmp_path: Path) -> None:
    bus, refused = EventBus(), set[str]()
    service = requests_service(tmp_path, bus, refused)
    answers: list[RequestAnswered] = []

    async def record(event: RequestAnswered) -> None:
        answers.append(event)

    bus.subscribe(RequestAnswered, record)
    await service.start()
    try:
        refused.add(CHILD_A)
        await bus.publish(ChildRequested("more_time", "", 15, "homework", 1, child_id=CHILD_A))
        async with asyncio.timeout(2):
            while not answers:  # noqa: ASYNC110
                await asyncio.sleep(0.01)
        assert answers[0].status == "rejected"
        assert RequestStore(tmp_path / "requests.json").load() == []
    finally:
        await service.stop()


async def test_hello_before_the_lookup_shows_no_sibling_answers(tmp_path: Path) -> None:
    RequestStore(tmp_path / "requests.json").save([_stored(CHILD_A), _stored(CHILD_B)])
    bus, confirmed = EventBus(), [None]
    service = requests_service(tmp_path, bus, set(), session_child=lambda _session: confirmed[0])
    answers: list[RequestAnswered] = []

    async def record(event: RequestAnswered) -> None:
        answers.append(event)

    bus.subscribe(RequestAnswered, record)
    await service.start()
    try:
        await bus.publish(ActiveProfileChanged(CHILD_A, True))
        await bus.publish(TrayConnected(2))  # Minh's Hello while his account is still looked up
        await asyncio.sleep(0.05)
        assert answers == []
        confirmed[0] = CHILD_B
        await bus.publish(ActiveProfileChanged(CHILD_B, True))
        await asyncio.sleep(0.05)
        assert [service._entries[a.request_id].child_id for a in answers] == [CHILD_B]
    finally:
        await service.stop()


async def test_a_grant_or_decision_must_match_the_requests_child(tmp_path: Path) -> None:
    entry = _stored(CHILD_B)
    RequestStore(tmp_path / "requests.json").save([entry])
    service = requests_service(tmp_path, EventBus(), set())
    await service.start()
    try:
        assert service.belongs_to(entry.eid, CHILD_B)
        assert not service.belongs_to(entry.eid, CHILD_A)
        assert service.belongs_to(str(uuid4()), CHILD_A)  # unknown here: nothing to protect
    finally:
        await service.stop()


async def test_events_keep_the_stamped_child_and_skip_an_erased_one(tmp_path: Path, outbox: Outbox) -> None:
    bus, clock = EventBus(), FakeClock(TIME)
    ctx = AgentContext(clock, TrustedTime(clock), tmp_path)
    erased: set[str] = set()
    recorder = EventRecorder(bus, ctx, outbox, device_id=DEVICE, child_id=None, accepts=lambda c: c not in erased)
    await recorder.start()
    await bus.publish(PolicyActivated(_policy(CHILD_A, POLICY_A)))
    await bus.publish(ActiveProfileChanged(CHILD_B, True))
    await bus.publish(PolicyActivated(_policy(CHILD_B, POLICY_B)))
    await bus.publish(LockRequested("quota_exhausted", "Parent", child_id=CHILD_A))
    assert [(str(e.child_id), str(e.policy_id)) for e in outbox.batch()] == [(CHILD_A, POLICY_A)]
    await bus.publish(ChildRequested("more_time", "", 15, "homework", 1))  # nobody known: not Minh's
    erased.add(CHILD_A)
    await bus.publish(LockRequested("schedule_closed", "Parent", child_id=CHILD_A))
    assert len(outbox.batch()) == 1


async def test_a_lock_for_the_sibling_is_ignored_by_the_meter() -> None:
    shared = Shared()
    await shared.meter.start()
    try:
        await shared.switch(AN)
        await shared.bus.publish(CommandReceived("c1", "lock", {}, child_id=MINH))
        await shared.use(1)
        assert shared.seen(LockRequested) == []
        await shared.bus.publish(CommandReceived("c2", "lock", {}, child_id=AN))
        assert shared.seen(LockRequested) != []
    finally:
        await shared.meter.stop()


async def test_the_reporting_gate_waits_for_the_identity(tmp_path: Path) -> None:
    bus, clock, current = EventBus(), FakeClock(TIME), [False]
    gate = ReportingGate(bus, clock.monotonic, identity_current=lambda: current[0])
    await bus.publish(TrayConnected(1))
    await bus.publish(UserInput(0))
    assert not gate.open()
    current[0] = True
    await bus.publish(UserInput(0))  # a sample taken before the identity was known does not count
    assert gate.open()


def two(active: str | None = None) -> HeartbeatStatus:
    versions = {str(SYNC_A): 1, str(SYNC_B): 1}
    return HeartbeatStatus("IDLE", 0, {}, 0, frozenset(), active_child_id=active, policy_versions=versions)


async def test_a_shared_pc_uploads_nothing_until_the_map_confirms(tmp_path: Path, outbox: Outbox) -> None:
    (tmp_path / "sync_state.json").write_text(
        '{"had_multiple_profiles": true, "contract_v2_seen": true, "first_unauthorized_at": null}', encoding="utf-8"
    )
    outbox.add(_event(SYNC_A))
    seen: list[str] = []
    mapped = [False]

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path.rsplit("/", 1)[-1])
        body: dict[str, object] = {"server_time": TIME.isoformat(), "latest_policy_version": 1, "contract": 2}
        if mapped[0]:
            body["latest_policy_versions"] = {str(SYNC_A): 1, str(SYNC_B): 1}
        if request.url.path.endswith("heartbeat"):
            return httpx.Response(200, json=body)
        return httpx.Response(200, json={"accepted": [], "duplicate": [], "rejected": []})

    sync, _bus, _clock = _make_sync(tmp_path, _http_client(handler), outbox, status=two)
    await sync.sync_once()
    assert "events:batch" not in seen and "policy" not in seen
    mapped[0] = True
    await sync.sync_once()
    assert "events:batch" in seen


async def test_a_refresh_asks_for_every_bound_child(tmp_path: Path, outbox: Outbox) -> None:
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if "child_id" not in request.url.params:
            return httpx.Response(400, json={"detail": "child_id_required"})
        asked.append(request.url.params["child_id"])
        return httpx.Response(304) if len(asked) > 1 else httpx.Response(500)

    sync, _bus, _clock = _make_sync(tmp_path, _http_client(handler), outbox, status=two)
    with pytest.raises(httpx.HTTPStatusError):  # the first child fails, the second is still asked
        await sync.refresh_policies()
    assert asked == [str(SYNC_A), str(SYNC_B)]


async def test_an_early_hello_still_gets_locks_once_the_session_is_confirmed(tmp_path: Path) -> None:
    bus, clock, confirmed = EventBus(), FakeClock(TIME), [False]
    sessions = FakeSessionInfo(active=1)
    gate = EnforcementGate(session_info=sessions)
    gate.attach(bus)
    gate.set_identity_check(lambda: confirmed[0])
    presenter = FakeLockPresenter()
    ctx = AgentContext(clock, TrustedTime(clock), tmp_path)
    coordinator = LockCoordinator(bus, ctx, presenter=presenter, gate=gate, session_info=sessions)
    await coordinator.start()
    try:
        await bus.publish(TrayConnected(2))  # another session: stays refused
        await bus.publish(TrayConnected(1))
        confirmed[0] = True
        await bus.publish(ActiveProfileChanged(CHILD_A, True))
        await bus.publish(LockRequested("quota_exhausted", "Parent"))
        assert [shown.reason_code for shown in presenter.shown] == ["quota_exhausted"]
        assert coordinator._session_id == 1
    finally:
        await coordinator.stop()


async def test_a_switch_during_the_account_lookup_is_not_paired_with_the_old_sid(tmp_path: Path) -> None:
    class Switching(FakeSessionInfo):
        def active_console_sid(self) -> str | None:
            self.set_active(2)
            return "S-1-5-21-test-1"

    class Profiles:
        def child_of(self, _sid: str) -> str | None:
            return CHILD_A

    bus, clock = EventBus(), FakeClock(TIME)
    ctx = AgentContext(clock, TrustedTime(clock), tmp_path)
    resolver = ProfileResolver(bus, ctx, sessions=Switching(active=1), profiles=Profiles(), retry_delays=(60.0,))
    await resolver.start()
    try:
        await resolver.wait_idle()
        assert not resolver.resolved and resolver.active_child is None
    finally:
        await resolver.stop()


async def test_turning_dns_enforcement_on_flushes_the_windows_cache(tmp_path: Path) -> None:
    flushes: list[int] = []
    clock = FakeClock(TIME)

    async def upstream(_ctx: object) -> None:
        return None

    guard = DnsGuard(
        EventBus(),
        AgentContext(clock, TrustedTime(clock), tmp_path),
        upstream=upstream,  # type: ignore[arg-type]
        flush_resolver=lambda: flushes.append(1),
    )
    guard.set_enforcing(False)
    guard.set_enforcing(True)
    async with asyncio.timeout(2):
        while not flushes:  # noqa: ASYNC110
            await asyncio.sleep(0.01)


async def test_the_same_child_confirmed_again_is_scanned_again(tmp_path: Path) -> None:
    bus, clock = EventBus(), FakeClock(TIME)
    scans: list[int] = []
    guard = AppGuard(
        bus,
        AgentContext(clock, TrustedTime(clock), tmp_path),
        monitor_factory=lambda _kind: FakeProcessMonitor(),
        hasher=FileHasher(),
        path_guard=SystemPathGuard(),
        gate=EnforcementGate(),
    )
    guard._request_scan = lambda: scans.append(1)  # type: ignore[method-assign]
    await bus.publish(ActiveProfileChanged(CHILD_A, True))
    scans.clear()
    await bus.publish(ActiveProfileChanged(CHILD_A, True))  # the new session of the same child
    assert scans == [1]


class Held(PolicyCache):
    """A cache whose floor file a scanner is holding."""

    held = True

    def read_floor(self) -> int | None:
        return None if Held.held else super().read_floor()


class HeldShared(EngineShared):
    def slot_for(self, child_id: str):  # type: ignore[no-untyped-def]
        verifier, _cache = super().slot_for(child_id)
        return verifier, Held(self.root / f"{child_id}.json")


async def test_a_policy_refused_for_a_held_floor_is_fetched_again(tmp_path: Path) -> None:
    Held.held = True
    shared = HeldShared(tmp_path)
    await shared.engine.start()
    try:
        await shared.switch(AN)
        await shared.receive(AN, 7)
        assert shared.rejected == [] and shared.engine.policy_versions()[AN] == 0
        Held.held = False
        await shared.receive(AN, 7)
        assert shared.engine.policy_versions()[AN] == 7
    finally:
        await shared.engine.stop()


async def test_one_bound_child_is_asked_only_when_behind(tmp_path: Path, outbox: Outbox) -> None:
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("policy"):
            asked.append(request.url.params["child_id"])
            return httpx.Response(404, json={"detail": "no_policy"})
        return httpx.Response(200, json={"server_time": TIME.isoformat(), "latest_policy_version": 0})

    def one() -> HeartbeatStatus:
        return HeartbeatStatus("IDLE", 0, {}, 0, frozenset(), policy_versions={str(SYNC_A): 0})

    sync, _bus, _clock = _make_sync(tmp_path, _http_client(handler), outbox, status=one)
    await sync.sync_once()
    assert asked == []
    await sync.refresh_policies()  # "no policy yet" is not a failed round
    assert asked == [str(SYNC_A)]


async def test_a_server_without_the_map_does_not_pause_a_shared_pc_for_ever(tmp_path: Path, outbox: Outbox) -> None:
    (tmp_path / "sync_state.json").write_text(
        '{"had_multiple_profiles": true, "contract_v2_seen": true, "first_unauthorized_at": null}', encoding="utf-8"
    )
    outbox.add(_event(SYNC_A))
    seen: list[tuple[str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path.rsplit("/", 1)[-1], request.content))
        if request.url.path.endswith("heartbeat"):
            return httpx.Response(200, json={"server_time": TIME.isoformat(), "latest_policy_version": 1})
        return httpx.Response(200, json={"accepted": [], "duplicate": [], "rejected": []})

    sync, _bus, _clock = _make_sync(tmp_path, _http_client(handler), outbox, status=two)
    await sync.sync_once()
    assert "events:batch" in [name for name, _ in seen]
    await sync.sync_once()
    assert b"policy_versions" not in [body for name, body in seen if name == "heartbeat"][-1]


async def test_the_waiting_tray_is_forgotten_when_it_is_no_longer_the_console(tmp_path: Path) -> None:
    bus, clock, confirmed = EventBus(), FakeClock(TIME), [False]
    sessions = FakeSessionInfo(active=1)
    gate = EnforcementGate(session_info=sessions)
    gate.attach(bus)
    gate.set_identity_check(lambda: confirmed[0])
    ctx = AgentContext(clock, TrustedTime(clock), tmp_path)
    coordinator = LockCoordinator(bus, ctx, presenter=FakeLockPresenter(), gate=gate, session_info=sessions)
    await coordinator.start()
    try:
        await bus.publish(TrayConnected(1))
        sessions.set_active(2)
        await bus.publish(ActiveProfileChanged(CHILD_B, True))
        assert coordinator._waiting_session is None
        await bus.publish(TrayConnected(2))
        assert coordinator._waiting_session == 2
        confirmed[0] = True
        await bus.publish(TrayConnected(2))  # accepted outright
        assert coordinator._waiting_session is None
    finally:
        await coordinator.stop()


async def test_the_meter_forgets_the_child_before_the_engine_announces_nobody(tmp_path: Path) -> None:
    calls: list[str] = []

    class Engine:
        def children(self) -> frozenset[str]:
            return frozenset({CHILD_A})

        async def remove_child(self, _child_id: str) -> None:
            calls.append("engine")

    class Meter:
        def forget_child(self, _child_id: str) -> None:
            calls.append("meter")

    outbox = Outbox(tmp_path / "outbox.db")

    async def clear(_child_id: str) -> None:
        return None

    removal = Deprovisioner(
        data_dir=tmp_path,
        profiles=ProfileStore(tmp_path / "profiles.json"),
        tombstone=DeprovisionStore(tmp_path / "deprovision.json"),
        outbox=outbox,
        engine=Engine(),
        meter=Meter(),
        clear_requests=clear,
        now=lambda: TIME,
    )
    try:
        await removal.deprovision(CHILD_A)
    finally:
        outbox.close()
    assert calls == ["meter", "engine"]
