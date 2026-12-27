"""The rule log, AppGuard and reporting on a shared PC.

Owner: SV-Client · Task: T-084
"""

import asyncio
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from ogk_agent.modules.dns_guard.pipeline import Verdict as DnsVerdict
from ogk_agent.modules.domain_query_usage import DomainQueryUsage
from ogk_agent.modules.lock_coordinator import LockState
from ogk_agent.modules.profile_scope import ProfileScope
from ogk_agent.modules.reporting_gate import ReportingGate
from ogk_agent.modules.rule_changes import RuleChangeRecorder
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    BudgetExhausted,
    BudgetsChanged,
    ChildRequested,
    DomainBlocked,
    ForegroundChanged,
    ForegroundReported,
    GraceStarted,
    PolicyActivated,
    TrayLost,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.profile_wiring import block_publisher
from ogk_agent.store.rule_changes import RuleChangeStore
from ogk_core.domain.policy import Policy
from ogk_core.domain.usage_buckets import BucketContext, ClosedBucket
from ogk_core.protocol import ipc

from apps.agent.tests.modules.test_app_guard import ObservedMonitor, Runtime, rule
from apps.agent.tests.modules.test_lock_coordinator import Harness as LockHarness
from apps.agent.tests.modules.test_policy_engine import EngineSetup
from apps.agent.tests.modules.test_tray_bridge import CHILD, OTHER, Harness, closed
from apps.agent.tests.service.test_dns_guard_policy_wiring import make_policy

AN, MINH = "child-an", "child-minh"


def test_scope_keeps_the_same_child_and_refuses_the_others() -> None:
    scope = ProfileScope()
    assert scope.accepts(AN)  # not told yet: the single child of an older pairing
    scope.learn(AN)
    assert not scope.switch(ActiveProfileChanged(AN, True))
    assert scope.switch(ActiveProfileChanged(MINH, True))
    assert scope.accepts(MINH) and scope.accepts(None) and not scope.accepts(AN)
    assert scope.switch(ActiveProfileChanged(None, True))
    assert not scope.accepts(AN)


async def test_rule_log_is_kept_per_child(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    recorder = RuleChangeRecorder(
        setup.bus, setup.ctx, store_for=lambda child: RuleChangeStore(tmp_path / f"{child}.jsonl")
    )
    now = setup.clock.wall()
    base = _policy(AN, 10, now)
    await setup.bus.publish(PolicyActivated(base))
    await setup.bus.publish(PolicyActivated(_policy(MINH, 2, now)))
    an = RuleChangeStore(tmp_path / f"{AN}.jsonl").load()
    minh = RuleChangeStore(tmp_path / f"{MINH}.jsonl").load()
    assert an is not None and minh is not None
    assert (an.processed_version, minh.processed_version) == (10, 2)
    assert recorder.read(None) == ()  # nobody is at the PC: no log to show
    assert [item["action_code"] for item in recorder.read(MINH)] == ["policy.first_applied"]


def _policy(child_id: str, version: int, now: object) -> Policy:
    from ogk_core.domain.policy import safe_default_policy

    return replace(safe_default_policy(child_id=child_id, now=now), version=version)  # type: ignore[arg-type]


async def test_app_guard_forgets_the_rules_and_budgets_of_the_previous_child(tmp_path: Path) -> None:
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    guard = runtime.guard
    await guard.start()
    try:
        game = tmp_path / "game.exe"
        game.write_bytes(b"image")
        await runtime.bus.publish(PolicyActivated(_child_policy(runtime, AN, rule("game.exe"))))
        await asyncio.wait_for(monitor.scans.get(), 3)
        ended = runtime.process(tmp_path / "game.exe", pid=7)
        await runtime.consumed(ended)
        blocked = await runtime.next_blocked()
        assert blocked.child_id == AN and blocked.policy_id
        monitor.terminated.clear()
        await runtime.bus.publish(ActiveProfileChanged(MINH, True))
        # A late announcement and a late budget of An must not come back.
        await runtime.bus.publish(PolicyActivated(_child_policy(runtime, AN, rule("game.exe"))))
        await runtime.bus.publish(BudgetExhausted("games", child_id=AN))
        await runtime.bus.publish(BudgetsChanged(frozenset({"games"}), child_id=AN))
        start = runtime.process(game)
        await runtime.consumed(start)
        assert monitor.terminated == []
        assert guard._budgets.exhausted == frozenset()  # type: ignore[attr-defined]
        await runtime.bus.publish(ActiveProfileChanged(None, True))
        await runtime.bus.publish(PolicyActivated(_child_policy(runtime, MINH, rule("game.exe"))))
        assert guard._policy is None  # type: ignore[attr-defined]
    finally:
        await guard.stop()


async def test_foreground_category_of_the_previous_child_is_not_reported(tmp_path: Path) -> None:
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)

    class Switching(type(runtime.guard)):  # type: ignore[misc]
        async def _foreground_category(self, *args: object) -> str:
            category = await super()._foreground_category(*args)
            await runtime.bus.publish(ActiveProfileChanged(MINH, True))
            return category

    runtime.guard.__class__ = Switching
    await runtime.guard.start()
    try:
        await runtime.bus.publish(PolicyActivated(_child_policy(runtime, AN, rule("game.exe"))))
        seen: list[ForegroundChanged] = []

        async def record(event: ForegroundChanged) -> None:
            seen.append(event)

        runtime.bus.subscribe(ForegroundChanged, record)
        await runtime.bus.publish(ForegroundReported("game.exe"))
        assert seen == []
    finally:
        await runtime.guard.stop()


def _child_policy(runtime: Runtime, child_id: str, app: object) -> Policy:
    return replace(runtime.policy(app), child_id=child_id)  # type: ignore[arg-type]


async def test_background_tray_cannot_affect_active_child(tmp_path: Path) -> None:
    """A tray left in another session reports input and apps: none of it reaches the bus."""
    harness = Harness(tmp_path)
    await harness.bridge.start()
    try:
        client = await harness.tray()
        harness.sessions.set_active(OTHER)  # fast user switch; this tray is now in the background
        client.client_send_message(ipc.InputActivity(idle_sec=0))
        client.client_send_message(ipc.ForegroundApp(exe="game.exe"))
        await closed(client)
        other = harness.open_pipe(CHILD, CHILD)  # and it cannot simply connect again
        await closed(other)
        published = [harness.events.get_nowait() for _ in range(harness.events.qsize())]
        assert [type(event) for event in published] == [TrayLost]
    finally:
        await harness.bridge.stop()


async def test_the_bridge_ignores_the_previous_childs_policy(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    await harness.bridge.start()
    try:
        client = await harness.tray()
        await harness.bus.publish(ActiveProfileChanged(MINH, True))
        await harness.bus.publish(PolicyActivated(replace(make_policy(), child_id=AN, set_by_display="An's mum")))
        await harness.bus.publish(GraceStarted(60, "quota_exhausted"))
        while not isinstance(message := await client.next_message(), ipc.GraceStart):
            pass
        assert message.decision.set_by == ""
    finally:
        await harness.bridge.stop()


async def test_a_switch_takes_the_lock_screen_of_the_previous_child_down(tmp_path: Path) -> None:
    lock = LockHarness(tmp_path)
    await lock.coordinator.start()
    try:
        await lock.bus.publish(ActiveProfileChanged(AN, True))
        await lock.lock("parent_lock")
        assert lock.coordinator.state is not LockState.UNLOCKED
        await lock.bus.publish(ActiveProfileChanged(MINH, True))
        assert lock.coordinator.state is LockState.UNLOCKED
        assert lock.presenter.calls[-1][0] == "clear"
    finally:
        await lock.coordinator.stop()


async def test_reporting_follows_the_child_even_to_a_lower_policy_version(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    usage = DomainQueryUsage(setup.bus, setup.ctx, ReportingGate(setup.bus, setup.clock.monotonic), list)
    now = setup.clock.wall()
    await setup.bus.publish(PolicyActivated(_policy(AN, 10, now)))
    await setup.bus.publish(ActiveProfileChanged(MINH, True))
    await setup.bus.publish(PolicyActivated(_policy(AN, 11, now)))  # late announcement of An
    assert usage._context is None
    await setup.bus.publish(PolicyActivated(_policy(MINH, 2, now)))
    assert usage._context is not None and usage._context.child_id == MINH
    await setup.bus.publish(ActiveProfileChanged(None, True))
    assert usage._context is None and usage.admit() is None


async def test_a_request_carries_the_child_at_the_console_or_none(tmp_path: Path) -> None:
    active: list[str | None] = [AN]
    harness = Harness(tmp_path, child_at_console=lambda: active[0])
    await harness.bridge.start()
    try:
        client = await harness.tray()
        request = ipc.ChildRequest(kind="more_time", subject="", minutes=15, reason="homework")
        client.client_send_message(request)
        event = await harness.event()
        assert isinstance(event, ChildRequested) and event.child_id == AN
        active[0] = None  # a parent, or nobody known yet
        client.client_send_message(request)  # still delivered, so that it can be refused
        event = await harness.event()
        assert isinstance(event, ChildRequested) and event.child_id is None
    finally:
        await harness.bridge.stop()


async def test_two_children_with_unrelated_versions_and_a_purge_of_one(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    usage = DomainQueryUsage(setup.bus, setup.ctx, ReportingGate(setup.bus, setup.clock.monotonic), list)
    now = setup.clock.wall()
    await setup.bus.publish(PolicyActivated(_policy(AN, 10, now)))
    await setup.bus.publish(PolicyActivated(_policy(MINH, 2, now)))
    assert usage._context is not None and usage._context.child_id == MINH
    usage._pending = [_row(AN, now), _row(MINH, now)]
    epoch = usage._purge_epoch
    usage.discard(AN)
    assert [row.context.child_id for row in usage._pending] == [MINH]
    assert usage._purge_epoch == epoch  # Minh's lookups in flight still count
    usage.discard()
    assert usage._pending == []


def _row(child_id: str, start: datetime) -> ClosedBucket:
    return ClosedBucket(BucketContext(child_id, "policy", "UTC"), "news.example", start, 60)


async def test_a_dns_block_notice_names_the_child_and_policy(tmp_path: Path) -> None:
    bus = EventBus()
    seen: list[DomainBlocked] = []

    async def record(event: DomainBlocked) -> None:
        seen.append(event)

    bus.subscribe(DomainBlocked, record)
    publish = block_publisher(bus, lambda: (AN, "policy-1"))
    publish("game.test", DnsVerdict(True, "domain_blocked", "Parent", rule_suffix="game.test", category="games"))
    await asyncio.sleep(0.01)
    assert [(event.child_id, event.policy_id) for event in seen] == [(AN, "policy-1")]
