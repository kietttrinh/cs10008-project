import asyncio
import hashlib
import re
import shutil
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_agent.modules import app_guard
from ogk_agent.modules.app_guard import AppGuard, FileHasher, SystemPathGuard, subject_for
from ogk_agent.modules.base import AgentContext, HealthReport
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.process_monitor import FakeProcessMonitor
from ogk_agent.platform.ports import ProcessMonitor, ProcessStart
from ogk_agent.service.bus_messages import (
    AppBlocked,
    BudgetExhausted,
    BudgetsChanged,
    ForegroundChanged,
    ForegroundReported,
    PolicyActivated,
    TrayConnected,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.policy import AppRule, Decision, Policy, Verdict, safe_default_policy
from structlog.testing import capture_logs


class ObservedMonitor(FakeProcessMonitor):
    """Acknowledge starts only after the guard finishes handling them."""

    def __init__(self) -> None:
        super().__init__()
        self.finished: asyncio.Queue[ProcessStart] = asyncio.Queue()
        self.scans: asyncio.Queue[list[ProcessStart]] = asyncio.Queue()
        self.start_count = 0

    async def start(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.start_count += 1
        await super().start()

    async def events(self) -> AsyncIterator[ProcessStart]:
        async for start in super().events():
            yield start
            self.finished.put_nowait(start)

    def running(self) -> list[ProcessStart]:
        snapshot = super().running()
        self.loop.call_soon_threadsafe(self.scans.put_nowait, snapshot)
        return snapshot


class Runtime:
    """Use the real bus and policy while keeping process control inside the fake."""

    def __init__(self, root: Path, monitor: ObservedMonitor) -> None:
        self.root = root
        self.monitor = monitor
        self.bus = EventBus()
        self.gate = EnforcementGate()
        self.gate.open()
        clock = FakeClock()
        self.ctx = AgentContext(clock, TrustedTime(clock), root)
        self.guard = self.build(lambda _kind: monitor)
        self.blocked: asyncio.Queue[AppBlocked] = asyncio.Queue()
        self.foreground: list[ForegroundChanged] = []
        self.bus.subscribe(AppBlocked, self.on_blocked)
        self.bus.subscribe(ForegroundChanged, self.on_foreground)

    def build(
        self,
        factory: Callable[[str], ProcessMonitor],
        provider: Callable[[], Policy | None] | None = None,
        hasher: FileHasher | None = None,
    ) -> AppGuard:
        return AppGuard(
            self.bus,
            self.ctx,
            monitor_factory=factory,
            gate=self.gate,
            hasher=hasher or FileHasher(),
            path_guard=SystemPathGuard(self.root / "Windows", (self.root / "OGK",)),
            policy_provider=provider,
        )

    async def on_blocked(self, event: AppBlocked) -> None:
        self.blocked.put_nowait(event)

    async def on_foreground(self, event: ForegroundChanged) -> None:
        self.foreground.append(event)

    def policy(self, *rules: AppRule, unknown_verdict: Verdict = Verdict.ALLOW) -> Policy:
        default = safe_default_policy(child_id="test", now=self.ctx.trusted_time.now())
        return replace(
            default, app_rules=rules, budgets={"games": 1}, category_verdicts={"uncategorized": unknown_verdict}
        )

    async def activate(self, *rules: AppRule, unknown_verdict: Verdict = Verdict.ALLOW) -> None:
        await self.bus.publish(PolicyActivated(self.policy(*rules, unknown_verdict=unknown_verdict)))
        await asyncio.wait_for(self.monitor.scans.get(), 3)

    def process(self, path: Path, *, pid: int = 100, started: float = 1.0, emit: bool = True) -> ProcessStart:
        start = ProcessStart(pid, path.name, started)
        self.monitor.paths[(pid, started)] = path
        if emit:
            self.monitor.emit(start)
        else:
            self.monitor.processes[pid] = start
        return start

    async def consumed(self, start: ProcessStart) -> None:
        assert await asyncio.wait_for(self.monitor.finished.get(), 3) == start


def rule(name: str, digest: str | None = None, verdict: Verdict = Verdict.BLOCK) -> AppRule:
    return AppRule("game-rule", "games", verdict, "Parent", digest, name)


@pytest.fixture
async def runtime(tmp_path: Path) -> AsyncIterator[Runtime]:
    runtime = Runtime(tmp_path, ObservedMonitor())
    await runtime.guard.start()
    try:
        yield runtime
    finally:
        await runtime.guard.stop()


async def test_f2_1_renamed_exe_matched_by_hash(runtime: Runtime) -> None:
    original = runtime.root / "notepad.exe"
    original.write_bytes(b"an executable image")
    renamed = Path(shutil.copyfile(original, runtime.root / "game.exe"))
    await runtime.activate(rule(original.name, hashlib.sha256(original.read_bytes()).hexdigest()))
    start = runtime.process(renamed)
    await runtime.consumed(start)
    assert runtime.monitor.terminated == [(start.pid, start.create_time)]
    assert runtime.blocked.get_nowait() == AppBlocked("notepad.exe", "games", "app_blocked", "Parent")


async def test_f2_2_never_kills_system_path(runtime: Runtime) -> None:
    await runtime.activate(rule("notepad.exe"))
    start = runtime.process(runtime.root / "Windows" / "System32" / "notepad.exe")
    await runtime.consumed(start)
    assert runtime.monitor.terminated == []
    assert runtime.blocked.empty()


async def test_f2_2_never_kills_ogk(runtime: Runtime) -> None:
    await runtime.activate(rule("agent.exe"))
    start = runtime.process(runtime.root / "OGK" / "agent.exe")
    await runtime.consumed(start)
    assert runtime.monitor.terminated == []
    assert runtime.blocked.empty()


async def test_f2_2_pid_reuse_not_killed(tmp_path: Path) -> None:
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    path = tmp_path / "game.exe"
    path.write_bytes(b"test")

    class ReplacingHasher(FileHasher):
        async def sha256(self, path: Path) -> str | None:
            digest = await super().sha256(path)
            if path.name == "game.exe":
                runtime.process(tmp_path / "new.exe", started=2.0)
            return digest

    guard = runtime.build(lambda _kind: monitor, hasher=ReplacingHasher())
    await guard.start()
    try:
        await runtime.activate(rule("game.exe"))
        start = runtime.process(path)
        await runtime.consumed(start)
        await runtime.consumed(ProcessStart(start.pid, "new.exe", 2.0))
        assert monitor.terminated == []
        assert runtime.blocked.empty()
    finally:
        await guard.stop()


async def test_nt4_every_kill_is_explained(runtime: Runtime) -> None:
    await runtime.activate(rule("game.exe"), rule("friend.exe"))
    first = runtime.process(runtime.root / "game.exe")
    second = runtime.process(runtime.root / "friend.exe", pid=101)
    await runtime.consumed(first)
    await runtime.consumed(second)
    assert runtime.monitor.terminated == [(first.pid, first.create_time), (second.pid, second.create_time)]
    assert [runtime.blocked.get_nowait() for _ in range(2)] == [
        AppBlocked("game.exe", "games", "app_blocked", "Parent"),
        AppBlocked("friend.exe", "games", "app_blocked", "Parent"),
    ]
    assert runtime.blocked.empty()


async def test_nt1_no_kill_when_gate_closed(runtime: Runtime) -> None:
    runtime.gate.close()
    await runtime.activate(rule("game.exe"))
    with capture_logs() as logs:
        start = runtime.process(runtime.root / "game.exe")
        await runtime.consumed(start)
    assert any(log.get("reason_code") == "app_blocked" and log["log_level"] == "debug" for log in logs)
    assert runtime.monitor.terminated == []
    assert runtime.blocked.empty()
    runtime.gate.open()
    allowed = runtime.process(runtime.root / "editor.exe", pid=101)
    await runtime.consumed(allowed)
    assert runtime.monitor.terminated == []
    await runtime.bus.publish(BudgetsChanged(frozenset()))
    assert await asyncio.wait_for(runtime.blocked.get(), 3) == AppBlocked("game.exe", "games", "app_blocked", "Parent")
    assert runtime.monitor.terminated == [(start.pid, start.create_time)]


async def test_nt1_blocked_app_started_before_the_tray_is_ended_when_the_tray_connects(runtime: Runtime) -> None:
    """The gate opens later: a blocked app that was left alone while it was closed must now be ended."""
    runtime.gate.close()
    await runtime.activate(rule("game.exe"))
    start = runtime.process(runtime.root / "game.exe")
    await runtime.consumed(start)
    assert runtime.monitor.terminated == []
    runtime.gate.open()
    await runtime.bus.publish(TrayConnected(1))
    assert await asyncio.wait_for(runtime.blocked.get(), 3) == AppBlocked("game.exe", "games", "app_blocked", "Parent")
    assert runtime.monitor.terminated == [(start.pid, start.create_time)]


async def test_f2_2_blocked_app_event_and_subject_sanitised(runtime: Runtime) -> None:
    await runtime.activate(unknown_verdict=Verdict.BLOCK)
    start = runtime.process(runtime.root / "gâmé! one.exe")
    await runtime.consumed(start)
    assert runtime.blocked.get_nowait() == AppBlocked("gm one.exe", "uncategorized", "category_blocked", "OGK")


async def test_f2_2_scan_running_on_policy(runtime: Runtime) -> None:
    start = runtime.process(runtime.root / "game.exe", emit=False)
    await runtime.activate(rule("game.exe"))
    assert await asyncio.wait_for(runtime.blocked.get(), 3) == AppBlocked("game.exe", "games", "app_blocked", "Parent")
    assert runtime.monitor.terminated == [(start.pid, start.create_time)]


@pytest.mark.parametrize("message", [BudgetsChanged(frozenset({"games"})), BudgetExhausted("games")])
async def test_f2_2_scan_on_budget_exhausted(runtime: Runtime, message: BudgetsChanged | BudgetExhausted) -> None:
    await runtime.activate(rule("game.exe", verdict=Verdict.LIMIT))
    start = runtime.process(runtime.root / "game.exe")
    await runtime.consumed(start)
    assert runtime.monitor.terminated == []
    await runtime.bus.publish(message)
    assert await asyncio.wait_for(runtime.blocked.get(), 3) == AppBlocked(
        "game.exe", "games", "budget_exhausted", "OGK"
    )
    assert runtime.monitor.terminated == [(start.pid, start.create_time)]


async def test_f2_2_large_file_by_name(runtime: Runtime, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_guard, "_MAX_HASH_BYTES", 4)
    path = runtime.root / "game.exe"
    path.write_bytes(b"oversize")
    await runtime.activate(rule("game.exe", "a" * 64))
    await runtime.consumed(runtime.process(path))
    assert runtime.blocked.get_nowait() == AppBlocked("game.exe", "games", "app_blocked", "Parent")


@pytest.mark.parametrize("fails_at_start", [True, False])
async def test_f2_2_fallback_to_polling(tmp_path: Path, fails_at_start: bool) -> None:
    class WmiMonitor(FakeProcessMonitor):
        kind = "wmi"

        async def start(self) -> None:
            await super().start()
            if fails_at_start:
                raise RuntimeError("watcher unavailable")

    class PollMonitor(FakeProcessMonitor):
        kind = "poll"

    wmi = WmiMonitor()
    poll = PollMonitor()
    calls: list[str] = []

    def factory(kind: str) -> ProcessMonitor:
        calls.append(kind)
        return wmi if kind == "wmi" else poll

    guard = Runtime(tmp_path, ObservedMonitor()).build(factory)
    try:
        if fails_at_start:
            with pytest.raises(RuntimeError, match="watcher unavailable"):
                await guard.start()
        else:
            await guard.start()
            wmi.set_healthy(False)
        assert await guard.health() == HealthReport(False, "monitor_failed", "monitor=wmi")
        await guard.stop()
        await guard.stop()
        await guard.start()
        assert await guard.health() == HealthReport(True, "ok", "monitor=poll")
        assert calls == ["wmi", "poll"]
    finally:
        await guard.stop()


async def test_f1_6_foreground_category_by_hash(runtime: Runtime) -> None:
    old = runtime.root / "old" / "game.exe"
    old.parent.mkdir()
    old.write_bytes(b"old game")
    current = runtime.root / "game.exe"
    current.write_bytes(b"new game")
    await runtime.activate(rule("other-name.exe", hashlib.sha256(current.read_bytes()).hexdigest(), Verdict.ALLOW))
    runtime.process(current, pid=101, started=2.0, emit=False)
    runtime.process(old, started=1.0, emit=False)
    await runtime.bus.publish(ForegroundReported("GAME.EXE"))
    await runtime.bus.publish(ForegroundReported("absent.exe"))
    assert runtime.foreground == [
        ForegroundChanged("GAME.EXE", "games"),
        ForegroundChanged("absent.exe", "uncategorized"),
    ]


async def test_start_stop_idempotent_and_restart_safe(runtime: Runtime) -> None:
    await runtime.guard.start()
    assert runtime.monitor.start_count == 1
    await runtime.guard.stop()
    await runtime.guard.stop()
    await runtime.bus.publish(ForegroundReported("game.exe"))
    assert runtime.foreground == []
    await runtime.guard.start()
    await runtime.bus.publish(ForegroundReported("game.exe"))
    assert runtime.foreground == [ForegroundChanged("game.exe", "uncategorized")]
    assert runtime.monitor.start_count == 2


@given(st.text(max_size=500), st.one_of(st.none(), st.text(max_size=500)))
def test_subject_for_always_matches_event_pattern(exe: str, name: str | None) -> None:
    matched_rule = rule(name) if name is not None else None
    assert re.fullmatch(r"[A-Za-z0-9._\- ]{1,253}", subject_for(matched_rule, exe))


def test_subject_for_decision_without_a_rule_sanitises_and_bounds_the_exe_name() -> None:
    decision = Decision(Verdict.BLOCK, "category_blocked", "Parent", "policy")
    assert subject_for(decision, "é!&") == "unknown"
    assert subject_for(decision, "&" + "a" * 400) == "a" * 253


async def test_a_failed_termination_does_not_publish_a_block(runtime: Runtime, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, float]] = []

    def refuse(pid: int, create_time: float) -> bool:
        calls.append((pid, create_time))
        return False

    monkeypatch.setattr(runtime.monitor, "terminate", refuse)
    await runtime.activate(rule("game.exe"))
    start = runtime.process(runtime.root / "game.exe")
    await runtime.consumed(start)
    assert calls == [(start.pid, start.create_time)]
    assert runtime.blocked.empty()


async def test_coalesces_policy_and_budget_updates(tmp_path: Path) -> None:
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    hashing = asyncio.Event()
    resume = asyncio.Event()

    class PausingHasher(FileHasher):
        async def sha256(self, path: Path) -> str | None:
            hashing.set()
            await resume.wait()
            return await super().sha256(path)

    guard = runtime.build(lambda _kind: monitor, hasher=PausingHasher())
    await guard.start()
    try:
        runtime.process(tmp_path / "game.exe", emit=False)
        await runtime.activate(rule("game.exe", verdict=Verdict.LIMIT))
        await asyncio.wait_for(hashing.wait(), 3)
        await runtime.bus.publish(BudgetExhausted("games"))
        await runtime.bus.publish(BudgetsChanged(frozenset({"games"})))
        await runtime.bus.publish(PolicyActivated(runtime.policy(rule("game.exe", verdict=Verdict.LIMIT))))
        assert monitor.scans.empty()
        resume.set()
        assert (await asyncio.wait_for(runtime.blocked.get(), 3)).reason_code == "budget_exhausted"
        assert await asyncio.wait_for(monitor.scans.get(), 3) == []
        assert monitor.terminated == [(100, 1.0)]
        assert monitor.scans.empty()
    finally:
        await guard.stop()


async def test_stop_can_be_called_by_a_block_subscriber(runtime: Runtime) -> None:
    stopped = asyncio.Event()
    await runtime.activate(rule("game.exe"))

    async def on_blocked(_event: AppBlocked) -> None:
        await runtime.guard.stop()
        stopped.set()

    runtime.bus.subscribe(AppBlocked, on_blocked)
    runtime.process(runtime.root / "game.exe")
    await asyncio.wait_for(stopped.wait(), 1)
    assert not (await runtime.guard.health()).ok
    assert not runtime.monitor.healthy()
