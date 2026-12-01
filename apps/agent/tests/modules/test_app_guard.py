import asyncio
import hashlib
import re
import shutil
import threading
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_agent.modules import app_guard
from ogk_agent.modules.app_guard import AppGuard, FileHasher, SystemPathGuard, subject_for
from ogk_agent.modules.base import AgentContext, HealthReport
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.process_monitor import FakeProcessMonitor
from ogk_agent.platform.fake.session import FakeSessionInfo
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

CHILD_SESSION = 1
CHILD_USER = r"PC\kid"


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
        self.sessions = FakeSessionInfo(active=CHILD_SESSION)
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
        **options: Any,
    ) -> AppGuard:
        options.setdefault("session_info", self.sessions)
        return AppGuard(
            self.bus,
            self.ctx,
            monitor_factory=factory,
            gate=self.gate,
            hasher=hasher or FileHasher(),
            path_guard=SystemPathGuard(self.root / "Windows", (self.root / "OGK",)),
            policy_provider=provider,
            **options,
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

    def process(
        self,
        path: Path,
        *,
        pid: int = 100,
        started: float = 1.0,
        emit: bool = True,
        session_id: int | None = CHILD_SESSION,
        user: str | None = CHILD_USER,
    ) -> ProcessStart:
        start = ProcessStart(pid, path.name, started, session_id, user)
        self.monitor.paths[(pid, started)] = path
        if emit:
            self.monitor.emit(start)
        else:
            self.monitor.processes[pid] = start
        return start

    async def next_blocked(self) -> AppBlocked:
        """AppBlocked is published after the lock is released, so wait for it instead of peeking."""
        return await asyncio.wait_for(self.blocked.get(), 3)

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
    assert await runtime.next_blocked() == AppBlocked("notepad.exe", "games", "app_blocked", "Parent")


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
        await runtime.consumed(ProcessStart(start.pid, "new.exe", 2.0, CHILD_SESSION, CHILD_USER))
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
    assert [await runtime.next_blocked() for _ in range(2)] == [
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
    assert await runtime.next_blocked() == AppBlocked("gm one.exe", "uncategorized", "category_blocked", "OGK")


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
    assert await runtime.next_blocked() == AppBlocked("game.exe", "games", "app_blocked", "Parent")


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


@pytest.mark.parametrize("failure", [RuntimeError, asyncio.CancelledError])
@pytest.mark.parametrize("stop_also_fails", [False, True])
async def test_f2_2_a_failed_start_leaves_no_monitor_behind(
    tmp_path: Path, failure: type[BaseException], stop_also_fails: bool
) -> None:
    """A second start() without a stop() must really start again, on the polling monitor."""

    class BrokenWmiMonitor(FakeProcessMonitor):
        kind = "wmi"
        stop_count = 0

        async def start(self) -> None:
            raise failure("watcher unavailable")

        async def stop(self) -> None:
            self.stop_count += 1
            if stop_also_fails:
                raise OSError("nothing to stop")

    class PollMonitor(FakeProcessMonitor):
        kind = "poll"

    wmi = BrokenWmiMonitor()
    poll = PollMonitor()
    guard = Runtime(tmp_path, ObservedMonitor()).build(lambda kind: wmi if kind == "wmi" else poll)
    try:
        with pytest.raises(failure, match="watcher unavailable"):
            await guard.start()
        assert wmi.stop_count == 1
        assert await guard.health() == HealthReport(False, "monitor_failed", "monitor=wmi")
        await guard.start()
        assert poll.healthy()
        assert await guard.health() == HealthReport(True, "ok", "monitor=poll")
    finally:
        await guard.stop()
    assert wmi.stop_count == 1


@pytest.mark.parametrize("stop_first", [True, False])
async def test_f2_2_an_interrupted_cleanup_is_finished_later(tmp_path: Path, stop_first: bool) -> None:
    """A second cancellation during the cleanup must not make the guard forget the monitor.

    The next `stop()`, or a `start()` that comes without one, finishes the cleanup.
    """

    class StuckStopMonitor(FakeProcessMonitor):
        kind = "wmi"

        def __init__(self) -> None:
            super().__init__()
            self.stop_count = 0
            self.stopping = asyncio.Event()

        async def start(self) -> None:
            raise RuntimeError("watcher unavailable")

        async def stop(self) -> None:
            self.stop_count += 1
            if self.stop_count == 1:
                self.stopping.set()
                await asyncio.Event().wait()  # never finishes: the caller has to cancel it

    class PollMonitor(FakeProcessMonitor):
        kind = "poll"

    wmi = StuckStopMonitor()
    poll = PollMonitor()
    guard = Runtime(tmp_path, ObservedMonitor()).build(lambda kind: wmi if kind == "wmi" else poll)
    try:
        starting = asyncio.create_task(guard.start())
        await asyncio.wait_for(wmi.stopping.wait(), 3)
        starting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await starting
        assert await guard.health() == HealthReport(False, "monitor_failed", "monitor=wmi")
        if stop_first:
            await guard.stop()
            assert wmi.stop_count == 2
        await guard.start()
        assert wmi.stop_count == 2
        assert poll.healthy()
    finally:
        await guard.stop()
    assert wmi.stop_count == 2


async def test_f2_2_a_failing_policy_provider_leaves_no_monitor_behind(tmp_path: Path) -> None:
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    answers: list[Exception | None] = [OSError("policy store unreadable"), None]

    def provider() -> Policy | None:
        if (answer := answers.pop(0)) is not None:
            raise answer
        return None

    guard = runtime.build(lambda _kind: monitor, provider=provider)
    try:
        with pytest.raises(OSError, match="policy store unreadable"):
            await guard.start()
        assert not monitor.healthy()
        await guard.start()
        assert await guard.health() == HealthReport(True, "ok", "monitor=fake")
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


FOREIGN_OWNERS = [
    pytest.param(2, CHILD_USER, id="other-session"),
    pytest.param(CHILD_SESSION, r"NT AUTHORITY\SYSTEM", id="service-account"),
]


@pytest.mark.parametrize(("session_id", "user"), FOREIGN_OWNERS)
async def test_f1_6_foreground_category_comes_from_the_childs_process(
    runtime: Runtime, session_id: int, user: str
) -> None:
    """A newer process with the same name that is not the child's must not pick the budget."""
    mine = runtime.root / "mine" / "game.exe"
    mine.parent.mkdir()
    mine.write_bytes(b"the child's program")
    foreign = runtime.root / "game.exe"
    foreign.write_bytes(b"somebody else's game")
    await runtime.activate(
        AppRule("mine", "study", Verdict.ALLOW, "Parent", hashlib.sha256(mine.read_bytes()).hexdigest(), "a.exe"),
        rule("b.exe", hashlib.sha256(foreign.read_bytes()).hexdigest(), Verdict.ALLOW),
    )
    runtime.process(mine, pid=100, started=1.0, emit=False)
    runtime.process(foreign, pid=101, started=2.0, emit=False, session_id=session_id, user=user)
    await runtime.bus.publish(ForegroundReported("game.exe"))
    assert runtime.foreground == [ForegroundChanged("game.exe", "study")]


@pytest.mark.parametrize(("session_id", "user"), FOREIGN_OWNERS)
async def test_f1_6_foreground_name_with_only_a_foreign_process_is_uncategorized(
    runtime: Runtime, session_id: int, user: str
) -> None:
    foreign = runtime.root / "game.exe"
    foreign.write_bytes(b"somebody else's game")
    await runtime.activate(rule("b.exe", hashlib.sha256(foreign.read_bytes()).hexdigest(), Verdict.ALLOW))
    runtime.process(foreign, emit=False, session_id=session_id, user=user)
    await runtime.bus.publish(ForegroundReported("game.exe"))
    assert runtime.foreground == [ForegroundChanged("game.exe", "uncategorized")]


async def test_f1_6_foreground_category_uses_the_policy_it_started_with(tmp_path: Path) -> None:
    """The policy can be replaced while the file is hashed: one answer must rest on one policy."""
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    path = tmp_path / "game.exe"
    path.write_bytes(b"a game")

    class ReplacingPolicyHasher(FileHasher):
        replace_now = False

        async def sha256(self, path: Path) -> str | None:
            digest = await super().sha256(path)
            if self.replace_now:
                self.replace_now = False
                await runtime.bus.publish(PolicyActivated(runtime.policy()))
            return digest

    hasher = ReplacingPolicyHasher()
    guard = runtime.build(lambda _kind: monitor, hasher=hasher)
    await guard.start()
    try:
        await runtime.activate(rule("game.exe", verdict=Verdict.ALLOW))
        runtime.process(path, emit=False)
        hasher.replace_now = True
        await runtime.bus.publish(ForegroundReported("game.exe"))
        assert runtime.foreground == [ForegroundChanged("game.exe", "games")]
    finally:
        await guard.stop()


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
        # The first scan decided with the policy it started with (the app is only limited), so it
        # ends nothing. The three updates that arrived meanwhile produce exactly ONE follow-up scan.
        assert (await asyncio.wait_for(runtime.blocked.get(), 3)).reason_code == "budget_exhausted"
        assert await asyncio.wait_for(monitor.scans.get(), 3) == [ProcessStart(100, "game.exe", 1.0, 1, CHILD_USER)]
        assert monitor.terminated == [(100, 1.0)]
        await asyncio.sleep(0.05)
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


async def test_f2_1_blocked_game_renamed_to_a_critical_name_is_still_ended(runtime: Runtime) -> None:
    """The critical-name list protects Windows files only, not a user's copy called explorer.exe."""
    original = runtime.root / "notepad.exe"
    original.write_bytes(b"an executable image")
    decoy = runtime.root / "Users" / "kid" / "explorer.exe"
    decoy.parent.mkdir(parents=True)
    shutil.copyfile(original, decoy)
    await runtime.activate(rule("notepad.exe", hashlib.sha256(original.read_bytes()).hexdigest()))
    start = runtime.process(decoy)
    await runtime.consumed(start)
    assert runtime.monitor.terminated == [(start.pid, start.create_time)]
    assert (await asyncio.wait_for(runtime.blocked.get(), 3)).set_by == "Parent"


@pytest.mark.parametrize(
    ("session_id", "user"),
    [
        pytest.param(2, CHILD_USER, id="other-session"),
        pytest.param(0, CHILD_USER, id="session-zero"),
        pytest.param(CHILD_SESSION, r"NT AUTHORITY\SYSTEM", id="system"),
        pytest.param(CHILD_SESSION, "system", id="system-without-prefix"),
        pytest.param(CHILD_SESSION, r"nt authority\local service", id="local-service-lowercase"),
        pytest.param(CHILD_SESSION, "NETWORK SERVICE", id="network-service-without-prefix"),
        pytest.param(None, CHILD_USER, id="unknown-session"),
        pytest.param(CHILD_SESSION, None, id="unknown-user"),
    ],
)
async def test_b2_only_the_childs_own_processes_are_ended(
    runtime: Runtime, session_id: int | None, user: str | None
) -> None:
    await runtime.activate(rule("game.exe"))
    with capture_logs() as logs:
        start = runtime.process(runtime.root / "game.exe", session_id=session_id, user=user)
        await runtime.consumed(start)
    assert runtime.monitor.terminated == []
    assert runtime.blocked.empty()
    # The decision is still made and recorded, as codes only (the user name is personal data).
    assert any(log.get("reason_code") == "app_blocked" and log["log_level"] == "debug" for log in logs)
    assert all(user is None or user not in str(log) for log in logs)


async def test_b2_a_child_process_is_ended_and_a_decoy_in_another_session_is_not(runtime: Runtime) -> None:
    await runtime.activate(rule("game.exe"))
    parent = runtime.process(runtime.root / "game.exe", pid=100, session_id=2, user=r"PC\parent")
    await runtime.consumed(parent)
    child = runtime.process(runtime.root / "game.exe", pid=101)
    await runtime.consumed(child)
    assert runtime.monitor.terminated == [(child.pid, child.create_time)]


async def test_b2_nothing_is_ended_when_nobody_is_at_the_console(runtime: Runtime) -> None:
    await runtime.activate(rule("game.exe"))
    runtime.sessions.set_active(None)
    start = runtime.process(runtime.root / "game.exe")
    await runtime.consumed(start)
    assert runtime.monitor.terminated == []


async def test_b2_the_console_session_is_read_when_the_process_is_ended(runtime: Runtime) -> None:
    """Fast user switching: the child's session is no longer the active one, so nothing is ended."""
    await runtime.activate(rule("game.exe"))
    runtime.sessions.set_active(3)
    start = runtime.process(runtime.root / "game.exe", session_id=CHILD_SESSION)
    await runtime.consumed(start)
    assert runtime.monitor.terminated == []
    runtime.sessions.set_active(CHILD_SESSION)
    await runtime.bus.publish(BudgetsChanged(frozenset()))
    assert await asyncio.wait_for(runtime.blocked.get(), 3) == AppBlocked("game.exe", "games", "app_blocked", "Parent")


async def test_b2_without_session_information_scoping_is_off(tmp_path: Path) -> None:
    """Unit-test convenience only: production always passes the session lookup (see test_agent)."""
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    guard = runtime.build(lambda _kind: monitor, session_info=None)
    await guard.start()
    try:
        await runtime.activate(rule("game.exe"))
        start = runtime.process(tmp_path / "game.exe", session_id=None, user=None)
        await runtime.consumed(start)
        assert monitor.terminated == [(start.pid, start.create_time)]
    finally:
        await guard.stop()


async def test_s5_a_process_the_monitor_never_reported_is_ended_by_the_periodic_scan(tmp_path: Path) -> None:
    """A lost or flooded WMI event must not leave a blocked app alive until the next policy change."""
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    guard = runtime.build(lambda _kind: monitor, rescan_interval_sec=0.05)
    await guard.start()
    try:
        await runtime.activate(rule("game.exe"))
        start = runtime.process(tmp_path / "game.exe", emit=False)  # the monitor never tells the guard
        assert await asyncio.wait_for(runtime.blocked.get(), 3) == AppBlocked(
            "game.exe", "games", "app_blocked", "Parent"
        )
        assert monitor.terminated == [(start.pid, start.create_time)]
    finally:
        await guard.stop()


async def test_s5_without_the_periodic_scan_a_lost_start_stays_alive(runtime: Runtime) -> None:
    """Control for the test above: with the default 60 s interval nothing happens within the test."""
    await runtime.activate(rule("game.exe"))
    runtime.process(runtime.root / "game.exe", emit=False)
    await asyncio.sleep(0.2)
    assert runtime.monitor.terminated == []


@pytest.mark.parametrize("interval", [0, -1, float("inf"), float("nan")])
def test_s5_the_rescan_interval_must_be_positive_and_finite(tmp_path: Path, interval: float) -> None:
    with pytest.raises(ValueError, match="rescan_interval_sec"):
        Runtime(tmp_path, ObservedMonitor()).build(lambda _kind: FakeProcessMonitor(), rescan_interval_sec=interval)


class HangingHasher(FileHasher):
    """A hasher whose read of `slow.exe` never returns until released (a dead network share)."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.release = threading.Event()

    def _hash_file(self, path: Path) -> str | None:
        if path.name == "slow.exe":
            self.release.wait(10)
        return super()._hash_file(path)


async def test_s6_one_hung_file_does_not_stop_the_next_start_from_being_ended(tmp_path: Path) -> None:
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    hasher = HangingHasher(hash_timeout_sec=0.05)
    guard = runtime.build(lambda _kind: monitor, hasher=hasher)
    await guard.start()
    try:
        await runtime.activate(rule("game.exe"))
        with capture_logs() as logs:
            slow = runtime.process(tmp_path / "slow.exe", pid=100)
            await runtime.consumed(slow)
        assert any(log["event"] == "hash_timeout" for log in logs)
        game = runtime.process(tmp_path / "game.exe", pid=101)
        await runtime.consumed(game)
        assert monitor.terminated == [(game.pid, game.create_time)]
    finally:
        hasher.release.set()
        await guard.stop()


async def test_s6_a_scan_can_end_a_process_while_another_start_is_stuck_in_a_hash(tmp_path: Path) -> None:
    """The evaluation lock is not held while a file is being read, so a second path is not starved."""
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)
    hasher = HangingHasher(hash_timeout_sec=5)
    guard = runtime.build(lambda _kind: monitor, hasher=hasher)
    await guard.start()
    try:
        await runtime.activate(rule("game.exe"))
        game = runtime.process(tmp_path / "game.exe", pid=101, emit=False)
        runtime.process(tmp_path / "slow.exe", pid=100)  # the event consumer is now stuck on this file
        await asyncio.sleep(0.05)
        await runtime.bus.publish(BudgetsChanged(frozenset()))  # a scan: game.exe is listed first
        assert await asyncio.wait_for(runtime.blocked.get(), 2) == AppBlocked(
            "game.exe", "games", "app_blocked", "Parent"
        )
        assert monitor.terminated == [(game.pid, game.create_time)]
    finally:
        hasher.release.set()
        await guard.stop()


async def test_s6_a_slow_subscriber_does_not_hold_up_the_next_block(runtime: Runtime) -> None:
    """The evaluation lock is released before AppBlocked is published."""
    release = asyncio.Event()
    delivered: list[str] = []

    async def slow_subscriber(event: AppBlocked) -> None:
        await release.wait()
        delivered.append(event.exe_name)

    runtime.bus.subscribe(AppBlocked, slow_subscriber)
    await runtime.activate(rule("game.exe"), rule("friend.exe"))
    first = runtime.process(runtime.root / "game.exe")
    second = runtime.process(runtime.root / "friend.exe", pid=101)
    await runtime.consumed(first)
    await runtime.consumed(second)
    assert runtime.monitor.terminated == [(first.pid, first.create_time), (second.pid, second.create_time)]
    assert delivered == []
    release.set()
    for _ in range(2):
        await asyncio.wait_for(runtime.blocked.get(), 3)
    await asyncio.sleep(0)
    assert sorted(delivered) == ["friend.exe", "game.exe"]


@pytest.mark.parametrize("change", ["policy", "budget"])
async def test_s9_a_change_between_hashing_and_ending_cancels_the_kill(tmp_path: Path, change: str) -> None:
    """The policy or the budgets can change while the file is read: the old decision must not be acted on."""
    monitor = ObservedMonitor()
    runtime = Runtime(tmp_path, monitor)

    class ChangingHasher(FileHasher):
        changed = False

        async def sha256(self, path: Path) -> str | None:
            digest = await super().sha256(path)
            if not self.changed:
                self.changed = True
                if change == "policy":
                    await runtime.bus.publish(PolicyActivated(runtime.policy(rule("game.exe", verdict=Verdict.ALLOW))))
                else:
                    await runtime.bus.publish(BudgetsChanged(frozenset()))  # the budget is topped up
            return digest

    guard = runtime.build(lambda _kind: monitor, hasher=ChangingHasher())
    await guard.start()
    try:
        await runtime.activate(rule("game.exe", verdict=Verdict.BLOCK if change == "policy" else Verdict.LIMIT))
        if change == "budget":
            await runtime.bus.publish(BudgetsChanged(frozenset({"games"})))  # exhausted: the app is blocked
        start = runtime.process(tmp_path / "game.exe")
        await runtime.consumed(start)
        await asyncio.sleep(0.1)
        assert monitor.terminated == []
        assert runtime.blocked.empty()
    finally:
        await guard.stop()


async def test_s9_the_gate_closing_while_the_image_is_read_again_cancels_the_kill(runtime: Runtime) -> None:
    """NT1: the second look at the process image is the last moment the gate is consulted."""
    await runtime.activate(rule("game.exe"))
    calls = 0
    real_exe_path = runtime.monitor.exe_path

    def closing_exe_path(pid: int, create_time: float) -> Path | None:
        nonlocal calls
        calls += 1
        if calls == 2:
            runtime.gate.close()
        return real_exe_path(pid, create_time)

    runtime.monitor.exe_path = closing_exe_path  # type: ignore[method-assign]
    start = runtime.process(runtime.root / "game.exe")
    await runtime.consumed(start)
    assert calls == 2
    assert runtime.monitor.terminated == []
