"""Owner: SV-Client — F4.6 (Agent composition root, T-013).

The Agent is the object the Windows service runs: it owns the EventBus, the shared
context and the Supervisor. These tests run on any OS with fake modules and real
asyncio loops; nothing here touches Windows.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, timedelta
from pathlib import Path
from types import SimpleNamespace

import ogk_agent.service.agent as agent_module
import pytest
import structlog
from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.system_clock import SystemClock
from ogk_agent.service.agent import Agent, ModuleFactory, build_agent
from ogk_agent.service.bus_messages import LockRequested, PolicyActivated, SessionChanged, TrayConnected, UserInput
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.status import read_status

# --------------------------------------------------------------------------- SystemClock


def test_f4_6_system_clock_monotonic_never_goes_back() -> None:
    clock = SystemClock()
    first = clock.monotonic()
    second = clock.monotonic()
    assert second >= first


def test_f4_6_system_clock_wall_is_utc_and_current() -> None:
    # The wall clock is used only to DETECT tampering (TrustedTime), so it must be
    # timezone-aware UTC: a naive datetime would compare wrongly with server time.
    wall = SystemClock().wall()
    assert wall.tzinfo is not None
    assert wall.utcoffset() == timedelta(0)
    assert abs(wall.timestamp() - time.time()) < 5.0
    assert wall.tzinfo == UTC


# --------------------------------------------------------------------------- helpers


class Recorder(Module):
    """A fake module that records start/stop into a shared journal."""

    def __init__(self, bus: EventBus, ctx: AgentContext, name: str, journal: list[str]) -> None:
        super().__init__(bus, ctx)
        self.name = name  # type: ignore[misc]
        self.journal = journal

    async def start(self) -> None:
        self.journal.append(f"start {self.name}")

    async def stop(self) -> None:
        self.journal.append(f"stop {self.name}")


def make_agent(tmp_path: Path, names: tuple[str, ...] = (), journal: list[str] | None = None) -> Agent:
    """An Agent built by the real composition root, with Recorder modules."""
    log = journal if journal is not None else []

    def factory(name: str) -> ModuleFactory:
        return lambda bus, ctx: Recorder(bus, ctx, name, log)

    return build_agent(data_dir=tmp_path, clock=FakeClock(), modules=[factory(n) for n in names])


def run_in_thread(agent: Agent) -> tuple[threading.Thread, list[BaseException]]:
    """Run `agent.run()` on a fresh loop in its own thread, like the service host does."""
    errors: list[BaseException] = []

    def target() -> None:
        try:
            asyncio.run(agent.run())
        except BaseException as exc:  # the test inspects it
            errors.append(exc)

    thread = threading.Thread(target=target, name="test-agent-loop")
    thread.start()
    return thread, errors


# --------------------------------------------------------------------------- composition root


def test_f4_6_default_agent_has_no_enforcing_module(tmp_path: Path) -> None:
    # NT1 gate: without a tray (T-015, T-021) the service must not filter DNS or block
    # apps, so the composition root starts NO module unless a later task adds one.
    agent = build_agent(data_dir=tmp_path)
    assert agent.modules == ()


def test_f4_6_build_agent_wires_one_bus_and_one_context(tmp_path: Path) -> None:
    clock = FakeClock()
    seen: list[tuple[EventBus, AgentContext]] = []

    def factory(bus: EventBus, ctx: AgentContext) -> Module:
        seen.append((bus, ctx))
        return Recorder(bus, ctx, "rec", [])

    agent = build_agent(data_dir=tmp_path, clock=clock, modules=[factory])
    assert agent.ctx.data_dir == tmp_path
    assert agent.ctx.clock is clock
    assert agent.ctx.trusted_time.clock is clock
    # every module gets THE bus and THE context of this agent, not private copies
    assert seen == [(agent.bus, agent.ctx)]
    assert [m.name for m in agent.modules] == ["rec"]


def test_f4_6_build_agent_defaults_to_the_system_clock(tmp_path: Path) -> None:
    assert isinstance(build_agent(data_dir=tmp_path).ctx.clock, SystemClock)


# --------------------------------------------------------------------------- run and stop


async def test_f4_6_agent_runs_modules_and_stop_stops_them_in_reverse_order(tmp_path: Path) -> None:
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a", "b"), journal)
    before = asyncio.all_tasks()
    task = asyncio.create_task(agent.run())
    assert await asyncio.to_thread(agent.launched.wait, 5.0)
    assert journal == ["start a", "start b"]
    agent.request_stop()
    await asyncio.wait_for(task, timeout=5.0)
    assert journal == ["start a", "start b", "stop b", "stop a"]
    assert asyncio.all_tasks() == before  # nothing left behind


def test_f4_6_agent_request_stop_from_another_thread(tmp_path: Path) -> None:
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a",), journal)
    thread, errors = run_in_thread(agent)
    assert agent.launched.wait(5.0)
    agent.request_stop()  # called from the test thread, the loop runs in `thread`
    thread.join(5.0)
    assert not thread.is_alive()
    assert errors == []
    assert journal == ["start a", "stop a"]


def test_f4_6_agent_request_stop_twice_and_after_the_loop_closed_is_harmless(tmp_path: Path) -> None:
    agent = make_agent(tmp_path, ("a",))
    thread, errors = run_in_thread(agent)
    assert agent.launched.wait(5.0)
    agent.request_stop()
    agent.request_stop()
    thread.join(5.0)
    assert not thread.is_alive()
    agent.request_stop()  # the loop is closed now: must not raise
    assert errors == []


def test_f4_6_agent_stop_requested_before_run_returns_at_once(tmp_path: Path) -> None:
    # The host may ask for a stop before the loop thread reached run(); that request
    # must not be lost, and no module should be started for nothing.
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a",), journal)
    agent.request_stop()
    asyncio.run(asyncio.wait_for(agent.run(), timeout=5.0))
    assert journal == []
    assert not agent.launched.is_set()


async def test_f4_6_agent_cannot_run_twice_at_the_same_time(tmp_path: Path) -> None:
    agent = make_agent(tmp_path)
    task = asyncio.create_task(agent.run())
    assert await asyncio.to_thread(agent.launched.wait, 5.0)
    with pytest.raises(RuntimeError):
        await agent.run()
    agent.request_stop()
    await asyncio.wait_for(task, timeout=5.0)


async def test_f4_6_agent_run_raises_when_the_supervisor_dies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # If the Supervisor itself ever ends, the agent supervises nothing: run() must
    # fail loudly (the host then reports an error exit) instead of idling.
    class DyingSupervisor:
        def __init__(self, modules: object, config: object) -> None:
            self.launched = asyncio.Event()

        async def run(self) -> None:
            raise LookupError("secret.example/path")

    monkeypatch.setattr(agent_module, "Supervisor", DyingSupervisor)
    agent = make_agent(tmp_path)
    with pytest.raises(LookupError):
        await asyncio.wait_for(agent.run(), timeout=5.0)


# --------------------------------------------------------------------------- shutdown


async def test_f4_6_agent_closes_the_bus_before_any_module_stops(tmp_path: Path) -> None:
    # A handler still busy with an old event must be cancelled BEFORE the modules it
    # might touch are stopped.
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a",), journal)

    async def held(event: object) -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            journal.append("handler cancelled")
            raise

    agent.bus.subscribe(int, held)
    task = asyncio.create_task(agent.run())
    assert await asyncio.to_thread(agent.launched.wait, 5.0)
    agent.bus.publish_nowait(1)
    await asyncio.sleep(0)  # the handler is now waiting
    agent.request_stop()
    await asyncio.wait_for(task, timeout=5.0)
    assert journal == ["start a", "handler cancelled", "stop a"]


async def test_f4_6_agent_waits_for_a_cancelled_handler_to_finish_its_cleanup_before_stopping_modules(
    tmp_path: Path,
) -> None:
    # A handler that awaits inside its `finally` must be done before the module it uses is stopped.
    journal: list[str] = []
    agent = make_agent(tmp_path, ("a",), journal)

    async def slow_cleanup(event: object) -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.05)
            journal.append("handler cleaned up")

    agent.bus.subscribe(int, slow_cleanup)
    task = asyncio.create_task(agent.run())
    assert await asyncio.to_thread(agent.launched.wait, 5.0)
    agent.bus.publish_nowait(1)
    await asyncio.sleep(0)
    agent.request_stop()
    await asyncio.wait_for(task, timeout=5.0)
    assert journal == ["start a", "handler cleaned up", "stop a"]


@pytest.mark.parametrize(("count", "expected"), [(0, 5.0), (1, 5.0), (3, 11.0), (5, 17.0)])
def test_f4_6_agent_shutdown_budget_covers_the_sequential_stops(tmp_path: Path, count: int, expected: float) -> None:
    # The Supervisor stops modules ONE AFTER THE OTHER, each up to stop_timeout (3 s
    # by default), so the host must wait at least that long, plus a margin.
    names = tuple(f"m{i}" for i in range(count))
    assert make_agent(tmp_path, names).shutdown_budget() == expected


@pytest.fixture
def production_builder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeClock]:
    from ogk_agent.service.logging_setup import _remove_managed_handlers

    clock = FakeClock()
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    monkeypatch.setattr(agent_module, "sys", SimpleNamespace(platform="fake"))
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: FakeSessionInfo(active=1))
    root = logging.getLogger()
    old_level = root.level
    old_config = structlog.get_config()
    try:
        yield clock
    finally:
        _remove_managed_handlers(root)
        root.setLevel(old_level)
        structlog.configure(**old_config)


@pytest.fixture
def production_cached_policy(tmp_path: Path, production_builder: FakeClock) -> None:
    from apps.agent.devkit.sign_policy import DEV_CHILD_ID
    from apps.agent.devkit.sign_policy import main as sign_policy

    (tmp_path / "config.toml").write_text(f'child_id = "{DEV_CHILD_ID}"\n', encoding="utf-8")
    (tmp_path / "nt6_allowlist.json").write_text('{"domains":["exempt.test"]}', encoding="utf-8")
    assert (
        sign_policy(
            [
                "--out",
                str(tmp_path),
                "--version",
                "7",
                "--quota-weekday",
                "1",
                "--quota-weekend",
                "1",
                "--issued-at",
                production_builder.wall().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "--block-domain",
                "exempt.test",
            ]
        )
        == 0
    )


async def test_f4_4_production_records_cached_rules(tmp_path: Path, production_cached_policy: None) -> None:
    from apps.agent.devkit.sign_policy import DEV_CHILD_ID

    agent = agent_module.build_production_agent()
    assert [module.name for module in agent.modules] == [
        "child_requests",
        "screen_time",
        "rule_changes",
        "policy_engine",
        "profile_resolver",
    ]
    async with running_agent(agent):
        header, item = (tmp_path / "rule_changes" / f"{DEV_CHILD_ID}.jsonl").read_text(encoding="utf-8").splitlines()
        assert json.loads(header)["processed_version"] == 7
        assert json.loads(item)["action_code"] == "policy.first_applied"


async def test_production_runs_signed_policy_and_stops_counting_when_locked(
    tmp_path: Path,
    production_builder: FakeClock,
    production_cached_policy: None,
) -> None:
    agent = agent_module.build_production_agent()
    meter = next(module for module in agent.modules if isinstance(module, ScreenTimeMeter))
    locks: list[LockRequested] = []
    activated: list[PolicyActivated] = []
    agent.bus.subscribe(LockRequested, record_into(locks))
    agent.bus.subscribe(PolicyActivated, record_into(activated))
    async with running_agent(agent):
        assert [event.policy.version for event in activated] == [7]
        assert activated[0].policy.evaluate_domain("exempt.test").verdict.value == "allow"
        await agent.bus.publish(UserInput(0))
        production_builder.advance(5)
        await meter.tick_once()
        snapshot = read_status(tmp_path / "status.json")
        assert snapshot["policy_version"] == 7
        assert snapshot["used_sec"] == 5
        assert not snapshot["gate_open"]
        await agent.bus.publish(SessionChanged("lock", 1))
        await agent.bus.publish(UserInput(0))
        production_builder.advance(5)
        await meter.tick_once()
        assert read_status(tmp_path / "status.json")["used_sec"] == 5
        await agent.bus.publish(SessionChanged("unlock", 1))
        for _ in range(24):
            await agent.bus.publish(UserInput(0))
            production_builder.advance(5)
            await meter.tick_once()
        assert read_status(tmp_path / "status.json")["used_sec"] >= 60
        assert locks == []


def record_into[T](events: list[T]) -> Callable[[T], Awaitable[None]]:
    async def record(event: T) -> None:
        events.append(event)

    return record


@contextlib.asynccontextmanager
async def running_agent(agent: Agent) -> AsyncIterator[None]:
    task = asyncio.create_task(agent.run())
    try:
        assert await asyncio.to_thread(agent.launched.wait, 5.0)
        yield
    finally:
        agent.request_stop()
        await asyncio.wait_for(task, timeout=5.0)


@pytest.mark.parametrize(
    ("config", "malformed", "codes"),
    [
        (None, False, {"pinned_keys_unavailable"}),
        ("child_id = [", True, {"config_malformed", "pinned_keys_unavailable", "malformed"}),
        ('strategy = "private_strategy"', True, {"config_bad_value", "pinned_keys_unavailable", "malformed"}),
    ],
)
async def test_production_falls_back_to_safe_policy(
    tmp_path: Path,
    production_builder: FakeClock,
    config: str | None,
    malformed: bool,
    codes: set[str],
) -> None:
    if config is not None:
        (tmp_path / "config.toml").write_text(config, encoding="utf-8")
    if malformed:
        for name in ("keys.json", "policy.json"):
            (tmp_path / name).write_text("{", encoding="utf-8")
    agent = agent_module.build_production_agent()
    meter = next(module for module in agent.modules if isinstance(module, ScreenTimeMeter))
    activated: list[PolicyActivated] = []
    agent.bus.subscribe(PolicyActivated, record_into(activated))
    async with running_agent(agent):
        assert [event.policy.version for event in activated] == [0]
        production_builder.advance(5)
        await meter.tick_once()
        status = read_status(tmp_path / "status.json")
        assert status["policy_version"] == 0
        assert not status["gate_open"]
        assert not (tmp_path / "rule_changes.jsonl").exists()
        records = (tmp_path / "logs" / "agent.log").read_text(encoding="utf-8").splitlines()
        entries = [json.loads(line) for line in records]
        assert codes <= {entry.get("code") for entry in entries}
        assert all(not entry["event"].startswith("rule_changes_") for entry in entries)
        assert all("private_strategy" not in line for line in records)


async def test_production_dev_tray_starts_before_the_engine(
    tmp_path: Path,
    production_builder: FakeClock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    agent = agent_module.build_production_agent(dev_tray=True)
    assert [module.name for module in agent.modules] == [
        "dev_tray",
        "child_requests",
        "screen_time",
        "rule_changes",
        "policy_engine",
    ]
    seen: list[object] = []
    agent.bus.subscribe(TrayConnected, record_into(seen))
    agent.bus.subscribe(PolicyActivated, record_into(seen))
    async with running_agent(agent):
        assert seen[0] == TrayConnected(1)
        assert isinstance(seen[1], PolicyActivated)
        assert "DEV TRAY STAND-IN: this console window is the visible tray (NT1); developer use only" in (
            capsys.readouterr().out
        )


async def test_production_dev_tray_over_remote_desktop_needs_the_demo_switch(
    tmp_path: Path,
    production_builder: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The person is in session 1 (Remote Desktop), the console is session 2: the demo switch moves the "console"."""
    import os

    monkeypatch.setattr(
        agent_module, "_production_session_info", lambda _platform: FakeSessionInfo(active=2, pids={os.getpid(): 1})
    )
    # Without the switch the tray connects for the real console session (2): nothing for session 1.
    monkeypatch.delenv("OGK_DEV_ANY_SESSION", raising=False)
    agent = agent_module.build_production_agent(dev_tray=True)
    seen: list[object] = []
    agent.bus.subscribe(TrayConnected, record_into(seen))
    async with running_agent(agent):
        assert seen == [TrayConnected(2)]
    # With the switch this session (1) is treated as the console and the banner says so.
    monkeypatch.setenv("OGK_DEV_ANY_SESSION", "1")
    agent = agent_module.build_production_agent(dev_tray=True)
    seen.clear()
    agent.bus.subscribe(TrayConnected, record_into(seen))
    async with running_agent(agent):
        assert seen == [TrayConnected(1)]
    assert "OGK_DEV_ANY_SESSION is set" in capsys.readouterr().out
    # The switch alone (no dev tray, as under the service) changes nothing.
    agent = agent_module.build_production_agent(dev_tray=False)
    assert all(module.name != "dev_tray" for module in agent.modules)
    assert "OGK_DEV_ANY_SESSION" not in capsys.readouterr().out


async def test_production_logs_missing_nt6_list(
    tmp_path: Path,
    production_builder: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ogk_agent.service import resources

    monkeypatch.setattr(resources, "_checkout_allowlists", lambda: iter(()))
    agent = agent_module.build_production_agent()
    async with running_agent(agent):
        entries = (tmp_path / "logs" / "agent.log").read_text(encoding="utf-8").splitlines()
        assert "nt6_list_missing" in {json.loads(line).get("code") for line in entries}


class _Marker(Module):
    """A stand-in module that only marks where AppGuard would sit."""

    name = "marker"

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None


def test_app_guard_is_only_built_on_windows() -> None:
    """Process monitoring needs Windows APIs: elsewhere the production agent simply has no AppGuard."""
    assert agent_module._app_guard_module(EventBus(), None, None, None, "darwin") is None  # type: ignore[arg-type]
    assert agent_module._app_guard_module(EventBus(), None, None, None, "linux") is None  # type: ignore[arg-type]


async def test_production_agent_places_app_guard_between_meter_and_engine(
    tmp_path: Path, production_builder: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = _Marker(EventBus(), None)  # type: ignore[arg-type]
    monkeypatch.setattr(agent_module, "_app_guard_module", lambda bus, ctx, gate, sessions, platform: marker)
    agent = agent_module.build_production_agent()
    assert [type(module).__name__ for module in agent.modules] == [
        "ChildRequestService",
        "ScreenTimeMeter",
        "_Marker",
        "RuleChangeRecorder",
        "PolicyEngine",
    ]


def _load_process_monitors() -> None:
    """psutil refuses to import while `sys.platform` is faked, so load the monitors first."""
    import ogk_agent.platform.polling_monitor
    import ogk_agent.platform.windows.process_monitor  # noqa: F401


def test_b2_production_app_guard_is_given_the_session_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without the lookup AppGuard would not check whose process it ends, so the wiring is tested."""
    from ogk_agent.platform.fake.session import FakeSessionInfo

    _load_process_monitors()
    monkeypatch.setattr(agent_module.sys, "platform", "win32")
    sessions = FakeSessionInfo(active=1)
    guard = agent_module._app_guard_module(EventBus(), None, None, sessions, "win32")  # type: ignore[arg-type]
    assert guard is not None
    assert guard._sessions is sessions  # type: ignore[attr-defined]


def test_s3_no_app_guard_when_the_windows_folder_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    """If nothing says where Windows is, the safe choice is to run without AppGuard and say why."""
    from ogk_agent.modules import app_guard as app_guard_module
    from structlog.testing import capture_logs

    _load_process_monitors()
    monkeypatch.setattr(agent_module.sys, "platform", "win32")
    monkeypatch.delenv("SystemRoot", raising=False)
    monkeypatch.delenv("windir", raising=False)
    monkeypatch.setattr(app_guard_module, "_FALLBACK_SYSTEM_ROOT", "")
    with capture_logs() as logs:
        assert agent_module._app_guard_module(EventBus(), None, None, None, "win32") is None  # type: ignore[arg-type]
    assert [(entry["event"], entry["code"]) for entry in logs] == [("app_guard_unavailable", "system_root_unknown")]
