"""A shared PC, built by the production composition with fake platform services.

Owner: SV-Client · Task: T-084
"""

import asyncio
import contextlib
import json
import logging
import shutil
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest
import structlog
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service import agent as agent_module
from ogk_agent.service.agent import Agent
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    LockRequested,
    PolicyActivated,
    SessionChanged,
    TrayConnected,
    UserInput,
)
from ogk_agent.store.profiles import ProfileStore

from apps.agent.devkit.sign_policy import main as sign_policy

AN = "0192f0c4-7a1e-7c3b-9a55-000000000001"
MINH = "0192f0c4-7a1e-7c3b-9a55-000000000002"
SIDS = {AN: "S-1-5-21-1-2-3-1001", MINH: "S-1-5-21-1-2-3-1002"}
PARENT_SID = "S-1-5-21-1-2-3-500"
SESSIONS = {AN: 1, MINH: 2, None: 3}


class SlowSessions(FakeSessionInfo):
    """A SID lookup can be held back, as a slow Windows call would be."""

    def __init__(self) -> None:
        super().__init__(active=SESSIONS[AN])
        self.answer = threading.Event()
        self.answer.set()

    def active_console_sid(self) -> str | None:
        self.answer.wait(5)
        return super().active_console_sid()


class Pc:
    def __init__(self, data_dir: Path, clock: FakeClock, sessions: SlowSessions) -> None:
        self.data_dir, self.clock, self.sessions = data_dir, clock, sessions
        self.agent: Agent
        self.locks: list[LockRequested] = []

    def build(self) -> None:
        self.agent = agent_module.build_production_agent(platform="darwin")

        async def lock(event: LockRequested) -> None:
            self.locks.append(event)

        self.agent.bus.subscribe(LockRequested, lock)

    @property
    def meter(self) -> ScreenTimeMeter:
        return next(module for module in self.agent.modules if isinstance(module, ScreenTimeMeter))

    @property
    def engine(self) -> PolicyEngine:
        return next(module for module in self.agent.modules if isinstance(module, PolicyEngine))

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator[None]:
        task = asyncio.create_task(self.agent.run())
        try:
            assert await asyncio.to_thread(self.agent.launched.wait, 5.0)
            yield
        finally:
            self.sessions.answer.set()
            self.agent.request_stop()
            await asyncio.wait_for(task, timeout=5.0)

    async def console(self, child: str | None) -> None:
        """Fast user switch to the account of `child` (None: the parent)."""
        before = self.sessions.active_console_session()
        after = SESSIONS[child]
        self.sessions.set_sid(PARENT_SID if child is None else SIDS[child])
        self.sessions.set_active(after)
        await self.agent.bus.publish(SessionChanged("console_disconnect", before))
        await self.agent.bus.publish(SessionChanged("console_connect", after))
        await self.agent.bus.publish(SessionChanged("unlock", after))

    async def sit_down(self, child: str | None) -> None:
        await eventually(lambda: self.meter.active_child == child and self.engine.active_child == child)
        await self.agent.bus.publish(TrayConnected(SESSIONS[child]))

    async def use(self, seconds: int) -> None:
        for _ in range(seconds // 5):
            await self.agent.bus.publish(UserInput(0))
            self.clock.advance(5)
            await self.meter.tick_once()


async def eventually(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not condition():  # noqa: ASYNC110 - the resolver runs on a thread
            await asyncio.sleep(0.01)


@pytest.fixture
def pc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Pc]:
    from ogk_agent.service.logging_setup import _remove_managed_handlers

    clock, sessions = FakeClock(), SlowSessions()
    sessions.set_sid(SIDS[AN])
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    monkeypatch.setattr(agent_module, "sys", SimpleNamespace(platform="fake"))
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: sessions)
    root = logging.getLogger()
    old_level, old_config = root.level, structlog.get_config()
    try:
        yield Pc(tmp_path, clock, sessions)
    finally:
        sessions.answer.set()
        _remove_managed_handlers(root)
        root.setLevel(old_level)
        structlog.configure(**old_config)


def sign(pc: Pc, child: str, version: int, quota_min: int, *rules: str) -> Path:
    out = pc.data_dir / "signed" / child
    args = ["--out", str(out), "--child-id", child, "--version", str(version)]
    args += ["--quota-weekday", str(quota_min), "--quota-weekend", str(quota_min)]
    args += ["--issued-at", pc.clock.wall().strftime("%Y-%m-%dT%H:%M:%SZ")]
    args += ["--key-file", str(pc.data_dir / "dev.key"), "--force"]
    assert sign_policy([*args, *rules]) == 0
    shutil.copyfile(out / "keys.json", pc.data_dir / "keys.json")
    return out / "policy.json"


def two_children(pc: Pc) -> None:
    profiles = ProfileStore(pc.data_dir / "profiles.json")
    (pc.data_dir / "policies").mkdir()
    for child, version, quota in ((AN, 10, 60), (MINH, 2, 30)):
        profiles.bind(SIDS[child], child)
        shutil.copyfile(sign(pc, child, version, quota), pc.data_dir / "policies" / f"{child}.json")


async def test_each_child_of_a_shared_pc_keeps_his_own_day(pc: Pc) -> None:
    two_children(pc)
    pc.build()
    async with pc.running():
        await pc.sit_down(AN)
        await pc.use(600)
        assert pc.meter.snapshot()["used_sec"] == 600
        await pc.console(MINH)
        await pc.sit_down(MINH)
        snapshot = pc.meter.snapshot()
        assert (snapshot["used_sec"], snapshot["quota_sec"], snapshot["policy_version"]) == (0, 30 * 60, 2)
        await pc.use(300)
        await pc.console(None)
        await pc.sit_down(None)
        await pc.use(3600)
        snapshot = pc.meter.snapshot()
        assert (snapshot["phase"], snapshot["used_sec"], snapshot["budgets_left"]) == ("IDLE", 0, {})
        assert pc.engine.active_policy is None
        assert pc.locks == []
        await pc.console(AN)
        await pc.sit_down(AN)
        snapshot = pc.meter.snapshot()
        assert (snapshot["used_sec"], snapshot["quota_sec"], snapshot["policy_version"]) == (600, 60 * 60, 10)
    saved = json.loads((pc.data_dir / "state" / f"{MINH}.json").read_text(encoding="utf-8"))
    assert "300" in json.dumps(saved)
    assert not (pc.data_dir / "state.json").exists()


async def test_no_consumer_gets_the_new_policy_before_it_dropped_the_old_child(pc: Pc) -> None:
    two_children(pc)
    pc.build()
    seen: list[tuple[str, str | None]] = []
    async with pc.running():

        async def spy(event: PolicyActivated) -> None:
            seen.append((event.policy.child_id, pc.meter.active_child))

        pc.agent.bus.subscribe(PolicyActivated, spy)
        await pc.sit_down(AN)
        await pc.console(MINH)
        await pc.sit_down(MINH)
        assert seen and all(policy_child == counted for policy_child, counted in seen)
        owners = [type(h.__self__).__name__ for h in pc.agent.bus._subs[ActiveProfileChanged] if hasattr(h, "__self__")]
        assert owners[-1] == "PolicyEngine"
        assert owners.index("ScreenTimeMeter") < owners.index("PolicyEngine")


async def test_nothing_of_the_previous_child_applies_while_the_account_is_looked_up(pc: Pc) -> None:
    two_children(pc)
    pc.build()
    async with pc.running():
        await pc.sit_down(AN)
        await pc.use(3590)
        pc.sessions.answer.clear()
        await pc.console(MINH)
        await pc.agent.bus.publish(TrayConnected(SESSIONS[MINH]))
        pc.locks.clear()
        await pc.use(30)
        assert pc.locks == []
        assert pc.meter.snapshot()["used_sec"] == 0
        assert pc.meter.today_rows() == []
        pc.sessions.answer.set()
        await pc.sit_down(MINH)
        assert pc.meter.snapshot()["used_sec"] == 0


async def test_a_pc_paired_for_one_child_keeps_counting_that_child_for_any_account(pc: Pc) -> None:
    shutil.copyfile(sign(pc, AN, 3, 60), pc.data_dir / "policy.json")
    (pc.data_dir / "config.toml").write_text(f'child_id = "{AN}"\n', encoding="utf-8")
    pc.sessions.set_sid(None)  # the account does not matter yet
    pc.build()
    async with pc.running():
        await pc.sit_down(AN)
        await pc.use(60)
        assert pc.meter.snapshot()["used_sec"] == 60
        assert (pc.data_dir / "policies" / f"{AN}.json").exists()
        assert not (pc.data_dir / "policy.json").exists()


async def test_removing_the_last_child_does_not_bring_back_the_config_child(pc: Pc) -> None:
    (pc.data_dir / "config.toml").write_text(f'child_id = "{AN}"\n', encoding="utf-8")
    (pc.data_dir / "profiles.json").write_text("{}", encoding="utf-8")
    pc.build()
    async with pc.running():
        await asyncio.sleep(0.2)  # the resolver answers "parent"
        assert pc.engine.children() == frozenset()
        assert pc.meter.active_child is None and pc.engine.active_child is None
        snapshot = pc.meter.snapshot()  # no tray, no child: nothing waits for one
        assert snapshot["flags"] == [] and pc.meter.budget_usage() == {}


async def test_a_damaged_profile_map_is_not_the_parent_and_counts_nobody(pc: Pc) -> None:
    (pc.data_dir / "config.toml").write_text(f'child_id = "{AN}"\n', encoding="utf-8")
    (pc.data_dir / "profiles.json").write_text("{", encoding="utf-8")
    pc.build()
    seen: list[ActiveProfileChanged] = []

    async def record(event: ActiveProfileChanged) -> None:
        seen.append(event)

    pc.agent.bus.subscribe(ActiveProfileChanged, record)
    async with pc.running():
        await eventually(lambda: bool(seen))
        assert seen == [ActiveProfileChanged(None, False)]
        assert pc.engine.children() == frozenset()  # not even the config child: he may have been removed
        assert pc.meter.active_child is None
