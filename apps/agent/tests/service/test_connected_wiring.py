"""Exercise the production composition with a local server and fake platform services."""

from __future__ import annotations

import asyncio
import errno
import socket
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
import uvicorn
from devkit.dev_server import DevServerState, create_app
from devkit.make_dev_ca import DevCaBundle, generate_dev_ca
from devkit.provision import provision_device
from ogk_agent.modules.command_channel import CommandChannel
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.modules.sync_client import SyncClient
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.windows import secrets as windows_secrets
from ogk_agent.service import agent as agent_module
from ogk_agent.service.bus_messages import (
    AppBlocked,
    CommandReceived,
    ForegroundChanged,
    LockRequested,
    PolicyActivated,
    TrayConnected,
    TrayLost,
    UserInput,
)
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.state_store import StateStore
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import SignedEnvelope
from structlog.testing import capture_logs


@pytest.fixture
def production(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "configure_logging", lambda _path: None)
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: FakeSessionInfo(active=1))
    return tmp_path


@asynccontextmanager
async def running(agent: agent_module.Agent) -> AsyncIterator[None]:
    task = asyncio.create_task(agent.run())
    try:
        await eventually(agent.launched.is_set)
        yield
    finally:
        agent.request_stop()
        await asyncio.wait_for(task, 8)


async def eventually(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not condition():  # noqa: ASYNC110 - the server exposes state rather than a notification
            await asyncio.sleep(0.01)


async def test_identified_standalone_agent_records_events_and_closes_outbox(
    production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (production / "config.toml").write_text(f'device_id = "{uuid4()}"\nchild_id = "{uuid4()}"\n', encoding="utf-8")
    closed: list[bool] = []
    close = Outbox.close

    def track_close(outbox: Outbox) -> None:
        close(outbox)
        closed.append(True)

    monkeypatch.setattr(Outbox, "close", track_close)
    # The service builds its modules on a different thread from the one that runs them.
    agent = await asyncio.to_thread(agent_module.build_production_agent, platform="darwin")

    async def blocked_at_start(_event: PolicyActivated) -> None:
        await agent.bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))

    agent.bus.subscribe(PolicyActivated, blocked_at_start)
    async with running(agent):
        assert not closed
        with_outbox = Outbox(production / "outbox.sqlite3")
        try:
            assert [event.subject for event in with_outbox.batch()] == ["game.exe"]
        finally:
            close(with_outbox)
    assert closed == [True]


async def test_windows_reports_acl_code_without_creating_secrets_folder(
    production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checked: list[Path] = []

    def unsafe(folder: Path) -> str:
        checked.append(folder)
        return "secrets_folder_open"

    monkeypatch.setattr(windows_secrets, "check_secrets_folder_acl", unsafe)
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=FakeDnsConfigurator())
    health = next((module for module in agent.modules if module.name == "connected_resources"), None)
    assert health is not None
    with capture_logs() as logs:
        await health.start()
    assert logs == [
        {
            "event": "secrets_health",
            "code": "secrets_folder_open",
            "log_level": "warning",
        }
    ]
    assert (await health.health()).code == "secrets_folder_open"
    assert checked == [production / "secrets"]
    assert not checked[0].exists()
    await health.stop()


@asynccontextmanager
async def serve_loopback(state: DevServerState, cert: DevCaBundle) -> AsyncIterator[str]:
    with socket.socket() as listener:
        try:
            listener.bind(("127.0.0.1", 0))
        except PermissionError as exc:
            if exc.errno in {errno.EPERM, errno.EACCES}:
                pytest.skip("environment prohibits binding a loopback socket")
            raise
        config = uvicorn.Config(
            create_app(state),
            ssl_certfile=str(cert.server_pem),
            ssl_keyfile=str(cert.server_key),
            log_config=None,
            access_log=False,
            lifespan="off",
        )
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            await eventually(lambda: server.started)
            yield f"https://127.0.0.1:{listener.getsockname()[1]}"
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, 5)


def policy_body(child_id: UUID, version: int) -> dict[str, object]:
    now = datetime.now(UTC)
    schedule = Schedule.all_open().to_b64()
    return {
        "policy_id": str(uuid4()),
        "child_id": str(child_id),
        "version": version,
        "tz": "UTC",
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=7)).isoformat(),
        "quota_min": {"weekday": 60, "weekend": 60},
        "schedule": {"weekday": schedule, "weekend": schedule},
        "budgets": [],
        "apps": [],
        "domains": [],
        "category_verdicts": {},
        "safesearch": "off",
        "set_by": {"display": "Parent", "at": now.isoformat()},
    }


@pytest.mark.parametrize("loopback", [True, False], ids=["loopback", "asgi"])
async def test_wired_agent_syncs_policy_commands_and_events(
    production: Path, monkeypatch: pytest.MonkeyPatch, loopback: bool
) -> None:
    async with provisioned(production, monkeypatch, loopback=loopback) as rig:
        await exercise_sync(rig.agent, rig.state, rig.child_id, rig.device_id, loopback=loopback)


@dataclass(frozen=True)
class Provisioned:
    agent: agent_module.Agent
    state: DevServerState
    child_id: UUID
    device_id: UUID


@asynccontextmanager
async def provisioned(
    production: Path, monkeypatch: pytest.MonkeyPatch, *, loopback: bool
) -> AsyncIterator[Provisioned]:
    """Provision a device against the dev server and build the production agent for it."""
    from ogk_agent.service import connected_wiring

    cert = generate_dev_ca(production / "ca")
    fake = FakeSecretStore()
    state_file = production / "server.json"
    state = DevServerState()
    child_id = uuid4()
    state.save_to_file(state_file)
    if not loopback:
        transport = httpx.ASGITransport(app=create_app(state))
        monkeypatch.setattr(
            connected_wiring,
            "make_client",
            lambda *_args, **_kwargs: httpx.AsyncClient(transport=transport, base_url="https://127.0.0.1/api/v1/"),
        )
    async with server_origin(state, cert, loopback=loopback) as url:
        result = provision_device(
            data_dir=production,
            state_file=state_file,
            server_url=url,
            ca_file=cert.ca_pem,
            spki_pins=[cert.pin],
            child_id=child_id,
            secret_store=fake,
        )
        state.devices.update(DevServerState.load_from_file(state_file).devices)
        agent = agent_module.build_production_agent(platform="darwin", secret_store=fake)
        yield Provisioned(agent, state, child_id, result.device_id)


@asynccontextmanager
async def enforcing(rig: Provisioned, *, budgets: list[dict[str, str | int]] | None = None) -> AsyncIterator[None]:
    """Run the agent with the tray connected, the first policy active and the first sync round done."""
    meter = next(module for module in rig.agent.modules if isinstance(module, ScreenTimeMeter))
    sync = next(module for module in rig.agent.modules if isinstance(module, SyncClient))
    rig.state.publish_policy(policy_body(rig.child_id, 1) | {"budgets": budgets or []})
    async with running(rig.agent):
        await rig.agent.bus.publish(TrayConnected(1))
        await eventually(lambda: meter.snapshot()["policy_version"] == 1)
        # The loop then sleeps for 10 s, so it cannot upload or deliver anything behind a test's back.
        async with asyncio.timeout(5):
            while (await sync.health()).code != "ok":  # noqa: ASYNC110 - health is polled, nothing notifies
                await asyncio.sleep(0.01)
        yield


async def ack_for(state: DevServerState, envelope: SignedEnvelope) -> tuple[str, str]:
    """Wait for the server to receive the answer to this particular command."""
    cmd_id = envelope.body["cmd_id"]
    await eventually(lambda: any(ack.cmd_id == cmd_id for ack in state.acks))
    return next((ack.result, ack.code) for ack in state.acks if ack.cmd_id == cmd_id)


def queued_subjects(data_dir: Path) -> list[str]:
    # A short-lived reader: a connection left open could block the purge's WAL truncation.
    outbox = Outbox(data_dir / "outbox.sqlite3")
    try:
        return [event.subject for event in outbox.batch()]
    finally:
        outbox.close()


async def test_f4_2_signed_purge_empties_the_wired_outbox(production: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async with provisioned(production, monkeypatch, loopback=False) as rig, enforcing(rig):
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        await rig.agent.bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))
        assert queued_subjects(production) == ["game.exe"]
        purge = rig.state.issue_command(rig.device_id, "purge", None)
        await channel.handle_envelope(purge)
        assert queued_subjects(production) == []
        assert not rig.state.seen_events
        assert await ack_for(rig.state, purge) == ("done", "")


async def test_nt2_purge_clears_ledger_keeps_counters(production: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = StateStore(production / "state.json")
    clock = FakeClock(datetime.now(UTC))
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    budgets: list[dict[str, str | int]] = [{"category": "games", "minutes": 45}]
    async with provisioned(production, monkeypatch, loopback=False) as rig, enforcing(rig, budgets=budgets):
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        meter = next(module for module in rig.agent.modules if isinstance(module, ScreenTimeMeter))
        await rig.agent.bus.publish(ForegroundChanged("game.exe", "games"))
        for _ in range(6):
            await rig.agent.bus.publish(UserInput(0))
            clock.advance(5)
            await meter.tick_once()
        before = store.load().state
        assert before is not None
        assert before.usage_by_subject == {"games": {"game.exe": 30}}
        assert any(row.subject == "game.exe" for row in meter.today_rows())
        await rig.agent.bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))
        assert queued_subjects(production) == ["game.exe"]

        purge = rig.state.issue_command(rig.device_id, "purge", None)
        await channel.handle_envelope(purge)
        assert await ack_for(rig.state, purge) == ("done", "")
        assert queued_subjects(production) == []
        saved = store.load().state
        assert saved is not None
        assert saved.usage_by_subject == {}
        assert saved.used_today_sec == meter.snapshot()["used_sec"] == 30
        assert saved.budgets_used == meter.budget_usage() == {"games": 30}
        assert all(row.subject != "game.exe" for row in meter.today_rows())
        assert str(purge.body["cmd_id"]) in (production / "seen_commands.json").read_text(encoding="utf-8")


def away_from_hour_edge(now: datetime) -> datetime:
    """A moment at least two minutes from an hour edge, so 30 s of use stay in one hourly bucket.

    With the real clock, a run in the last or first seconds of an hour would split the 30 s into two rows.

    Owner: SV-Client · Task: T-103
    """
    into_hour = now.minute * 60 + now.second
    return now + timedelta(minutes=10) if into_hour < 120 or into_hour > 3480 else now


@pytest.mark.parametrize("minute, second", [(59, 45), (0, 5), (59, 59), (0, 0), (30, 0), (2, 0), (58, 0)])
def test_t103_away_from_hour_edge_keeps_thirty_seconds_in_one_bucket(minute: int, second: int) -> None:
    now = datetime(2026, 12, 21, 8, minute, second, tzinfo=UTC)
    start = away_from_hour_edge(now)
    end = start + timedelta(seconds=30)
    assert start.replace(minute=0, second=0, microsecond=0) == end.replace(minute=0, second=0, microsecond=0)


async def test_f3_1_wired_meter_writes_app_stop_to_the_outbox(
    production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = FakeClock(away_from_hour_edge(datetime.now(UTC)))
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    async with provisioned(production, monkeypatch, loopback=False) as rig, enforcing(rig):
        meter = next(module for module in rig.agent.modules if isinstance(module, ScreenTimeMeter))
        if not meter.ctx.trusted_time.has_server_time():
            meter.ctx.trusted_time.sync(clock.wall())  # the usage rows only use a clock that has met the server
        await rig.agent.bus.publish(ForegroundChanged("Game.exe", "games"))
        for _ in range(6):
            await rig.agent.bus.publish(UserInput(0))
            clock.advance(5)
            await meter.tick_once()
        await meter.stop()  # a graceful stop flushes the open bucket into the outbox
        outbox = Outbox(production / "outbox.sqlite3")
        try:
            rows = [(event.type, event.subject, event.duration_sec) for event in outbox.batch()]
        finally:
            outbox.close()
        assert ("app_stop", "game.exe", 30) in rows


async def test_nt2_purge_is_not_acknowledged_when_the_ledger_cannot_be_saved(
    production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the cleared ledger cannot reach the disk the parent must be told the purge did not finish."""
    clock = FakeClock(datetime.now(UTC))
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    async with provisioned(production, monkeypatch, loopback=False) as rig, enforcing(rig):
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        meter = next(module for module in rig.agent.modules if isinstance(module, ScreenTimeMeter))
        await rig.agent.bus.publish(ForegroundChanged("game.exe", "games"))
        await rig.agent.bus.publish(UserInput(0))
        clock.advance(5)
        await meter.tick_once()

        def refuse(_store: StateStore, _state: object) -> None:
            raise OSError("simulated: disk full")

        purge = rig.state.issue_command(rig.device_id, "purge", None)
        with monkeypatch.context() as patch:
            patch.setattr(StateStore, "save", refuse)
            await channel.handle_envelope(purge)
        assert await ack_for(rig.state, purge) == ("rejected", "execution_failed")


async def test_f4_2_heartbeat_command_is_executed_by_the_wired_agent(
    production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    locks: list[str] = []

    async def lock(event: LockRequested) -> None:
        locks.append(event.reason_code)

    async with provisioned(production, monkeypatch, loopback=False) as rig, enforcing(rig):
        rig.agent.bus.subscribe(LockRequested, lock)
        sync = next(module for module in rig.agent.modules if isinstance(module, SyncClient))
        # The ASGI server has no WebSocket, so only a heartbeat answer can carry this command.
        locked = rig.state.issue_command(rig.device_id, "lock", None)
        await sync.sync_once()
        assert await ack_for(rig.state, locked) == ("done", "")
        assert locks == ["parent_lock"]


@asynccontextmanager
async def server_origin(state: DevServerState, cert: DevCaBundle, *, loopback: bool) -> AsyncIterator[str]:
    if loopback:
        async with serve_loopback(state, cert) as url:
            yield url
    else:
        yield "https://127.0.0.1:1"


async def exercise_sync(
    agent: agent_module.Agent, state: DevServerState, child_id: UUID, device_id: UUID, *, loopback: bool
) -> None:
    commands: list[str] = []
    locks: list[str] = []

    async def command(event: CommandReceived) -> None:
        commands.append(event.kind)

    async def lock(event: LockRequested) -> None:
        locks.append(event.reason_code)

    agent.bus.subscribe(CommandReceived, command)
    agent.bus.subscribe(LockRequested, lock)
    meter = next(module for module in agent.modules if isinstance(module, ScreenTimeMeter))
    sync = next(module for module in agent.modules if isinstance(module, SyncClient))
    channel = next(module for module in agent.modules if isinstance(module, CommandChannel))
    state.publish_policy(policy_body(child_id, 1))
    async with running(agent):
        await agent.bus.publish(TrayConnected(1))
        await eventually(lambda: meter.snapshot()["policy_version"] == 1)
        await deliver_commands(state, sync, channel, device_id, loopback=loopback)
        assert commands == ["add_minutes", "lock"]
        assert locks == ["parent_lock"]
        assert meter.snapshot()["remaining_sec"] == 3900
        assert [ack.result for ack in state.acks] == ["done", "done"]
        await agent.bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))
        await sync.sync_once()
        await sync.sync_once()
        assert [event.subject for event in state.seen_events.values() if event.type == "blocked_app"] == ["game.exe"]
        state.publish_policy(policy_body(child_id, 2))
        refresh = state.issue_command(device_id, "refresh_policy", None)
        await channel.handle_envelope(refresh)
        await eventually(lambda: meter.snapshot()["policy_version"] == 2)
        await eventually(lambda: len(state.acks) == 3)
        await check_refusals(agent, state, channel, device_id)
        assert commands == ["add_minutes", "lock", "refresh_policy"]


async def deliver_commands(
    state: DevServerState, sync: SyncClient, channel: CommandChannel, device_id: UUID, *, loopback: bool
) -> None:
    added = state.issue_command(device_id, "add_minutes", 5)
    if not loopback:
        assert await sync.sync_once() == 10
    else:
        await sync.sync_once()
    await eventually(lambda: len(state.acks) == 1)
    locked = state.issue_command(device_id, "lock", None)
    forged = locked.model_copy(update={"body": {**locked.body, "cmd_id": str(uuid4())}})
    if loopback:
        await eventually(lambda: channel.is_connected)
        # The heartbeat and the socket can both offer a command. Its id makes it run once.
        assert await state.hub.push(device_id, added.model_dump(mode="json"))
        assert await state.hub.push(device_id, forged.model_dump(mode="json"))
        assert await state.hub.push(device_id, locked.model_dump(mode="json"))
    else:
        await channel.handle_envelope(forged)
        await sync.sync_once()
    await eventually(lambda: len(state.acks) == 2)


async def check_refusals(
    agent: agent_module.Agent, state: DevServerState, channel: CommandChannel, device_id: UUID
) -> None:
    await agent.bus.publish(TrayLost())
    while_closed = state.issue_command(device_id, "unlock", None)
    await channel.handle_envelope(while_closed)
    await eventually(lambda: len(state.acks) == 4)
    await agent.bus.publish(TrayConnected(1))
    engine = next(module for module in agent.modules if isinstance(module, PolicyEngine))
    engine.active_policy = None
    without_policy = state.issue_command(device_id, "add_minutes", 1)
    await channel.handle_envelope(without_policy)
    await eventually(lambda: len(state.acks) == 5)
    assert [(ack.result, ack.code) for ack in state.acks[-2:]] == [
        ("rejected", "gate_closed"),
        ("rejected", "no_policy"),
    ]
