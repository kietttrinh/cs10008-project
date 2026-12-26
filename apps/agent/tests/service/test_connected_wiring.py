"""Exercise the production composition with a local server and fake platform services."""

from __future__ import annotations

import asyncio
import errno
import socket
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from threading import Event
from uuid import UUID, uuid4

import httpx
import pytest
import uvicorn
from devkit import dev_server
from devkit.dev_server import DevServerState, create_app
from devkit.make_dev_ca import DevCaBundle, generate_dev_ca
from devkit.provision import provision_device
from ogk_agent.ipc.tray_messages import changes_report
from ogk_agent.modules.child_requests import ChildRequestService
from ogk_agent.modules.command_channel import CommandChannel
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.modules.sync_client import SyncClient
from ogk_agent.modules.tray_bridge import TrayBridge
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.pipe import FakePipeConnection, FakePipeServer
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.windows import secrets as windows_secrets
from ogk_agent.service import agent as agent_module
from ogk_agent.service.bus_messages import (
    AppBlocked,
    ChildRequested,
    CommandReceived,
    ForegroundChanged,
    LockRequested,
    PolicyActivated,
    RequestAnswered,
    TrayConnected,
    TrayLost,
    UnlockGranted,
    UserInput,
)
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.request_store import RequestStore, StoredRequest
from ogk_agent.store.rule_changes import RuleChangeStore
from ogk_agent.store.state_store import MAX_EXTRA_MINUTES, StateStore
from ogk_core.crypto.signing import sign
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.schedule import Schedule
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from ogk_core.protocol.messages import SignedEnvelope
from structlog.testing import capture_logs
from tray.windows.changes_presenter import ChangesPresenter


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
            await asyncio.sleep(0.04)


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
                await asyncio.sleep(0.04)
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


def one_hour_clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    """A PC clock and a lab server clock, both moved away from an hour edge by the same amount.

    The agent takes its hours from the server, so moving the PC clock alone changes nothing.

    Owner: SV-Client · Task: T-084
    """
    now = datetime.now(UTC)
    start = away_from_hour_edge(now)
    shift, real_now = start - now, datetime.now

    class ServerTime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
            return real_now(tz) + shift

    monkeypatch.setattr(dev_server, "datetime", ServerTime)
    clock = FakeClock(start)
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    return clock


async def test_nt2_purge_clears_ledger_keeps_counters(production: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = one_hour_clock(monkeypatch)
    budgets: list[dict[str, str | int]] = [{"category": "games", "minutes": 45}]
    async with provisioned(production, monkeypatch, loopback=False) as rig, enforcing(rig, budgets=budgets):
        store = StateStore(production / "state" / f"{rig.child_id}.json")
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
    clock = one_hour_clock(monkeypatch)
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


def signed_request_command(
    rig: Provisioned, request_id: str, *, minutes: int | None = None, expired: bool = False, approve: bool = False
) -> SignedEnvelope:
    """Use the provisioned key so the command passes through real verification.

    Owner: SV-Client · Task: T-100
    """
    now = rig.agent.ctx.trusted_time.now()
    kind = "request_decided" if minutes is None else "add_minutes"
    args: dict[str, object] = {"request_id": request_id}
    if minutes is None:
        args.update(decision="approved" if approve else "rejected", reason_code="by_parent")
    else:
        args["minutes"] = minutes
    deadline = now - timedelta(seconds=1) if expired else now + timedelta(minutes=5)
    body = {
        "cmd_id": str(uuid4()),
        "device_id": str(rig.device_id),
        "child_id": str(rig.child_id),
        "kind": kind,
        "args": args,
        "issued_at": (now - timedelta(minutes=1)).isoformat(),
        "not_after": deadline.isoformat(),
    }
    return sign(rig.state.signing_key, body, rig.state.kid)


async def deliver(rig: Provisioned, envelope: SignedEnvelope) -> tuple[str, str]:
    """Wait for the verified command to report its outcome to the server.

    Owner: SV-Client · Task: T-100
    """
    channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
    await channel.handle_envelope(envelope)
    return await ack_for(rig.state, envelope)


@pytest.fixture
async def request_rig(
    production: Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[tuple[Provisioned, RequestStore, StoredRequest, asyncio.Queue[RequestAnswered]]]:
    """Seed the store so decision tests can start with a pending request.

    Owner: SV-Client · Task: T-100
    """
    async with provisioned(production, monkeypatch, loopback=False) as rig:
        store = RequestStore(production / "requests.json")
        entry = StoredRequest(
            eid=str(uuid4()),
            child_id=str(rig.child_id),
            kind="more_time",
            minutes=15,
            reason="homework",
            state="sent",
            created_at=datetime.now(UTC),
        )
        store.save([entry])
        answers: asyncio.Queue[RequestAnswered] = asyncio.Queue()
        rig.agent.bus.subscribe(RequestAnswered, answers.put)
        yield rig, store, entry, answers


RequestRig = tuple[Provisioned, RequestStore, StoredRequest, asyncio.Queue[RequestAnswered]]


async def test_nt3_decision_reaches_tray(request_rig: RequestRig) -> None:
    rig, store, entry, answers = request_rig
    stored_at_offer: list[str] = []

    async def read_disk(answer: RequestAnswered) -> None:
        if answer.status != "pending":
            stored_at_offer.append(store.load()[0].state)

    rig.agent.bus.subscribe(RequestAnswered, read_disk)
    async with enforcing(rig):
        assert await deliver(rig, signed_request_command(rig, entry.eid)) == ("done", "")
        answer = await terminal_answer(answers)
        assert (answer.request_id, answer.status, answer.reason_code) == (entry.eid, "rejected", "by_parent")
        assert stored_at_offer == ["decided"]


async def test_nt3_request_decision_grants_nothing(request_rig: RequestRig) -> None:
    rig, store, entry, _answers = request_rig
    meter = next(module for module in rig.agent.modules if isinstance(module, ScreenTimeMeter))
    async with enforcing(rig):
        before = meter.snapshot()["remaining_sec"]
        assert await deliver(rig, signed_request_command(rig, entry.eid, approve=True)) == ("done", "")
        assert store.load()[0].state == "sent"
        assert meter.snapshot()["remaining_sec"] == before
        assert await deliver(rig, signed_request_command(rig, entry.eid, minutes=12)) == ("done", "")
        assert store.load()[0].decision_minutes == 12
        assert meter.snapshot()["remaining_sec"] == before + 12 * 60


@pytest.mark.parametrize("refusal", ["gate_closed", "no_policy", "expired"])
async def test_nt3_refused_add_minutes_is_not_shown_as_approved(request_rig: RequestRig, refusal: str) -> None:
    rig, store, entry, answers = request_rig
    context = running(rig.agent) if refusal == "no_policy" else enforcing(rig)
    async with context:
        if refusal == "gate_closed":
            await rig.agent.bus.publish(TrayLost(1))
        elif refusal == "no_policy":
            engine = next(module for module in rig.agent.modules if isinstance(module, PolicyEngine))
            engine.active_policy = None  # Suppress the fallback policy to exercise the refusal.
            await rig.agent.bus.publish(TrayConnected(1))
            rig.agent.ctx.trusted_time.sync(rig.agent.ctx.clock.wall())
        grant = signed_request_command(rig, entry.eid, minutes=15, expired=refusal == "expired")
        assert await deliver(rig, grant) == ("rejected", refusal)
        stored = store.load()[0]
        assert (stored.decision, stored.decision_minutes, stored.reason_code) == ("rejected", None, "not_applied")
        if refusal == "gate_closed":
            await rig.agent.bus.publish(TrayConnected(1))
        answer = await terminal_answer(answers)
        assert (answer.status, answer.reason_code) == ("rejected", "not_applied")


async def terminal_answer(answers: asyncio.Queue[RequestAnswered]) -> RequestAnswered:
    """Ignore pending replays while waiting for the first decision.

    Owner: SV-Client · Task: T-100
    """
    async with asyncio.timeout(5):
        while (answer := await answers.get()).status == "pending":
            pass
        return answer


async def test_nt3_request_decided_is_accepted_without_a_tray(request_rig: RequestRig) -> None:
    rig, store, entry, answers = request_rig
    async with running(rig.agent):
        rig.agent.ctx.trusted_time.sync(rig.agent.ctx.clock.wall())
        assert await deliver(rig, signed_request_command(rig, entry.eid)) == ("done", "")
        assert store.load()[0].state == "decided"
        assert answers.empty()
        await rig.agent.bus.publish(TrayConnected(1))
        assert (await terminal_answer(answers)).request_id == entry.eid


async def test_nt3_unknown_or_replayed_decision_is_ignored(request_rig: RequestRig) -> None:
    rig, store, entry, answers = request_rig
    async with enforcing(rig):
        assert await deliver(rig, signed_request_command(rig, str(uuid4()))) == ("done", "")
        command = signed_request_command(rig, entry.eid)
        tampered = command.model_copy(update={"body": command.body | {"not_after": command.body["issued_at"]}})
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        await channel.handle_envelope(tampered)
        assert store.load()[0].state == "sent"
        assert await deliver(rig, command) == ("done", "")
        assert (await terminal_answer(answers)).request_id == entry.eid
        await channel.handle_envelope(command)
        assert answers.empty()
        assert sum(ack.cmd_id == command.body["cmd_id"] for ack in rig.state.acks) == 1


async def test_nt3_reissued_decision_is_idempotent(request_rig: RequestRig) -> None:
    rig, store, entry, answers = request_rig
    async with enforcing(rig):
        assert await deliver(rig, signed_request_command(rig, entry.eid)) == ("done", "")
        await terminal_answer(answers)
        after_first = store.load()
        assert await deliver(rig, signed_request_command(rig, entry.eid)) == ("done", "")
        assert store.load() == after_first
        assert answers.empty()


async def test_nt3_failed_decision_write_is_acknowledged_as_rejected(
    request_rig: RequestRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig, store, entry, _answers = request_rig

    def disk_full(_store: RequestStore, _entries: list[StoredRequest]) -> None:
        raise OSError("disk full")

    async with enforcing(rig):
        monkeypatch.setattr(RequestStore, "save", disk_full)
        assert await deliver(rig, signed_request_command(rig, entry.eid)) == ("rejected", "execution_failed")
        assert store.load()[0].state == "sent"


def meter_of(rig: Provisioned) -> ScreenTimeMeter:
    return next(module for module in rig.agent.modules if isinstance(module, ScreenTimeMeter))


async def test_nt3_granted_minutes_are_on_disk_before_the_answer(request_rig: RequestRig, production: Path) -> None:
    """A power cut right after the answer must not take back the time the child was promised."""
    rig, _store, entry, _answers = request_rig
    async with enforcing(rig):
        assert await deliver(rig, signed_request_command(rig, entry.eid, minutes=12)) == ("done", "")
        saved = StateStore(production / "state" / f"{rig.child_id}.json").load().state
        assert saved is not None
        assert saved.extra_minutes_today == 12


async def test_nt3_one_request_gives_time_once(request_rig: RequestRig) -> None:
    rig, store, entry, _answers = request_rig
    async with enforcing(rig):
        first, second = (signed_request_command(rig, entry.eid, minutes=12) for _ in range(2))
        before = meter_of(rig).snapshot()["remaining_sec"]
        await asyncio.gather(deliver(rig, first), deliver(rig, second))
        assert meter_of(rig).snapshot()["remaining_sec"] == before + 12 * 60
        assert store.load()[0].decision_minutes == 12


async def test_nt3_grant_that_adds_nothing_is_refused_and_keeps_the_parent_lock(request_rig: RequestRig) -> None:
    rig, store, entry, _answers = request_rig
    async with enforcing(rig):
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        meter = meter_of(rig)
        meter._extra_minutes = MAX_EXTRA_MINUTES
        await channel.handle_envelope(rig.state.issue_command(rig.device_id, "lock", None))
        assert meter._overrides.lock_by is not None
        assert await deliver(rig, signed_request_command(rig, entry.eid, minutes=12)) == ("rejected", "not_applied")
        assert meter._overrides.lock_by is not None
        assert store.load()[0].reason_code == "not_applied"


async def test_nt3_minutes_never_answer_a_block_report(request_rig: RequestRig) -> None:
    rig, store, entry, _answers = request_rig
    report = entry.model_copy(update={"kind": "wrong_block", "subject": "site.example", "minutes": 0, "reason": None})
    store.save([report])
    async with enforcing(rig):
        before = meter_of(rig).snapshot()["remaining_sec"]
        assert await deliver(rig, signed_request_command(rig, entry.eid, minutes=12)) == ("rejected", "not_applied")
        assert meter_of(rig).snapshot()["remaining_sec"] == before
        assert store.load()[0].state == "sent"


async def test_nt3_decision_before_the_store_is_loaded_is_rejected(
    request_rig: RequestRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unread file is not an empty one: "done" would lose the decision for good."""
    rig, _store, entry, _answers = request_rig

    def busy(_store: RequestStore) -> list[StoredRequest]:
        raise PermissionError("in use")

    with monkeypatch.context() as patch:
        patch.setattr(RequestStore, "load", busy)
        async with running(rig.agent):
            rig.agent.ctx.trusted_time.sync(rig.agent.ctx.clock.wall())
            command = signed_request_command(rig, entry.eid)
            assert await deliver(rig, command) == ("rejected", "execution_failed")


async def test_nt3_minutes_before_the_store_is_loaded_add_nothing(
    request_rig: RequestRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refused before the ledger moves: otherwise a grant sent again would give the time twice."""
    rig, _store, entry, _answers = request_rig

    def busy(_store: RequestStore) -> list[StoredRequest]:
        raise PermissionError("in use")

    with monkeypatch.context() as patch:
        patch.setattr(RequestStore, "load", busy)
        async with enforcing(rig):
            before = meter_of(rig).snapshot()["remaining_sec"]
            grant = signed_request_command(rig, entry.eid, minutes=12)
            assert await deliver(rig, grant) == ("rejected", "execution_failed")
            assert meter_of(rig).snapshot()["remaining_sec"] == before


@pytest.mark.parametrize("code", ["by_parent", "not_applied", "unsent", "expired"])
async def test_nt3_minutes_for_a_closed_request_add_nothing(request_rig: RequestRig, code: str) -> None:
    """The child was already told "no": minutes would come without an answer, and again with every repeat."""
    rig, store, entry, _answers = request_rig
    changes = {"state": "decided", "decision": "rejected", "reason_code": code, "decided_at": datetime.now(UTC)}
    store.save([entry.model_copy(update=changes)])
    async with enforcing(rig):
        before = meter_of(rig).snapshot()["remaining_sec"]
        for _ in range(2):
            grant = signed_request_command(rig, entry.eid, minutes=12)
            assert await deliver(rig, grant) == ("rejected", "not_applied")
        assert meter_of(rig).snapshot()["remaining_sec"] == before
        assert store.load()[0].reason_code == code


async def test_nt2_purge_removes_the_childs_requests(request_rig: RequestRig, production: Path) -> None:
    rig, store, entry, answers = request_rig
    damaged = production / "requests.json.corrupt-1"
    damaged.write_text("old copy", encoding="utf-8")
    async with enforcing(rig):
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        purge = rig.state.issue_command(rig.device_id, "purge", None)
        await channel.handle_envelope(purge)
        assert await ack_for(rig.state, purge) == ("done", "")
        assert store.load() == []
        assert not damaged.exists()
        answer = await terminal_answer(answers)  # the tray must stop waiting for it
        assert (answer.request_id, answer.status, answer.reason_code) == (entry.eid, "rejected", "expired")


async def test_nt2_purge_is_not_acknowledged_while_requests_remain(
    request_rig: RequestRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig, store, _entry, _answers = request_rig

    def disk_full(_store: RequestStore, _entries: list[StoredRequest]) -> None:
        raise OSError("disk full")

    async with enforcing(rig):
        monkeypatch.setattr(RequestStore, "save", disk_full)
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        purge = rig.state.issue_command(rig.device_id, "purge", None)
        await channel.handle_envelope(purge)
        assert await ack_for(rig.state, purge) == ("rejected", "execution_failed")
        assert len(store.load()) == 1


async def test_nt2_requests_of_another_child_are_dropped_at_start(request_rig: RequestRig) -> None:
    """After the PC was given to another child, nothing of the first one may be sent or shown."""
    rig, store, entry, answers = request_rig
    store.save([entry.model_copy(update={"child_id": str(uuid4()), "state": "queued"})])
    async with enforcing(rig):
        assert store.load() == []
        assert not rig.state.child_requests
        assert answers.empty()


async def test_nt3_heartbeat_command_is_finished_before_the_client_closes(
    request_rig: RequestRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The heartbeat may still bring a command after the channel stopped: shutdown waits for it."""
    rig, store, entry, _answers = request_rig
    entered = asyncio.Event()
    real = ChildRequestService.decide

    async def slow(self: ChildRequestService, *args: object, **kwargs: object) -> bool:
        entered.set()
        await asyncio.sleep(0.1)
        return await real(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(ChildRequestService, "decide", slow)
    sync = next(module for module in rig.agent.modules if isinstance(module, SyncClient))
    channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
    async with enforcing(rig):
        await channel.stop()
        delivery = asyncio.create_task(sync._handle_command(signed_request_command(rig, entry.eid)))
        await entered.wait()
        await sync.stop()
        assert store.load()[0].state == "decided"
        await delivery


async def next_request_update(client: FakePipeConnection) -> ipc.RequestUpdate:
    """Skip status and usage frames while waiting for a request answer.

    Owner: SV-Client · Task: T-100
    """
    async with asyncio.timeout(5):
        while not isinstance(frame := await client.next_message(), ipc.RequestUpdate):
            pass
        return frame


@asynccontextmanager
async def request_tray(agent: agent_module.Agent) -> AsyncIterator[FakePipeConnection]:
    """Use the real bridge with a fake pipe so the test runs without Windows.

    Owner: SV-Client · Task: T-100
    """
    meter = next(module for module in agent.modules if isinstance(module, ScreenTimeMeter))
    server = FakePipeServer()
    bridge = TrayBridge(
        agent.bus,
        agent.ctx,
        server=server,
        sessions=FakeSessionInfo(active=1),
        status=meter.snapshot,
        today=meter.today_rows,
        send_lock_now=True,
    )
    await bridge.start()
    try:
        client = server.connect(1)
        client.client_send_message(ipc.Hello(session_id=1, tray_version="1"))
        yield client
    finally:
        await bridge.stop()


async def test_nt3_production_posts_a_tray_request_and_returns_the_signed_decision(
    production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with provisioned(production, monkeypatch, loopback=False) as rig, running(rig.agent):
        async with request_tray(rig.agent) as client:
            client.client_send_message(ipc.ChildRequest(kind="more_time", minutes=15, reason="homework"))
            pending = await next_request_update(client)
            assert pending.status == "pending"
            await eventually(lambda: bool(rig.state.child_requests))
            assert rig.state.child_requests == [
                {
                    "device_id": str(rig.device_id),
                    "child_id": str(rig.child_id),
                    "eid": pending.request_id,
                    "kind": "more_time",
                    "minutes": 15,
                    "reason": "homework",
                }
            ]
            rig.agent.ctx.trusted_time.sync(rig.agent.ctx.clock.wall())
            assert await deliver(rig, signed_request_command(rig, pending.request_id)) == ("done", "")
            update = await next_request_update(client)
            assert (update.request_id, update.status, update.reason_code) == (
                pending.request_id,
                "rejected",
                "by_parent",
            )


@pytest.mark.parametrize("has_child", [True, False])
async def test_nt3_production_without_sync_answers_unavailable(production: Path, has_child: bool) -> None:
    if has_child:
        (production / "config.toml").write_text(f'child_id = "{uuid4()}"\n', encoding="utf-8")
    agent = agent_module.build_production_agent(platform="darwin")
    answers: asyncio.Queue[RequestAnswered] = asyncio.Queue()
    agent.bus.subscribe(RequestAnswered, answers.put)
    async with running(agent):
        await agent.bus.publish(ChildRequested("more_time", "", 15, "homework", 1))
        answer = await terminal_answer(answers)
        assert (answer.status, answer.reason_code) == ("rejected", "unavailable")
        assert not (production / "requests.json").exists()


def signed_change(
    rig: Provisioned, kind: str, args: dict[str, object], *, child_id: str | None = None
) -> SignedEnvelope:
    """Sign a command with a known time and actor for comparison with the tray reply.

    Owner: SV-Client · Task: T-075
    """
    now = rig.agent.ctx.trusted_time.now()
    return sign(
        rig.state.signing_key,
        {
            "cmd_id": str(uuid4()),
            "device_id": str(rig.device_id),
            "child_id": child_id or str(rig.child_id),
            "kind": kind,
            "args": args,
            "issued_at": (now - timedelta(minutes=2)).isoformat(),
            "not_after": (now + timedelta(minutes=5)).isoformat(),
            "actor_display": "Signed Parent",
        },
        rig.state.kid,
    )


def command_rows(store: RuleChangeStore) -> list[ipc.AuditItemView]:
    """Read the same filtered reply used by the child's tray.

    Owner: SV-Client · Task: T-075
    """
    reply, rejected = changes_report(store.read())
    assert rejected == 0
    return [row for row in reply.items if row.action_code.startswith("command.")]


async def test_t075_signed_commands_render_with_actual_minutes(request_rig: RequestRig, production: Path) -> None:
    """Exercise both direct commands and a grant linked to a request through real intake.

    Owner: SV-Client · Task: T-075
    """
    rig, _, entry, _ = request_rig
    store = RuleChangeStore(production / "rule_changes" / f"{rig.child_id}.jsonl")
    async with enforcing(rig):
        lock = signed_change(rig, "lock", {})
        unlock = signed_change(rig, "unlock", {})
        grant = signed_change(rig, "add_minutes", {"minutes": 12, "request_id": entry.eid})
        for command in (lock, unlock):
            assert await deliver(rig, command) == ("done", "")
        meter_of(rig)._extra_minutes = MAX_EXTRA_MINUTES - 3
        assert await deliver(rig, grant) == ("done", "")
        await eventually(lambda: len(command_rows(store)) == 3)
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        await channel.handle_envelope(grant)
        assert await deliver(rig, signed_change(rig, "purge", {})) == ("done", "")
    reply, rejected = changes_report(store.read())
    assert rejected == 0
    rows = command_rows(store)
    assert [(row.action_code, row.params) for row in rows] == [
        ("command.add_minutes", {"minutes": 3}),
        ("command.unlock", {"minutes": 15}),
        ("command.lock", {}),
    ]
    for row, command in zip(rows, (grant, unlock, lock), strict=True):
        assert row.ts.isoformat() == command.body["issued_at"]
        assert row.actor_display == "Signed Parent"
        assert row.target == socket.gethostname()
        assert str(command.body["cmd_id"]) not in reply.model_dump_json()
    translator = Translator(locale="en")
    decoded = ipc.parse_from_service(ipc.frame(reply)[4:])
    assert isinstance(decoded, ipc.PolicyChanges)
    view = ChangesPresenter(translator).update(decoded)
    assert all(row.summary_text != translator.t("changes.action.unknown") for row in view.rows)


async def test_t075_failed_enforcement_write_adds_no_command_row(
    request_rig: RequestRig, production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed ledger write must never be reported as a successful grant.

    Owner: SV-Client · Task: T-075
    """
    rig, _, _, _ = request_rig
    store = RuleChangeStore(production / "rule_changes" / f"{rig.child_id}.jsonl")

    def fail(*_args: object) -> None:
        raise OSError("ledger unavailable")

    async with enforcing(rig):
        before = meter_of(rig).snapshot()["remaining_sec"]
        monkeypatch.setattr(StateStore, "save", fail)
        assert await deliver(rig, signed_change(rig, "add_minutes", {"minutes": 7})) == ("rejected", "execution_failed")
        assert meter_of(rig).snapshot()["remaining_sec"] == before
    assert not command_rows(store)


async def test_t075_a_lock_works_when_the_ledger_cannot_be_written(
    request_rig: RequestRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A full disk must not take the lock away from the parent.

    Owner: SV-Client · Task: T-075
    """
    rig, _, _, _ = request_rig

    def fail(*_args: object) -> None:
        raise OSError("ledger unavailable")

    async with enforcing(rig):
        monkeypatch.setattr(StateStore, "save", fail)
        assert await deliver(rig, signed_change(rig, "lock", {})) == ("done", "")
        assert meter_of(rig)._overrides.lock_by
        assert await deliver(rig, signed_change(rig, "unlock", {})) == ("done", "")
        assert not meter_of(rig)._overrides.lock_by


async def test_t075_slow_failed_history_write_stays_off_the_command_path(
    request_rig: RequestRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold the history write until after the command has been acknowledged.

    Owner: SV-Client · Task: T-075
    """
    rig, _, _, _ = request_rig
    entered, release = Event(), Event()

    def fail(_store: RuleChangeStore, raw: bytes) -> None:
        assert b"Signed Parent" in raw
        entered.set()
        assert release.wait(5)
        raise PermissionError("history unavailable")

    async with enforcing(rig):
        monkeypatch.setattr(RuleChangeStore, "_replace", fail)
        with capture_logs() as logs:
            try:
                assert await deliver(rig, signed_change(rig, "add_minutes", {"minutes": 7})) == ("done", "")
                await eventually(entered.is_set)
            finally:
                release.set()
            await eventually(lambda: any(row["event"] == "rule_changes_store_failed" for row in logs))
        assert [row for row in logs if row["event"] == "rule_changes_store_failed"] == [
            {"event": "rule_changes_store_failed", "log_level": "warning"}
        ]


async def test_t075_refused_and_housekeeping_commands_leave_history_untouched(
    request_rig: RequestRig, production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pass refusals through verification and execution, then compare the saved file.

    Owner: SV-Client · Task: T-075
    """
    rig, _, entry, _ = request_rig
    path = production / "rule_changes" / f"{rig.child_id}.jsonl"
    async with enforcing(rig):
        await eventually(path.exists)
        before = path.read_bytes()
        channel = next(module for module in rig.agent.modules if isinstance(module, CommandChannel))
        grant = signed_change(rig, "add_minutes", {"minutes": 7})
        tampered = grant.model_copy(update={"body": grant.body | {"actor_display": "Altered"}})
        with capture_logs() as logs:
            await channel.handle_envelope(tampered)
            with monkeypatch.context() as patch:
                patch.setattr(TrustedTime, "has_server_time", lambda _clock: False)
                await channel.handle_envelope(grant)
        assert {row.get("code") for row in logs if row["event"] == "command_rejected"} == {
            "bad_signature",
            "time_unknown",
        }
        assert await deliver(rig, signed_request_command(rig, entry.eid, minutes=3, expired=True)) == (
            "rejected",
            "expired",
        )
        wrong_child = signed_change(rig, "lock", {}, child_id=str(uuid4()))
        assert await deliver(rig, wrong_child) == ("rejected", "wrong_child")
        meter_of(rig)._extra_minutes = MAX_EXTRA_MINUTES
        assert await deliver(rig, grant) == ("rejected", "not_applied")
        await rig.agent.bus.publish(TrayLost(1))
        assert await deliver(rig, signed_change(rig, "lock", {})) == ("rejected", "gate_closed")
        await rig.agent.bus.publish(TrayConnected(1))
        engine = next(module for module in rig.agent.modules if isinstance(module, PolicyEngine))
        engine.active_policy = None
        assert await deliver(rig, signed_change(rig, "unlock", {})) == ("rejected", "no_policy")
        assert await deliver(rig, signed_change(rig, "refresh_policy", {})) == ("done", "")
    assert path.read_bytes() == before


async def test_t075_unlock_at_cap_records_the_closed_slot_override(
    production: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unlock can open a closed slot even when it cannot add daily minutes.

    Owner: SV-Client · Task: T-075
    """
    async with provisioned(production, monkeypatch, loopback=False) as rig:
        closed = Schedule.all_closed().to_b64()
        policy = policy_body(rig.child_id, 1) | {"schedule": {"weekday": closed, "weekend": closed}}
        rig.state.publish_policy(policy)
        async with running(rig.agent):
            await rig.agent.bus.publish(TrayConnected(1))
            meter = meter_of(rig)
            await eventually(lambda: meter.snapshot()["policy_version"] == 1)
            meter._extra_minutes = MAX_EXTRA_MINUTES
            assert await deliver(rig, signed_change(rig, "unlock", {"minutes": 19})) == ("done", "")
            assert 18 * 60 < meter._overrides.schedule_sec <= 19 * 60
        store = RuleChangeStore(production / "rule_changes" / f"{rig.child_id}.jsonl")
        (row,) = command_rows(store)
        assert row.params == {"minutes": 19}


async def test_t075_unlock_at_cap_can_release_the_screen_without_adding_time(
    request_rig: RequestRig, production: Path
) -> None:
    """An unlock in an open slot still asks the lock screen to close.

    Owner: SV-Client · Task: T-075
    """
    rig, _, _, _ = request_rig
    notices: asyncio.Queue[UnlockGranted] = asyncio.Queue()
    rig.agent.bus.subscribe(UnlockGranted, notices.put)
    async with enforcing(rig):
        meter_of(rig)._extra_minutes = MAX_EXTRA_MINUTES
        unlock = signed_change(rig, "unlock", {})
        assert await deliver(rig, unlock) == ("done", "")
        assert notices.get_nowait().cmd_id == unlock.body["cmd_id"]
    store = RuleChangeStore(production / "rule_changes" / f"{rig.child_id}.jsonl")
    (row,) = command_rows(store)
    assert row.params == {"minutes": 0}
