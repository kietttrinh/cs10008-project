"""The production composition of a paired PC against the development server (T-084 integration).

Owner: SV-Client · Task: T-084
"""

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from uuid import UUID, uuid4

import httpx
import pytest
from ogk_agent.modules.command_channel import CommandChannel
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.profile_resolver import ProfileResolver
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.modules.sync_client import SyncClient
from ogk_agent.modules.tray_bridge import TrayBridge
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.firewall import FakeDohBlocker
from ogk_agent.platform.fake.pipe import FakePipeServer
from ogk_agent.platform.fake.process_monitor import FakeProcessMonitor
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.ports import AdapterDns
from ogk_agent.service import agent as agent_module
from ogk_agent.service import connected_wiring
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    ChildRequested,
    RequestAnswered,
    SessionChanged,
    TrayConnected,
    TrayLost,
)
from ogk_agent.service.profile_wiring import ChildDirectory, session_child
from ogk_agent.store import deprovision as deprovision_store
from ogk_agent.store.deprovision import DeprovisionStore
from ogk_agent.store.pinned_keys import load_pinned_keys
from ogk_agent.store.profiles import ProfileStore
from ogk_agent.store.request_store import RequestStore, StoredRequest
from ogk_agent.store.rule_changes import RuleChangeStore
from ogk_agent.store.state_store import AgentState, StateStore

from apps.agent.devkit.dev_server import DevServerState, create_app
from apps.agent.devkit.make_dev_ca import generate_dev_ca
from apps.agent.devkit.provision import provision_device
from apps.agent.devkit.sign_policy import main as sign_policy
from apps.agent.tests.service.test_connected_wiring import command_rows, eventually, policy_body
from apps.agent.tests.service.test_shared_pc import PARENT_SID, SIDS, SlowSessions
from apps.agent.tests.service.test_shared_pc_windows import monitor

__all__ = ["monitor"]  # fixture

AN = "0192f0c4-7a1e-7c3b-9a55-000000000001"
MINH = "0192f0c4-7a1e-7c3b-9a55-000000000002"


@dataclass
class Rig:
    data_dir: Path
    state: DevServerState
    device_id: UUID
    secrets: FakeSecretStore
    sessions: SlowSessions
    dns: FakeDnsConfigurator
    doh: FakeDohBlocker
    agent: agent_module.Agent = None  # type: ignore[assignment]

    def build(self, platform: str = "darwin") -> None:
        self.agent = agent_module.build_production_agent(
            platform=platform,
            secret_store=self.secrets,
            dns_configurator=self.dns,
            doh_blocker=self.doh,
            pipe_server=FakePipeServer,
        )

    def module[T](self, kind: type[T]) -> T:
        return next(module for module in self.agent.modules if isinstance(module, kind))

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator[None]:
        task = asyncio.create_task(self.agent.run())
        try:
            await eventually(self.agent.launched.is_set)
            yield
        finally:
            self.sessions.answer.set()
            self.agent.request_stop()
            await asyncio.wait_for(task, 8)

    async def sit_down(self, child: str, session: int) -> None:
        previous = self.sessions.active_console_session()
        self.sessions.set_sid(SIDS[child])
        self.sessions.set_active(session)
        if previous != session:
            for kind, number in (("console_disconnect", previous), ("console_connect", session), ("unlock", session)):
                await self.agent.bus.publish(SessionChanged(kind, number))  # type: ignore[arg-type]
        meter = self.module(ScreenTimeMeter)
        await eventually(lambda: meter.active_child == child)
        await self.agent.bus.publish(TrayConnected(session))

    async def command(self, kind: str, child: str, minutes: int | None = None) -> tuple[str, str]:
        """Deliver one signed command and return the answer the server received."""
        self.state.devices[self.device_id].child_id = UUID(child)
        envelope = self.state.issue_command(self.device_id, kind, minutes)  # type: ignore[arg-type]
        await self.module(CommandChannel).handle_envelope(envelope)
        return await self.ack(str(envelope.body["cmd_id"]))

    async def ack(self, cmd_id: str) -> tuple[str, str]:
        await eventually(lambda: any(ack.cmd_id == cmd_id for ack in self.state.acks))
        return next((ack.result, ack.code) for ack in self.state.acks if ack.cmd_id == cmd_id)


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    from ogk_agent.service.logging_setup import _remove_managed_handlers

    state_file = tmp_path / "server.json"
    state = DevServerState()
    state.save_to_file(state_file)
    cert = generate_dev_ca(tmp_path / "ca")
    secrets = FakeSecretStore()
    result = provision_device(
        data_dir=tmp_path,
        state_file=state_file,
        server_url="https://127.0.0.1:1",
        ca_file=cert.ca_pem,
        spki_pins=[cert.pin],
        child_id=UUID(AN),
        secret_store=secrets,
    )
    saved = DevServerState.load_from_file(state_file)
    state.signing_key, state.kid = saved.signing_key, saved.kid
    state.devices.update(saved.devices)
    transport = httpx.ASGITransport(app=create_app(state))
    monkeypatch.setattr(
        connected_wiring,
        "make_client",
        lambda *_a, **_k: httpx.AsyncClient(transport=transport, base_url="https://127.0.0.1/api/v1/"),
    )
    sessions = SlowSessions()
    sessions.set_sid(SIDS[AN])
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: sessions)
    monkeypatch.setattr(agent_module, "configure_logging", lambda _dir: _remove_managed_handlers)
    clock = FakeClock(datetime.now(UTC))
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    adapter = AdapterDns(1, "Ethernet", "ipv4", True, True, ("192.0.2.53",))
    dns = FakeDnsConfigurator([adapter], upstreams=["192.0.2.53"])
    return Rig(tmp_path, state, result.device_id, secrets, sessions, dns, FakeDohBlocker())


@pytest.fixture
def pc(rig: Rig) -> Rig:
    """What the `monitor` fixture needs of a PC: its data folder."""
    return rig


def two_children(rig: Rig) -> None:
    profiles = ProfileStore(rig.data_dir / "profiles.json")
    profiles.bind(SIDS[AN], AN)
    profiles.bind(SIDS[MINH], MINH)
    rig.state.devices[rig.device_id].child_ids = [UUID(AN), UUID(MINH)]
    for child, version in ((AN, 3), (MINH, 2)):
        rig.state.publish_policy(policy_body(UUID(child), version))


async def test_two_children_sync_their_own_policies_and_one_is_removed(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        engine = rig.module(PolicyEngine)
        await rig.sit_down(AN, 1)
        await eventually(lambda: engine.policy_versions() == {AN: 3, MINH: 2})
        # Minutes for the child who is not at the PC are credited to him only.
        assert await rig.command("add_minutes", MINH, 15) == ("done", "")
        minh = StateStore(rig.data_dir / "state" / f"{MINH}.json").load().state
        assert minh is not None and minh.extra_minutes_today == 15
        assert rig.module(ScreenTimeMeter).snapshot()["quota_sec"] == 3600
        # A lock for him is acknowledged and locks nobody.
        assert await rig.command("lock", MINH) == ("done", "")
        assert rig.module(ScreenTimeMeter).snapshot()["phase"] != "LOCKED"
        assert await rig.command("purge", MINH) == ("done", "")

        removed = rig.state.queue_deprovision(rig.device_id, UUID(MINH))
        envelope = rig.state.mint_deprovisions(removed)[0]
        await rig.module(CommandChannel).handle_envelope(envelope)
        assert await rig.ack(str(envelope.body["cmd_id"])) == ("done", "")
        assert engine.children() == frozenset({AN})
        assert not (rig.data_dir / "state" / f"{MINH}.json").exists()
        assert rig.module(SyncClient)._status().policy_versions == {AN: 3}


async def filtered_adapters(rig: Rig) -> bool:
    return any(adapter.servers == ("127.0.0.1",) for adapter in rig.dns.adapters())


async def deprovision(rig: Rig, child: str) -> tuple[str, str]:
    removed = rig.state.queue_deprovision(rig.device_id, UUID(child))
    envelope = rig.state.mint_deprovisions(removed)[-1]
    await rig.module(CommandChannel).handle_envelope(envelope)
    return await rig.ack(str(envelope.body["cmd_id"]))


async def test_an_installed_pc_removes_its_only_child_for_good(rig: Rig, monitor: FakeProcessMonitor) -> None:
    """No profiles.json: the developer bundle's single path still has to obey `deprovision`."""
    rig.state.publish_policy(policy_body(UUID(AN), 1))
    rig.build("win32")
    async with rig.running():
        await eventually(lambda: rig.module(PolicyEngine).policy_versions().get(AN) == 1)
        await eventually(lambda: any(a.servers == ("127.0.0.1",) for a in rig.dns.adapters()))
        assert await deprovision(rig, AN) == ("done", "")
        assert not await filtered_adapters(rig)
        assert ("restore",) in rig.doh.calls
        config = next(module for module in rig.agent.modules if module.name == "dns_config")
        await config.reconcile_once()  # type: ignore[attr-defined]
        assert not await filtered_adapters(rig)
    assert (rig.data_dir / "profiles.json").read_text(encoding="utf-8") == "{}"
    rig.build("win32")
    async with rig.running():
        await asyncio.sleep(0.2)
        assert rig.module(PolicyEngine).children() == frozenset()
        assert rig.module(ScreenTimeMeter).active_child is None
        assert not await filtered_adapters(rig)


async def test_a_failed_dns_restore_is_not_reported_done_and_a_later_delivery_finishes(
    rig: Rig, monitor: FakeProcessMonitor, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.state.publish_policy(policy_body(UUID(AN), 1))
    rig.build("win32")
    reset = rig.dns.reset_to_dhcp

    def refuse(*_args: object) -> None:
        raise OSError("refused")

    async with rig.running():
        await eventually(lambda: any(a.servers == ("127.0.0.1",) for a in rig.dns.adapters()))
        monkeypatch.setattr(rig.dns, "reset_to_dhcp", refuse)
        monkeypatch.setattr("ogk_agent.service.dns_tools.RESTORE_PAUSE_SEC", 0.0)
        assert await deprovision(rig, AN) == ("rejected", "execution_failed")
        assert (rig.data_dir / "deprovision.json").exists()
        monkeypatch.setattr(rig.dns, "reset_to_dhcp", reset)
        assert await deprovision(rig, AN) == ("done", "")
        assert not (rig.data_dir / "deprovision.json").exists()
        assert not await filtered_adapters(rig)


@pytest.mark.parametrize(("version", "kept"), [(2, 2), (1, 1)])
def test_a_policy_signed_again_into_the_root_wins_only_when_newer(tmp_path: Path, version: int, kept: int) -> None:
    def signed(out: Path, number: int, quota: int) -> None:
        args = ["--out", str(out), "--child-id", AN, "--version", str(number), "--force"]
        args += ["--quota-weekday", str(quota), "--quota-weekend", str(quota), "--key-file", str(tmp_path / "dev.key")]
        assert sign_policy(args) == 0

    def directory() -> ChildDirectory:
        keys = load_pinned_keys(tmp_path / "keys.json")
        return ChildDirectory(tmp_path, AN, FakeSessionInfo(active=None), keys)

    signed(tmp_path, 1, 30)
    assert directory().storage(AN).policy.load() is not None  # the first start moves it
    directory().storage(AN).policy.save_floor(1)
    signed(tmp_path, version, 45)
    envelope = directory().storage(AN).policy.load()
    assert envelope is not None
    assert envelope.body["version"] == kept
    assert envelope.body["quota_min"]["weekday"] == (45 if kept == 2 else 30)
    assert not (tmp_path / "policy.json").exists()


def stored(child: str) -> StoredRequest:
    return StoredRequest(
        eid=str(uuid4()),
        child_id=child,
        kind="more_time",
        subject="",
        minutes=15,
        reason="homework",
        state="sent",
        created_at=datetime.now(UTC),
        decision=None,
        decided_at=None,
    )


async def test_a_restart_finishes_a_removal_and_keeps_the_siblings_requests(rig: Rig) -> None:
    two_children(rig)
    requests = RequestStore(rig.data_dir / "requests.json")
    requests.save([stored(AN), stored(MINH)])
    state = rig.data_dir / "state" / f"{AN}.json"
    state.parent.mkdir()
    state.write_text("{}", encoding="utf-8")
    DeprovisionStore(rig.data_dir / "deprovision.json").add(AN, started_at=datetime.now(UTC))
    rig.build()
    async with rig.running():
        await eventually(lambda: not (rig.data_dir / "deprovision.json").exists())
        assert [entry.child_id for entry in requests.load()] == [MINH]
        assert not state.exists()
        assert ProfileStore(rig.data_dir / "profiles.json").children() == frozenset({MINH})


async def test_the_developer_bundle_keeps_accepting_requests(rig: Rig) -> None:
    config = rig.data_dir / "config.toml"
    config.write_text(f'child_id = "{AN}"\n', encoding="utf-8")
    requests = RequestStore(rig.data_dir / "requests.json")
    requests.save([stored(AN)])
    rig.build()
    answers: list[RequestAnswered] = []

    async def record(event: RequestAnswered) -> None:
        answers.append(event)

    rig.agent.bus.subscribe(RequestAnswered, record)
    async with rig.running():
        await rig.agent.bus.publish(ChildRequested("more_time", "", 15, "homework", 1, child_id=AN))
        await eventually(lambda: bool(answers))
        assert answers[0].reason_code == "unavailable"  # no server here, as before
        assert [entry.child_id for entry in requests.load()] == [AN]  # nothing was dropped


@pytest.mark.parametrize("damage", ["corrupt", "held"])
async def test_only_a_damaged_tombstone_is_deleted(rig: Rig, monkeypatch: pytest.MonkeyPatch, damage: str) -> None:
    two_children(rig)
    path = rig.data_dir / "deprovision.json"
    DeprovisionStore(path).add(AN, started_at=datetime.now(UTC))
    if damage == "corrupt":
        path.write_text("{", encoding="utf-8")
    else:

        def held(*_args: object, **_kwargs: object) -> bytes:
            raise PermissionError("held by a scanner")

        monkeypatch.setattr(deprovision_store, "read_bytes_with_retry", held)
    rig.build()
    async with rig.running():
        assert path.exists() is (damage == "held")


async def synced(rig: Rig) -> None:
    await rig.sit_down(AN, 1)
    await eventually(lambda: rig.module(PolicyEngine).policy_versions() == {AN: 3, MINH: 2})


def saved_state(rig: Rig, child: str) -> AgentState:
    state = StateStore(rig.data_dir / "state" / f"{child}.json").load().state
    assert state is not None
    return state


async def test_an_adapter_that_is_gone_does_not_block_the_removal(
    rig: Rig, monitor: FakeProcessMonitor, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.state.publish_policy(policy_body(UUID(AN), 1))
    rig.dns.add_adapter(AdapterDns(2, "USB", "ipv4", True, True, ("192.0.2.53",)))
    rig.build("win32")
    async with rig.running():
        await eventually(lambda: all(a.servers == ("127.0.0.1",) for a in rig.dns.adapters()))
        present = rig.dns.adapters
        monkeypatch.setattr(rig.dns, "adapters", lambda: [a for a in present() if a.index == 1])
        assert await deprovision(rig, AN) == ("done", "")
        assert ("restore",) in rig.doh.calls
        assert not (rig.data_dir / "deprovision.json").exists()


async def test_the_firewall_is_restored_even_when_an_adapter_cannot_be(
    rig: Rig, monitor: FakeProcessMonitor, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.state.publish_policy(policy_body(UUID(AN), 1))
    rig.build("win32")

    def refuse(*_args: object) -> None:
        raise OSError("refused")

    async with rig.running():
        await eventually(lambda: any(a.servers == ("127.0.0.1",) for a in rig.dns.adapters()))
        monkeypatch.setattr(rig.dns, "reset_to_dhcp", refuse)
        monkeypatch.setattr("ogk_agent.service.dns_tools.RESTORE_PAUSE_SEC", 0.0)
        assert await deprovision(rig, AN) == ("rejected", "execution_failed")
        assert ("restore",) in rig.doh.calls


async def test_an_already_gone_answer_still_finishes_the_teardown(rig: Rig, monitor: FakeProcessMonitor) -> None:
    (rig.data_dir / "profiles.json").write_text("{}", encoding="utf-8")  # erased, then the tombstone was damaged
    rig.build("win32")
    async with rig.running():
        await eventually(rig.agent.ctx.trusted_time.has_server_time)  # a command is judged by the server's time
        assert await deprovision(rig, AN) == ("done", "")
        assert ("restore",) in rig.doh.calls


async def test_unlock_lifts_the_lock_of_the_child_who_is_away(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        await synced(rig)
        assert await rig.command("lock", AN) == ("done", "")
        await rig.sit_down(MINH, 2)
        assert saved_state(rig, AN).parent_lock_by is not None
        assert await rig.command("unlock", AN) == ("done", "")
        assert saved_state(rig, AN).parent_lock_by is None
        assert saved_state(rig, AN).extra_minutes_today == 15  # as for the child at the PC


async def test_a_child_who_signs_in_during_removal_is_not_written_back(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        await synced(rig)
        DeprovisionStore(rig.data_dir / "deprovision.json").add(MINH, started_at=datetime.now(UTC))
        state = rig.data_dir / "state" / f"{MINH}.json"
        state.unlink(missing_ok=True)
        await rig.agent.bus.publish(ActiveProfileChanged(MINH, True))  # a lookup that was in flight
        assert rig.module(ScreenTimeMeter).active_child is None
        assert rig.module(PolicyEngine).active_child is None
        assert await rig.module(ScreenTimeMeter).grant_minutes(MINH, "late", 5) == 0
        assert not state.exists()


async def test_removing_the_child_at_the_pc_leaves_no_state_file(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        await synced(rig)
        assert await deprovision(rig, AN) == ("done", "")
        assert not (rig.data_dir / "state" / f"{AN}.json").exists()


async def test_the_tray_of_a_removed_child_is_told_about_a_pending_request(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    answers: list[RequestAnswered] = []

    async def record(event: RequestAnswered) -> None:
        answers.append(event)

    rig.agent.bus.subscribe(RequestAnswered, record)
    async with rig.running():
        await synced(rig)
        await rig.agent.bus.publish(ChildRequested("more_time", "", 15, "homework", 1, child_id=AN))
        await eventually(lambda: bool(answers))
        assert answers[-1].status == "pending"
        assert await deprovision(rig, AN) == ("done", "")
        await eventually(lambda: answers[-1].status != "pending")
        assert answers[-1].session_id == 1


async def test_a_damaged_map_neither_blocks_the_erasure_nor_revives_the_config_child(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        await synced(rig)
        (rig.data_dir / "profiles.json").write_text("{", encoding="utf-8")
        assert (await deprovision(rig, MINH))[0] == "rejected"
        assert (rig.data_dir / "deprovision.json").exists()
        assert not (rig.data_dir / "policies" / f"{MINH}.json").exists()
    rig.build()
    assert rig.module(PolicyEngine).children() == frozenset()


async def test_removal_deletes_what_an_interrupted_save_left_behind(rig: Rig) -> None:
    two_children(rig)
    left = [
        rig.data_dir / "state" / f".{AN}.json-abc123.tmp",
        rig.data_dir / "policies" / f"{AN}.json.{'a' * 32}.tmp",
        rig.data_dir / "policies" / f"{AN}.floor.{'b' * 32}.tmp",
        rig.data_dir / "rule_changes" / f"{AN}.jsonl.{'c' * 32}.tmp",
        rig.data_dir / ".requests.json-zz.tmp",
    ]
    for path in left:
        path.parent.mkdir(exist_ok=True)
        path.write_text("data of An", encoding="utf-8")
    rig.build()
    async with rig.running():
        await rig.sit_down(MINH, 2)
        assert await deprovision(rig, AN) == ("done", "")
        assert [path.name for path in left if path.exists()] == []


async def test_one_bound_child_is_reported_while_a_parent_is_at_the_pc(rig: Rig) -> None:
    ProfileStore(rig.data_dir / "profiles.json").bind(SIDS[AN], AN)
    rig.state.publish_policy(policy_body(UUID(AN), 3))
    rig.build()
    async with rig.running():
        await rig.sit_down(AN, 1)
        await eventually(lambda: rig.module(PolicyEngine).policy_versions() == {AN: 3})
        rig.sessions.set_sid(PARENT_SID)
        rig.sessions.set_active(3)
        await rig.agent.bus.publish(SessionChanged("console_connect", 3))
        await eventually(lambda: rig.module(ScreenTimeMeter).active_child is None)
        sync = rig.module(SyncClient)
        beat = json.loads(sync._heartbeat(sync._status(), include_map=False))
        assert (beat["policy_version"], beat["state"], beat["used_today_sec"]) == (3, "IDLE", 0)


@pytest.mark.parametrize(("present", "expected"), [(True, "gate_closed"), (False, "")])
async def test_minutes_for_the_child_at_a_closed_gate_are_refused_as_such(
    rig: Rig, present: bool, expected: str
) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        await synced(rig)
        await rig.module(ProfileResolver).wait_idle()  # settled: this is NT1, not a sign-in
        await rig.agent.bus.publish(TrayLost(1))
        result = await rig.command("add_minutes", AN if present else MINH, 5)
        assert result == (("rejected", expected) if present else ("done", ""))


async def test_unlock_does_not_write_under_the_meter_that_is_switching(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        await synced(rig)
        meter = rig.module(ScreenTimeMeter)
        assert meter.active_child == AN
        with pytest.raises(OSError, match="child_is_switching"):
            await meter.unlock_child(AN, 15)


async def test_a_retried_removal_still_tells_the_tray(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    two_children(rig)
    rig.build()
    answers: list[RequestAnswered] = []

    async def record(event: RequestAnswered) -> None:
        answers.append(event)

    rig.agent.bus.subscribe(RequestAnswered, record)
    real = Path.unlink
    held = [True]

    def unlink(self: Path, missing_ok: bool = False) -> None:
        if held[0] and self.name == f"{AN}.json" and self.parent.name == "policies":
            raise PermissionError("held by a scanner")
        real(self, missing_ok=missing_ok)

    async with rig.running():
        await synced(rig)
        await rig.agent.bus.publish(ChildRequested("more_time", "", 15, "homework", 1, child_id=AN))
        await eventually(lambda: bool(answers))
        monkeypatch.setattr(Path, "unlink", unlink)
        assert await deprovision(rig, AN) == ("rejected", "execution_failed")
        held[0] = False
        assert await deprovision(rig, AN) == ("done", "")
        await eventually(lambda: answers[-1].status != "pending")
        assert answers[-1].session_id == 1


def yesterday(rig: Rig, child: str) -> None:
    """The child last used the PC the day before: his first tick today starts a new day."""
    now = datetime.now(UTC)
    state = AgentState(
        version=1,
        last_trusted_time=now - timedelta(days=1),
        day=(now - timedelta(days=1)).date(),
        used_today_sec=600,
        budgets_used={},
        mono_since_reset_sec=80_000.0,
    )
    StateStore(rig.data_dir / "state" / f"{child}.json").save(state)


def quota(rig: Rig) -> object:
    return rig.module(ScreenTimeMeter).snapshot()["quota_sec"]


async def test_minutes_that_arrive_while_the_child_signs_out_are_kept_once(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        await synced(rig)
        await rig.module(ProfileResolver).wait_idle()  # every module has heard who is there
        rig.sessions.answer.clear()  # Windows is slow to say who is there now
        await rig.agent.bus.publish(SessionChanged("logoff", 1))
        assert await rig.command("add_minutes", AN, 15) == ("done", "")
        rig.sessions.set_sid(None)
        rig.sessions.answer.set()
        await eventually(lambda: rig.module(PolicyEngine).active_child is None)
        assert saved_state(rig, AN).extra_minutes_today == 15
        await rig.sit_down(AN, 3)
        await eventually(lambda: quota(rig) == 3600 + 15 * 60)
        await rig.module(ScreenTimeMeter).tick_once()
        assert quota(rig) == 3600 + 15 * 60


async def test_minutes_for_the_child_who_just_left_are_kept_while_the_next_one_arrives(rig: Rig) -> None:
    """The meter has let go of An, the engine has not yet, and Minh has no tray."""
    two_children(rig)
    rig.build()
    results: list[tuple[str, str]] = []

    async def between(event: ActiveProfileChanged) -> None:
        if event.child_id == MINH and not results:
            assert rig.module(PolicyEngine).active_child == AN
            results.append(await rig.command("add_minutes", AN, 15))

    rig.agent.bus.subscribe(ActiveProfileChanged, between)  # after the meter, before the engine
    async with rig.running():
        await synced(rig)
        await rig.module(ProfileResolver).wait_idle()  # every module has heard who is there
        await rig.sit_down(MINH, 2)
        await eventually(lambda: bool(results))
        assert results == [("done", "")]
        assert saved_state(rig, AN).extra_minutes_today == 15


async def test_minutes_that_arrive_while_the_child_signs_in_survive_his_new_day(rig: Rig) -> None:
    two_children(rig)
    yesterday(rig, AN)
    rig.build()
    results: list[tuple[str, str]] = []

    async def between(event: ActiveProfileChanged) -> None:
        if event.child_id == AN and not results:
            assert rig.module(ScreenTimeMeter).active_child == AN
            assert rig.module(PolicyEngine).active_child is None
            results.append(await rig.command("add_minutes", AN, 15))

    rig.agent.bus.subscribe(ActiveProfileChanged, between)
    async with rig.running():
        await synced(rig)
        await rig.module(ProfileResolver).wait_idle()  # every module has heard who is there
        assert results == [("done", "")]
        await rig.module(ScreenTimeMeter).tick_once()
        await eventually(lambda: quota(rig) == 3600 + 15 * 60)
        assert rig.module(ScreenTimeMeter).snapshot()["used_sec"] == 0


async def test_the_change_log_is_only_for_the_session_of_the_confirmed_child(rig: Rig) -> None:
    two_children(rig)
    rig.build()
    async with rig.running():
        await synced(rig)
        await rig.module(ProfileResolver).wait_idle()  # every module has heard who is there
        meter = rig.module(ScreenTimeMeter)
        resolver = rig.module(ProfileResolver)
        directory = ChildDirectory(rig.data_dir, AN, rig.sessions)
        child_of = session_child(directory, resolver)
        confirmed = agent_module._confirmed_child(directory, lambda: meter.active_child, child_of)
        pick = agent_module._child_log(directory, confirmed)
        assert (picked := pick(1)) is not None and picked[0] == AN
        assert pick(2) is None  # another session asks while An is still the confirmed child


async def test_nt5_rules_are_only_for_the_session_of_the_confirmed_child(rig: Rig) -> None:
    """Owner: SV-Client · Task: T-115"""
    two_children(rig)
    rig.build("win32")
    async with rig.running():
        await synced(rig)
        await rig.module(ProfileResolver).wait_idle()
        rules = rig.module(TrayBridge)._rules
        assert rules is not None
        assert (mine := rules(1)) is not None and (mine.child_id, mine.version) == (AN, 3)
        assert rules(2) is None  # another session asks while An is still the confirmed child
        await rig.sit_down(MINH, 2)
        await rig.module(ProfileResolver).wait_idle()
        assert (other := rules(2)) is not None and (other.child_id, other.version) == (MINH, 2)
        assert rules(1) is None
        rig.sessions.answer.clear()  # Windows is slow to say who signs in next
        rig.sessions.set_sid("S-1-5-21-9-9-9-500")  # a parent sits down
        rig.sessions.set_active(3)
        await rig.agent.bus.publish(SessionChanged("console_connect", 3))
        assert rules(3) is None  # not looked up yet
        rig.sessions.answer.set()
        await rig.module(ProfileResolver).wait_idle()
        assert rules(3) is None and rules(2) is None


async def test_nt5_rules_wait_while_a_new_account_binding_is_looked_up(rig: Rig) -> None:
    """An moves to another Windows account: the old account must not read the rules in between.

    Owner: SV-Client · Task: T-115
    """
    two_children(rig)
    rig.build("win32")
    async with rig.running():
        await synced(rig)
        resolver = rig.module(ProfileResolver)
        await resolver.wait_idle()
        rules = rig.module(TrayBridge)._rules
        assert rules is not None and rules(1) is not None
        rig.sessions.answer.clear()  # hold the new lookup open
        profiles = ProfileStore(rig.data_dir / "profiles.json")
        profiles.unbind(AN)
        profiles.bind("S-1-5-21-9-9-9-700", AN)
        resolver.refresh()  # what the service does after every change of the map
        assert rules(1) is None
        rig.sessions.answer.set()
        await resolver.wait_idle()
        assert rules(1) is None  # the account is nobody's now
        rig.sessions.set_sid("S-1-5-21-9-9-9-700")
        resolver.refresh()
        await resolver.wait_idle()
        assert (mine := rules(1)) is not None and mine.child_id == AN


async def test_t075_away_commands_survive_restart_and_purge_until_removal(rig: Rig) -> None:
    """Only the away child's log gets the credit and unlock.

    Owner: SV-Client · Task: T-075
    """
    two_children(rig)
    rig.build()
    path = rig.data_dir / "rule_changes" / f"{MINH}.jsonl"
    minh = RuleChangeStore(path)
    an = RuleChangeStore(rig.data_dir / "rule_changes" / f"{AN}.jsonl")
    async with rig.running():
        await synced(rig)
        envelope = rig.state.issue_command(rig.device_id, "add_minutes", 15, child_id=UUID(MINH))
        await rig.module(CommandChannel).handle_envelope(envelope)
        assert await rig.ack(str(envelope.body["cmd_id"])) == ("done", "")
        assert await rig.command("lock", MINH) == ("done", "")
        assert await rig.command("unlock", MINH, 9) == ("done", "")
    assert [(row.action_code, row.params["minutes"]) for row in command_rows(minh)] == [
        ("command.unlock", 9),
        ("command.add_minutes", 15),
    ]
    assert all(row.params["actor_assumed"] is True for row in command_rows(minh))
    state = minh.load()
    assert state is not None and state.processed_version == 0 and state.snapshot is None
    assert not command_rows(an)
    rig.build()
    async with rig.running():
        await synced(rig)
        await rig.module(CommandChannel).handle_envelope(envelope)
        await rig.sit_down(MINH, 2)
        await eventually(lambda: any(row["action_code"] == "policy.first_applied" for row in minh.read()))
        before = path.read_bytes()
        assert await rig.command("purge", MINH) == ("done", "")
        assert path.read_bytes() == before
        assert len(command_rows(minh)) == 2
        assert await deprovision(rig, MINH) == ("done", "")
        await rig.module(CommandChannel).handle_envelope(envelope)
    assert not path.exists()


async def test_t075_removal_waits_for_an_in_flight_history_write(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rename already in progress must finish before the child's files are erased.

    Owner: SV-Client · Task: T-075
    """
    two_children(rig)
    rig.build()
    entered, release = Event(), Event()
    writes: list[bytes] = []
    replace = RuleChangeStore._replace
    path = rig.data_dir / "rule_changes" / f"{MINH}.jsonl"

    def held(store: RuleChangeStore, raw: bytes) -> None:
        if b"command.add_minutes" in raw:
            writes.append(raw)
            entered.set()
            assert release.wait(5)
        replace(store, raw)

    async with rig.running():
        await synced(rig)
        monkeypatch.setattr(RuleChangeStore, "_replace", held)
        removal = None
        try:
            assert await rig.command("add_minutes", MINH, 5) == ("done", "")
            await eventually(entered.is_set)
            assert await rig.command("add_minutes", MINH, 3) == ("done", "")
            removal = asyncio.create_task(deprovision(rig, MINH))
            await eventually(lambda: MINH in DeprovisionStore(rig.data_dir / "deprovision.json").list())
            assert not removal.done()
        finally:
            release.set()
            if removal is not None:
                assert await removal == ("done", "")
    assert not path.exists()
    assert len(writes) == 1  # The grant queued behind the in-progress write was fenced out.
    assert not list(path.parent.glob(f"{path.name}.*.tmp"))
