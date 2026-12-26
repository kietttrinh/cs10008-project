"""The production composition of a paired PC against the development server (T-084 integration).

Owner: SV-Client · Task: T-084
"""

import asyncio
import contextlib
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from ogk_agent.modules.command_channel import CommandChannel
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.modules.sync_client import SyncClient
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
from ogk_agent.service.bus_messages import ChildRequested, RequestAnswered, SessionChanged, TrayConnected
from ogk_agent.service.profile_wiring import ChildDirectory
from ogk_agent.store import deprovision as deprovision_store
from ogk_agent.store.deprovision import DeprovisionStore
from ogk_agent.store.pinned_keys import load_pinned_keys
from ogk_agent.store.profiles import ProfileStore
from ogk_agent.store.request_store import RequestStore, StoredRequest
from ogk_agent.store.state_store import StateStore

from apps.agent.devkit.dev_server import DevServerState, create_app
from apps.agent.devkit.make_dev_ca import generate_dev_ca
from apps.agent.devkit.provision import provision_device
from apps.agent.devkit.sign_policy import main as sign_policy
from apps.agent.tests.service.test_connected_wiring import policy_body
from apps.agent.tests.service.test_shared_pc import SIDS, SlowSessions, eventually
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
