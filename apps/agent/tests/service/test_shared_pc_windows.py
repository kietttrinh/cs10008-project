"""The Windows composition of a shared PC: DNS, app blocking and tray follow the console.

Fakes stand in for every Windows service, so this runs on any machine.

Owner: SV-Client · Task: T-084
"""

import asyncio
import hashlib
import shutil
from collections.abc import Iterator
from functools import partial

import pytest
from dnslib import QTYPE, RR, A, DNSRecord
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.profile_resolver import ProfileResolver
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.pipe import FakePipeServer
from ogk_agent.platform.fake.process_monitor import FakeProcessMonitor
from ogk_agent.platform.ports import ProcessStart
from ogk_agent.platform.windows import process_monitor, secrets
from ogk_agent.service import agent as agent_module
from ogk_agent.service.bus_messages import ActiveProfileChanged, SessionChanged, TrayConnected
from ogk_agent.store.profiles import ProfileStore

from apps.agent.tests.service.test_shared_pc import AN, MINH, SESSIONS, SIDS, Pc, eventually, pc, sign

__all__ = ["pc"]  # the fixture


@pytest.fixture
def monitor(pc: Pc, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeProcessMonitor]:
    import ogk_agent.platform.polling_monitor  # noqa: F401  (import before anything fakes the platform)

    fake = FakeProcessMonitor()

    async def upstream(_self: object, ctx: object) -> DNSRecord:
        reply = ctx.req.reply()  # type: ignore[attr-defined]
        reply.add_answer(RR(ctx.qname, QTYPE.A, rdata=A("192.0.2.7"), ttl=60))  # type: ignore[attr-defined]
        return reply

    monkeypatch.setattr(process_monitor, "WmiProcessMonitor", lambda: fake)
    monkeypatch.setattr(secrets, "check_secrets_folder_acl", lambda _folder: None)
    monkeypatch.setattr(agent_module, "DnsGuard", partial(DnsGuard, listen=(("127.0.0.1", 0),)))
    monkeypatch.setattr(agent_module.UdpUpstream, "__call__", upstream)
    monkeypatch.setenv("SystemRoot", str(pc.data_dir / "Windows"))
    yield fake


def build(pc: Pc) -> None:
    """An blocks an.test and an.exe; Minh blocks minh.test and minh.exe."""
    profiles = ProfileStore(pc.data_dir / "profiles.json")
    (pc.data_dir / "policies").mkdir()
    for child, version, name in ((AN, 10, "an"), (MINH, 2, "minh")):
        profiles.bind(SIDS[child], child)
        program = pc.data_dir / f"{name}.exe"
        program.write_bytes(name.encode())
        digest = hashlib.sha256(name.encode()).hexdigest()
        signed = sign(pc, child, version, 60, "--block-domain", f"{name}.test", "--block-app", f"{name}.exe:{digest}")
        shutil.copyfile(signed, pc.data_dir / "policies" / f"{child}.json")
    pc.agent = agent_module.build_production_agent(
        platform="win32", dns_configurator=FakeDnsConfigurator(), pipe_server=FakePipeServer
    )


async def at_the_pc(pc: Pc, child: str | None) -> None:
    """Sit down and wait until the switch has reached every consumer."""
    await pc.sit_down(child)
    await resolver_of(pc).wait_idle()


def resolver_of(pc: Pc) -> ProfileResolver:
    return next(module for module in pc.agent.modules if isinstance(module, ProfileResolver))


def guard_of(pc: Pc) -> DnsGuard:
    return next(module for module in pc.agent.modules if isinstance(module, DnsGuard))


async def blocked(pc: Pc, name: str) -> bool:
    reply = await guard_of(pc)._pipeline.run(DNSRecord.question(name))
    return not reply.rr or str(reply.rr[0].rdata) != "192.0.2.7"


async def filtered(pc: Pc) -> tuple[bool, bool]:
    return await blocked(pc, "an.test"), await blocked(pc, "minh.test")


async def ended(pc: Pc, monitor: FakeProcessMonitor, name: str, pid: int) -> bool:
    start = ProcessStart(pid, f"{name}.exe", float(pid), pc.sessions.active_console_session(), r"PC\kid")
    monitor.paths[(pid, float(pid))] = pc.data_dir / f"{name}.exe"
    monitor.emit(start)
    try:
        async with asyncio.timeout(0.5):
            while (pid, float(pid)) not in monitor.terminated:  # noqa: ASYNC110 - the guard hashes on a thread
                await asyncio.sleep(0.01)
    except TimeoutError:
        return False
    return True


async def test_dns_and_apps_follow_the_child_at_the_console(pc: Pc, monitor: FakeProcessMonitor) -> None:
    build(pc)
    async with pc.running():
        await at_the_pc(pc, AN)
        assert await filtered(pc) == (True, False)
        assert await ended(pc, monitor, "an", 101) and not await ended(pc, monitor, "minh", 102)
        await pc.console(MINH)
        await at_the_pc(pc, MINH)
        assert await filtered(pc) == (False, True)
        assert await ended(pc, monitor, "minh", 201) and not await ended(pc, monitor, "an", 202)
        await pc.console(None)
        await at_the_pc(pc, None)
        assert await filtered(pc) == (False, False)
        assert not await ended(pc, monitor, "an", 301) and not await ended(pc, monitor, "minh", 302)
        await pc.console(AN)
        await at_the_pc(pc, AN)
        assert await filtered(pc) == (True, False)


async def test_the_engine_is_last_to_hear_of_a_switch_among_those_it_feeds(pc: Pc, monitor: FakeProcessMonitor) -> None:
    build(pc)
    async with pc.running():
        await at_the_pc(pc, AN)
        handlers = pc.agent.bus._subs[ActiveProfileChanged]
        owners = [type(h.__self__).__name__ for h in handlers if hasattr(h, "__self__")]
        engine = owners.index("PolicyEngine")
        for name in ("ScreenTimeMeter", "AppGuard", "DnsGuard", "TrayBridge", "ReportingGate"):
            assert name not in owners[engine:], name
            assert name in owners or name == "ReportingGate"


async def test_the_same_child_in_a_new_session_is_filtered_again(pc: Pc, monitor: FakeProcessMonitor) -> None:
    """An logs off and on again; his tray says Hello before the lookup has answered."""
    build(pc)
    async with pc.running():
        await at_the_pc(pc, AN)
        assert await blocked(pc, "an.test")
        pc.sessions.answer.clear()
        pc.sessions.set_active(3)
        for kind, session in (("logoff", SESSIONS[AN]), ("logon", 3), ("unlock", 3)):
            await pc.agent.bus.publish(SessionChanged(kind, session))  # type: ignore[arg-type]
        await pc.agent.bus.publish(TrayConnected(3))
        assert not await blocked(pc, "an.test")  # not confirmed yet: nothing is enforced
        pc.sessions.answer.set()
        await eventually(lambda: resolver_of(pc).confirms(3))
        await resolver_of(pc).wait_idle()
        assert await blocked(pc, "an.test")


async def test_a_binding_added_while_running_ends_the_single_child_mode(pc: Pc, monitor: FakeProcessMonitor) -> None:
    shutil.copyfile(sign(pc, AN, 3, 60, "--block-domain", "an.test"), pc.data_dir / "policy.json")
    (pc.data_dir / "config.toml").write_text(f'child_id = "{AN}"\n', encoding="utf-8")
    pc.agent = agent_module.build_production_agent(
        platform="win32", dns_configurator=FakeDnsConfigurator(), pipe_server=FakePipeServer
    )
    async with pc.running():
        await at_the_pc(pc, AN)
        profiles = ProfileStore(pc.data_dir / "profiles.json")
        profiles.bind(SIDS[AN], AN)
        profiles.bind(SIDS[MINH], MINH)
        resolver_of(pc).refresh()
        await resolver_of(pc).wait_idle()
        assert pc.meter.active_child == AN
        await pc.console(MINH)
        await at_the_pc(pc, MINH)
        # Nobody called `add_child` for Minh: the engine opens his slot itself, on the safe default.
        assert pc.engine.children() == frozenset({AN, MINH})
        assert not await blocked(pc, "an.test")
        active = pc.engine.active_policy
        assert active is not None and (active.child_id, active.version) == (MINH, 0)
