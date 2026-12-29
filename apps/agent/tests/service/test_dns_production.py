"""Check production DNS wiring without real Windows adapters or privileged sockets."""

import asyncio
from pathlib import Path

import pytest
from dnslib import QTYPE, RCODE, DNSRecord
from ogk_agent.modules.base import HealthReport
from ogk_agent.modules.dns_config import DnsConfigModule
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import UdpUpstream
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service import agent as agent_module
from ogk_agent.service.bus_messages import DomainBlocked, PolicyActivated, SessionChanged, TrayConnected, TrayLost
from ogk_core.domain.policy import DomainRule
from ogk_core.domain.policy import Verdict as RuleVerdict

from apps.agent.tests.service.test_dns_guard_module import ALLOW, BLOCK, Upstream
from apps.agent.tests.service.test_dns_guard_policy_wiring import make_policy, pipeline_answer


@pytest.fixture
def configure_builder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: FakeSessionInfo(active=1))
    monkeypatch.setattr(agent_module, "configure_logging", lambda _path: None)


async def guard_is_healthy() -> HealthReport:
    return HealthReport(True)


def guard_of(agent: agent_module.Agent) -> DnsGuard:
    return next(module for module in agent.modules if isinstance(module, DnsGuard))


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
def test_production_dns_module_order(platform: str, configure_builder: None) -> None:
    agent = agent_module.build_production_agent(platform=platform, dns_configurator=FakeDnsConfigurator())
    expected = ["child_requests", "screen_time", "rule_changes", "policy_engine"]
    if platform == "win32":
        expected = [
            "connected_resources",
            "child_requests",
            "screen_time",
            "app_guard",
            "rule_changes",
            "policy_engine",
            "dns_guard",
            "dns_config",
        ]
        expected.extend(("tray_bridge", "tray_supervisor", "lock_coordinator"))
        assert guard_of(agent)._listen == (("127.0.0.1", 53), ("::1", 53))
    assert [module.name for module in agent.modules] == expected


async def test_production_dns_follows_nt1_gate(configure_builder: None, monkeypatch: pytest.MonkeyPatch) -> None:
    upstream = Upstream()
    monkeypatch.setattr(agent_module, "UdpUpstream", lambda _servers: upstream)
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=FakeDnsConfigurator())
    guard = guard_of(agent)
    policy = make_policy(DomainRule("blocked", "games", RuleVerdict.BLOCK, "Parent", suffix="blocked.example"))
    await agent.bus.publish(TrayConnected(1))
    assert await pipeline_answer(guard, "blocked.example") == ALLOW[0]
    await agent.bus.publish(TrayLost())
    await agent.bus.publish(PolicyActivated(policy))
    assert await pipeline_answer(guard, "blocked.example") == ALLOW[0]
    plain = await guard._pipeline.run(DNSRecord.question("www.google.com"))
    assert all(rr.rtype != QTYPE.CNAME for rr in plain.rr)
    assert str(plain.rr[0].rname) == "www.google.com."
    canary = DNSRecord.question("use-application-dns.net")
    assert (await guard._pipeline.run(canary)).header.rcode == RCODE.NOERROR

    blocked: list[str] = []

    async def record_block(event: DomainBlocked) -> None:
        blocked.append(event.domain)

    agent.bus.subscribe(DomainBlocked, record_block)
    await agent.bus.publish(TrayConnected(1))
    assert await pipeline_answer(guard, "blocked.example") == BLOCK[0]
    await asyncio.sleep(0)
    assert blocked == ["blocked.example"]
    rewritten = await guard._pipeline.run(DNSRecord.question("www.google.com"))
    assert str(rewritten.rr[0].rdata) == "forcesafesearch.google.com."
    assert (await guard._pipeline.run(canary)).header.rcode == RCODE.NXDOMAIN

    await agent.bus.publish(SessionChanged("console_disconnect", 1))
    assert await pipeline_answer(guard, "blocked.example") == ALLOW[0]
    await agent.bus.publish(TrayConnected(1))
    await agent.bus.publish(TrayLost())
    assert await pipeline_answer(guard, "blocked.example") == ALLOW[0]


async def test_production_dns_uses_dhcp_and_updates_upstream(configure_builder: None) -> None:
    fake = FakeDnsConfigurator(upstreams=["192.0.2.53"])
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=fake)
    guard = guard_of(agent)
    module = next(module for module in agent.modules if isinstance(module, DnsConfigModule))
    upstream = guard._pipeline.terminal
    assert isinstance(upstream, UdpUpstream)
    assert upstream.servers == []  # Windows has not been asked yet (T-116).
    module.upstream_setter(module.read_upstreams())
    assert upstream.servers == [("192.0.2.53", 53)]
    fake.upstreams = []
    await module.reconcile_once()
    assert upstream.servers == [("192.0.2.53", 53)]  # The guard is still stopped.
    empty_agent = agent_module.build_production_agent(platform="win32", dns_configurator=fake)
    empty_guard = guard_of(empty_agent)
    reply = await empty_guard._pipeline.run(DNSRecord.question("example.test"))
    assert reply.header.rcode == RCODE.SERVFAIL
    module.upstream_setter(["198.51.100.53"])
    assert upstream.servers == [("198.51.100.53", 53)]


async def test_f2_3_first_upstream_after_a_restart_is_the_hand_set_dns_from_the_backup(
    tmp_path: Path, configure_builder: None
) -> None:
    """The adapters are already on loopback when the service restarts: forward to the saved static DNS, not to DHCP."""
    from ogk_agent.modules.dns_config import BACKUP_FILENAME, DnsBackup
    from ogk_agent.platform.ports import AdapterDns

    original = AdapterDns(2, "Wi-Fi", "ipv4", True, False, ("198.51.100.53",))
    DnsBackup(tmp_path / BACKUP_FILENAME).save_if_absent([original])
    on_loopback = AdapterDns(2, "Wi-Fi", "ipv4", True, False, ("127.0.0.1",))
    fake = FakeDnsConfigurator([on_loopback], upstreams=["192.0.2.53"], gateways=["192.0.2.1"])
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=fake)
    module = next(module for module in agent.modules if isinstance(module, DnsConfigModule))
    module.guard_health = guard_is_healthy
    await module.reconcile_once()  # the first background pass
    upstream = guard_of(agent)._pipeline.terminal
    assert isinstance(upstream, UdpUpstream)
    assert upstream.servers == [("198.51.100.53", 53)]


async def test_f2_6_production_guard_blocks_the_provisioned_doh_hosts(
    tmp_path: Path, configure_builder: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A name that only the data folder knows proves the guard reads the same folder as the NT6 list.
    (tmp_path / "doh_endpoints.csv").write_text("host,ip,note\nresolver.test,192.0.2.53,n\n", encoding="utf-8")
    upstream = Upstream()
    monkeypatch.setattr(agent_module, "UdpUpstream", lambda _servers: upstream)
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=FakeDnsConfigurator())
    guard = guard_of(agent)
    assert await pipeline_answer(guard, "resolver.test") == ALLOW[0]  # the NT1 gate is still closed
    await agent.bus.publish(TrayConnected(1))
    await agent.bus.publish(PolicyActivated(make_policy()))
    assert await pipeline_answer(guard, "resolver.test") == BLOCK[0]
    assert await pipeline_answer(guard, "www.resolver.test") == BLOCK[0]
    assert await pipeline_answer(guard, "other.test") == ALLOW[0]


async def test_f2_3_building_the_agent_never_asks_windows_for_dns_settings(configure_builder: None) -> None:
    """T-116: on a slow PC those PowerShell calls took 38 s, longer than the service may take to start."""
    fake = FakeDnsConfigurator(upstreams=["192.0.2.53"])
    agent_module.build_production_agent(platform="win32", dns_configurator=fake)
    assert fake.calls == []
