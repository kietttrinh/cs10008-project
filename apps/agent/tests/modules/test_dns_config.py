"""Exercise adapter changes and recovery without touching the host's DNS."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier

import pytest
from ogk_agent.modules import dns_config
from ogk_agent.modules.base import HealthReport
from ogk_agent.modules.dns_config import DnsBackup, DnsBackupError, DnsConfigModule, select_upstreams
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.ports import AdapterDns
from ogk_agent.service.event_bus import EventBus

from apps.agent.tests.service.test_dns_guard_module import make_ctx

DHCP = AdapterDns(1, "LAN", "ipv4", True, True, ("192.0.2.53",))
STATIC = AdapterDns(2, "Wi-Fi", "ipv4", True, False, ("198.51.100.53",))
IPV6 = AdapterDns(1, "LAN", "ipv6", True, False, ("2001:db8::53",))
LOOPBACK = ("127.0.0.1",)
HEALTHY = HealthReport(True)


def module_for(
    path: Path,
    configurator: FakeDnsConfigurator,
    *,
    health: HealthReport = HEALTHY,
    set_upstream: Callable[[list[str]], None] = lambda _servers: None,
    wait_interval: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> DnsConfigModule:
    async def guard_health() -> HealthReport:
        return health

    return DnsConfigModule(
        EventBus(),
        make_ctx(path),
        configurator=configurator,
        backup=DnsBackup(path / "dns_backup.json"),
        guard_health=guard_health,
        upstream_setter=set_upstream,
        wait_interval=wait_interval,
    )


async def test_f2_3_no_apply_before_guard_healthy(tmp_path: Path) -> None:
    fake = FakeDnsConfigurator([DHCP])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, health=HealthReport(False, "not_serving"), set_upstream=upstream.append)
    await module.start()
    try:
        assert not fake.calls
        assert not upstream
        assert not (tmp_path / "dns_backup.json").exists()
    finally:
        await module.stop()


async def test_f2_3_backup_written_once(tmp_path: Path) -> None:
    fake = FakeDnsConfigurator([DHCP])
    module = module_for(tmp_path, fake)
    await module.reconcile_once()
    path = tmp_path / "dns_backup.json"
    first = path.read_bytes()
    assert json.loads(first) == [
        {"index": 1, "alias": "LAN", "family": "ipv4", "dhcp": True, "servers": ["192.0.2.53"]},
    ]
    assert ("set_servers", 1, "ipv4", LOOPBACK) in fake.calls
    fake.calls.clear()
    await module.reconcile_once()
    assert path.read_bytes() == first
    assert all(call[0] not in ("set_servers", "flush") for call in fake.calls)


async def test_corrupt_backup_is_reported_and_preserved(tmp_path: Path) -> None:
    path = tmp_path / "dns_backup.json"
    path.write_bytes(b"[{}]")
    fake = FakeDnsConfigurator([DHCP])
    with pytest.raises(DnsBackupError, match="dns_backup_corrupt"):
        await module_for(tmp_path, fake).reconcile_once()
    assert path.read_bytes() == b"[{}]"
    assert fake.adapters() == [DHCP]
    assert all(call[0] != "flush" for call in fake.calls)


def test_backup_publishes_one_complete_snapshot_with_two_writers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backup = DnsBackup(tmp_path / "dns_backup.json")
    ready = Barrier(2)
    replace_file = dns_config.replace_with_retry

    def stage(source: Path, destination: Path) -> None:
        replace_file(source, destination)
        ready.wait(timeout=2)

    monkeypatch.setattr(dns_config, "replace_with_retry", stage)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(backup.save_if_absent, [DHCP])
        second = pool.submit(backup.save_if_absent, [STATIC])
        first.result(timeout=3)
        second.result(timeout=3)
    assert [entry["index"] for entry in json.loads(backup.path.read_bytes())] in ([1], [2])


@pytest.mark.parametrize("has_ipv6", [False, True])
async def test_f2_3_ipv6_only_when_machine_has_ipv6(tmp_path: Path, has_ipv6: bool) -> None:
    fake = FakeDnsConfigurator([DHCP, IPV6] if has_ipv6 else [DHCP])
    module = module_for(tmp_path, fake, health=HealthReport(True, detail="ipv6_unavailable"))
    await module.reconcile_once()
    expected = [("set_servers", 1, "ipv4", LOOPBACK)]
    if has_ipv6:
        expected.append(("set_servers", 1, "ipv6", ("::1",)))
    assert [call for call in fake.calls if call[0] == "set_servers"] == expected
    assert fake.calls.count(("flush",)) == 1
    assert (await module.health()).ok


def test_f2_3_upstream_excludes_loopback() -> None:
    fake = FakeDnsConfigurator(
        upstreams=["127.0.0.9", "::1", "::ffff:127.0.0.1", "2001:db8:0::2", "192.0.2.53", "192.0.2.53"],
        gateways=["::1", "192.0.2.1"],
    )
    assert select_upstreams(fake, ["2001:db8::2"]) == ["192.0.2.53"]
    assert ("default_gateways",) not in fake.calls
    fake.upstreams = ["127.0.0.1"]
    assert select_upstreams(fake, []) == ["192.0.2.1"]
    assert select_upstreams(fake, ["192.0.2.1"]) == []


async def test_f2_3_reapply_restores_loopback(tmp_path: Path) -> None:
    entered: asyncio.Queue[float] = asyncio.Queue()
    advance = asyncio.Event()

    async def wait_interval(seconds: float) -> None:
        entered.put_nowait(seconds)
        await advance.wait()
        advance.clear()

    fake = FakeDnsConfigurator([DHCP], upstreams=["192.0.2.53"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, wait_interval=wait_interval, set_upstream=upstream.append)
    await module.start()
    try:
        assert await asyncio.wait_for(entered.get(), 1) == 30
        fake.reset_to_dhcp(1, "ipv4")
        fake.add_adapter(STATIC)
        assert (await module.health()).code == "adapter_drift"
        fake.upstreams = ["198.51.100.53"]
        advance.set()
        assert await asyncio.wait_for(entered.get(), 1) == 30
        assert [adapter.servers for adapter in fake.adapters()] == [LOOPBACK, LOOPBACK]
        assert (await module.health()).ok
        assert upstream == [["192.0.2.53"], ["198.51.100.53"]]
        assert fake.calls.count(("flush",)) == 2
        assert len(json.loads((tmp_path / "dns_backup.json").read_bytes())) == 1
    finally:
        await module.stop()


async def test_f2_3_restore_from_backup_dhcp_and_static(tmp_path: Path) -> None:
    absent = replace(STATIC, index=3, alias="Removed")
    path = tmp_path / "dns_backup.json"
    DnsBackup(path).save_if_absent([DHCP, STATIC, absent])
    fake = FakeDnsConfigurator([DHCP, STATIC])
    fake.set_servers(1, "ipv4", LOOPBACK)
    fake.set_servers(2, "ipv4", LOOPBACK)
    fake.calls.clear()
    assert module_for(tmp_path, fake).restore() == 2
    assert fake.calls == [
        ("adapters",),
        ("reset_to_dhcp", 1, "ipv4"),
        ("set_servers", 2, "ipv4", STATIC.servers),
        ("flush",),
    ]
    assert fake.adapters() == [DHCP, STATIC]
    assert path.exists()


async def test_f2_3_restore_resets_an_adapter_that_had_no_dns_configured(tmp_path: Path) -> None:
    """Found on a real Windows machine: an adapter set by hand to an EMPTY list (a VPN adapter) was skipped.

    Skipping left it on 127.0.0.1 after "restore" with no guard behind it. Empty means "nothing
    configured", which is what a reset gives back.
    """
    empty = replace(STATIC, index=5, alias="Virtual", servers=())
    DnsBackup(tmp_path / "dns_backup.json").save_if_absent([empty])
    fake = FakeDnsConfigurator([empty])
    fake.set_servers(5, "ipv4", LOOPBACK)
    fake.calls.clear()
    assert module_for(tmp_path, fake).restore() == 1
    assert ("reset_to_dhcp", 5, "ipv4") in fake.calls
    assert fake.adapters()[0].servers != LOOPBACK


async def test_f2_3_stop_does_not_restore(tmp_path: Path) -> None:
    fake = FakeDnsConfigurator([DHCP])
    module = module_for(tmp_path, fake)
    await module.start()
    await module.stop()
    await module.stop()
    assert fake.adapters()[0].servers == LOOPBACK
    assert ("reset_to_dhcp", 1, "ipv4") not in fake.calls


async def test_f2_3_down_adapter_untouched(tmp_path: Path) -> None:
    down = replace(STATIC, up=False, servers=())
    fake = FakeDnsConfigurator([DHCP, down])
    module = module_for(tmp_path, fake)
    await module.reconcile_once()
    assert fake.adapters()[1] == down
    assert (await module.health()).ok
    assert not any(call[:2] == ("set_servers", 2) for call in fake.calls)
