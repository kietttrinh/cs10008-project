"""Exercise adapter changes and recovery without touching the host's DNS."""

import asyncio
import json
import socket
import threading
from collections.abc import Awaitable, Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from typing import Any

import pytest
from ogk_agent.modules import dns_config
from ogk_agent.modules.base import HealthReport
from ogk_agent.modules.dns_config import (
    DnsBackup,
    DnsBackupError,
    DnsConfigModule,
    quick_upstreams,
    restore_adapters,
    select_upstreams,
)
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.ports import AdapterDns, ConnectedDns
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
    nobody_bound: Callable[[], bool] | None = None,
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
        nobody_bound=nobody_bound,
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
        {"index": 1, "alias": "LAN", "family": "ipv4", "dhcp": True, "servers": ["192.0.2.53"], "pointed": True},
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
        fake.upstreams = ["198.51.100.53"]
        advance.set()
        assert await asyncio.wait_for(entered.get(), 1) == 30
        assert [adapter.servers for adapter in fake.adapters()] == [LOOPBACK, LOOPBACK]
        assert (await module.health()).ok
        assert upstream == [["192.0.2.53"], ["198.51.100.53"]]
        assert fake.calls.count(("flush",)) == 2
        # The adapter that appeared later is backed up too, with its ORIGINAL settings.
        saved = json.loads((tmp_path / "dns_backup.json").read_bytes())
        assert [(entry["index"], entry["servers"]) for entry in saved] == [(1, ["192.0.2.53"]), (2, ["198.51.100.53"])]
    finally:
        await module.stop()


async def test_f2_3_restore_from_backup_dhcp_and_static(tmp_path: Path) -> None:
    absent = replace(STATIC, index=3, alias="Removed")
    path = tmp_path / "dns_backup.json"
    backup = DnsBackup(path)
    backup.save_if_absent([DHCP, STATIC, absent])
    backup.mark_pointed([DHCP, STATIC, absent])  # what the running service did before it wrote to them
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
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([empty])
    backup.mark_pointed([empty])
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
    await module.wait_first_pass()  # the adapters are on loopback now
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


def saved_file(path: Path) -> list[dict[str, object]]:
    return json.loads((path / "dns_backup.json").read_bytes())


@pytest.mark.parametrize(
    ("family", "servers"),
    [
        ("ipv4", ("127.0.0.1",)),
        ("ipv4", ("127.0.0.53",)),
        ("ipv6", ("::1",)),
        ("ipv6", ("::ffff:127.0.0.1",)),
        ("ipv4", ("127.0.0.1", "::1")),
    ],
)
def test_f2_3_backup_never_stores_loopback_as_the_original(
    tmp_path: Path, family: str, servers: tuple[str, ...]
) -> None:
    """An adapter already on loopback must come back from DHCP, never go back to loopback."""
    poisoned = AdapterDns(4, "Left on loopback", family, True, False, servers)  # type: ignore[arg-type]
    DnsBackup(tmp_path / "dns_backup.json").save_if_absent([poisoned])
    (entry,) = saved_file(tmp_path)
    entry.pop("pointed")  # whether it counts as pointed is covered by the T-060 round 2 tests
    assert entry == {"index": 4, "alias": "Left on loopback", "family": family, "dhcp": True, "servers": []}


def test_f2_3_backup_keeps_real_servers_next_to_a_loopback_one(tmp_path: Path) -> None:
    mixed = AdapterDns(4, "Mixed", "ipv4", True, False, ("127.0.0.1", "198.51.100.53"))
    DnsBackup(tmp_path / "dns_backup.json").save_if_absent([mixed])
    assert saved_file(tmp_path)[0]["servers"] == ["198.51.100.53"]
    assert saved_file(tmp_path)[0]["dhcp"] is False


def test_f2_3_restore_resets_a_poisoned_backup_entry_instead_of_setting_loopback(tmp_path: Path) -> None:
    """A backup file written by an older build may already hold loopback: do not copy it back."""
    path = tmp_path / "dns_backup.json"
    path.write_text(
        '[{"index":1,"alias":"LAN","family":"ipv4","dhcp":false,"servers":["127.0.0.1"]},'
        '{"index":1,"alias":"LAN","family":"ipv6","dhcp":false,"servers":["::1"]}]',
        encoding="utf-8",
    )
    fake = FakeDnsConfigurator([DHCP, replace(IPV6, servers=("::1",))])
    fake.set_servers(1, "ipv4", LOOPBACK)
    fake.calls.clear()
    assert restore_adapters(fake, DnsBackup(path)) == 2
    assert not [call for call in fake.calls if call[0] == "set_servers"]
    assert ("reset_to_dhcp", 1, "ipv4") in fake.calls
    assert ("reset_to_dhcp", 1, "ipv6") in fake.calls
    assert all(adapter.servers not in (LOOPBACK, ("::1",)) for adapter in fake.adapters())


def test_f2_3_add_missing_appends_only_new_adapters_and_never_edits_old_ones(tmp_path: Path) -> None:
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([DHCP])
    first = saved_file(tmp_path)
    changed_dhcp = replace(DHCP, dhcp=False, servers=("127.0.0.1",))  # same key, different content
    assert backup.add_missing([changed_dhcp, STATIC]) == 1
    assert saved_file(tmp_path) == [
        *first,
        {
            "index": 2,
            "alias": "Wi-Fi",
            "family": "ipv4",
            "dhcp": False,
            "servers": ["198.51.100.53"],
            "pointed": False,
        },
    ]
    before = backup.path.read_bytes()
    assert backup.add_missing([DHCP, STATIC]) == 0
    assert backup.path.read_bytes() == before


def test_f2_3_add_missing_applies_the_loopback_rule(tmp_path: Path) -> None:
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([DHCP])
    backup.add_missing([replace(STATIC, servers=("127.0.0.1",))])
    assert saved_file(tmp_path)[1]["dhcp"] is True
    assert saved_file(tmp_path)[1]["servers"] == []


def test_f2_3_add_missing_refuses_a_corrupt_file_and_leaves_it_alone(tmp_path: Path) -> None:
    path = tmp_path / "dns_backup.json"
    path.write_bytes(b"[{}]")
    with pytest.raises(DnsBackupError, match="dns_backup_corrupt"):
        DnsBackup(path).add_missing([STATIC])
    assert path.read_bytes() == b"[{}]"


def test_f2_3_add_missing_keeps_the_old_file_when_the_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([DHCP])
    before = backup.path.read_bytes()

    def fail(_source: Path, _destination: Path) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(dns_config, "replace_with_retry", fail)
    with pytest.raises(OSError, match="disk full"):
        backup.add_missing([STATIC])
    assert backup.path.read_bytes() == before
    assert [item.name for item in tmp_path.iterdir()] == ["dns_backup.json"]


async def test_f2_3_adapter_added_later_is_backed_up_with_its_original_settings_and_restored(tmp_path: Path) -> None:
    """A VPN or USB adapter that appears after the first snapshot must not stay on loopback forever."""
    fake = FakeDnsConfigurator([DHCP])
    module = module_for(tmp_path, fake)
    await module.reconcile_once()
    vpn = AdapterDns(9, "VPN", "ipv4", True, False, ("203.0.113.9",))
    fake.add_adapter(vpn)
    await module.reconcile_once()
    assert fake.adapters()[1].servers == LOOPBACK
    assert [(e["index"], e["servers"]) for e in saved_file(tmp_path)] == [(1, ["192.0.2.53"]), (9, ["203.0.113.9"])]
    assert module.restore() == 2
    assert fake.adapters() == [DHCP, vpn]


async def test_f2_3_adapter_already_in_the_backup_is_not_touched_again(tmp_path: Path) -> None:
    fake = FakeDnsConfigurator([DHCP])
    module = module_for(tmp_path, fake)
    await module.reconcile_once()
    first = (tmp_path / "dns_backup.json").read_bytes()
    fake.reset_to_dhcp(1, "ipv4")  # a DHCP renewal puts the adapter back on a changed lease
    fake.add_adapter(replace(DHCP, servers=("192.0.2.99",)))
    await module.reconcile_once()
    assert (tmp_path / "dns_backup.json").read_bytes() == first


async def test_health_never_asks_the_operating_system(tmp_path: Path) -> None:
    """On Windows every adapter query is a PowerShell call of several seconds; the Supervisor allows 1 s.

    Found on the Windows 10 machine: a health check that queried the adapters timed out every
    time and the Supervisor restarted the module in a loop. Health must only read what the
    last pass already learned.
    """
    fake = FakeDnsConfigurator([DHCP])
    module = module_for(tmp_path, fake)
    await module.start()
    await module.wait_first_pass()
    fake.calls.clear()
    assert (await module.health()).ok
    assert fake.calls == []
    await module.stop()


async def test_start_does_not_wait_for_the_first_adapter_pass(tmp_path: Path) -> None:
    """The first pass takes seconds on Windows; start() must return at once so startup stays short."""
    release = threading.Event()

    class SlowConfigurator(FakeDnsConfigurator):
        def adapters(self):  # type: ignore[no-untyped-def]
            release.wait(5)
            return super().adapters()

    module = module_for(tmp_path, SlowConfigurator([DHCP]))
    await asyncio.wait_for(module.start(), 1)
    release.set()
    await asyncio.wait_for(module.wait_first_pass(), 5)
    await module.stop()


async def test_a_failed_pass_is_reported_by_health_and_retried(tmp_path: Path) -> None:
    """A transient failure of one pass must not end the loop: the next pass tries again."""
    attempts: list[int] = []

    class Flaky(FakeDnsConfigurator):
        def set_servers(self, index, family, servers):  # type: ignore[no-untyped-def]
            attempts.append(index)
            if len(attempts) == 1:
                raise OSError("transient")
            super().set_servers(index, family, servers)

    advance = asyncio.Event()

    async def wait_interval(_seconds: float) -> None:
        await advance.wait()
        advance.clear()

    module = module_for(tmp_path, Flaky([DHCP]), wait_interval=wait_interval)
    await module.start()
    await module.wait_first_pass()
    assert (await module.health()).code == "adapter_drift"
    advance.set()
    for _ in range(100):
        if (await module.health()).ok:
            break
        await asyncio.sleep(0.01)
    assert (await module.health()).ok
    await module.stop()


async def test_health_is_ok_while_the_first_pass_is_still_running(tmp_path: Path) -> None:
    """A pass that is working on the adapters is not drift: the Supervisor must not restart the module for it."""
    release = threading.Event()

    class SlowWrite(FakeDnsConfigurator):
        def set_servers(self, index, family, servers):  # type: ignore[no-untyped-def]
            release.wait(5)
            super().set_servers(index, family, servers)

    module = module_for(tmp_path, SlowWrite([DHCP]))
    await module.start()
    await asyncio.sleep(0.2)  # the pass is inside the slow write now
    assert (await module.health()).ok
    release.set()
    await asyncio.wait_for(module.wait_first_pass(), 5)
    assert (await module.health()).ok
    await module.stop()


async def test_f2_3_upstream_prefers_static_servers_from_backup(tmp_path: Path) -> None:
    """Static IP + static DNS: DhcpNameServer is empty, the gateway does not answer DNS."""
    fake = FakeDnsConfigurator([STATIC], upstreams=[], gateways=["192.0.2.1"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=upstream.append)
    await module.reconcile_once()
    assert ("set_servers", 2, "ipv4", LOOPBACK) in fake.calls  # adapters now on loopback
    assert upstream[-1] == ["198.51.100.53"]


async def test_f2_3_parent_set_dns_is_kept_as_upstream(tmp_path: Path) -> None:
    """DHCP address, but the parent typed a filtering DNS by hand (static DNS list)."""
    fake = FakeDnsConfigurator([STATIC], upstreams=["192.0.2.1"], gateways=["192.0.2.1"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=upstream.append)
    await module.reconcile_once()
    assert upstream[-1] == ["198.51.100.53"]


async def test_f2_3_dhcp_servers_are_still_used_when_nothing_is_static(tmp_path: Path) -> None:
    dhcp_adapter = AdapterDns(2, "Wi-Fi", "ipv4", True, True, ("192.0.2.1",))
    fake = FakeDnsConfigurator([dhcp_adapter], upstreams=["192.0.2.53"], gateways=["192.0.2.1"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=upstream.append)
    await module.reconcile_once()
    assert upstream[-1] == ["192.0.2.53"]


async def test_f2_3_static_servers_of_an_adapter_that_is_down_are_not_used(tmp_path: Path) -> None:
    down = AdapterDns(3, "Old", "ipv4", False, False, ("203.0.113.9",))
    fake = FakeDnsConfigurator([STATIC, down], upstreams=[], gateways=["192.0.2.1"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=upstream.append)
    await module.reconcile_once()
    assert upstream[-1] == ["198.51.100.53"]


async def test_f2_3_static_server_that_is_this_machine_is_never_an_upstream(tmp_path: Path) -> None:
    # A resolver on a local address would loop back into our own proxy.
    own = AdapterDns(2, "Wi-Fi", "ipv4", True, False, ("127.0.0.1", "192.0.2.77"))
    fake = FakeDnsConfigurator([own], upstreams=[], gateways=["192.0.2.1"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=upstream.append)
    await module.reconcile_once()
    assert "127.0.0.1" not in upstream[-1]


async def test_f2_3_a_dns_the_parent_sets_later_replaces_the_first_snapshot(tmp_path: Path) -> None:
    """The adapter was DHCP when OGK first looked; the parent later typed a family resolver by hand."""
    dhcp_first = AdapterDns(2, "Wi-Fi", "ipv4", True, True, ("192.0.2.1",))
    fake = FakeDnsConfigurator([dhcp_first], upstreams=["192.0.2.1"], gateways=["192.0.2.1"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=upstream.append)
    await module.reconcile_once()
    assert upstream[-1] == ["192.0.2.1"]
    fake.set_servers(2, "ipv4", ("198.51.100.53",))  # the parent types a resolver by hand
    await module.reconcile_once()
    assert upstream[-1] == ["198.51.100.53"]


async def test_f2_3_unscoped_link_local_static_server_does_not_beat_working_dhcp(tmp_path: Path) -> None:
    # fe80::53 without a scope could go out the wrong link on a PC with several adapters.
    odd = AdapterDns(2, "Wi-Fi", "ipv6", True, False, ("fe80::53",))
    fake = FakeDnsConfigurator([odd], upstreams=["192.0.2.53"], gateways=["192.0.2.1"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=upstream.append)
    await module.reconcile_once()
    assert upstream[-1] == ["192.0.2.53"]


async def test_f2_3_scoped_link_local_and_ipv4_with_a_zone(tmp_path: Path) -> None:
    scoped = AdapterDns(2, "Wi-Fi", "ipv6", True, False, ("fe80::53%12", "192.0.2.9%5"))
    fake = FakeDnsConfigurator([scoped], upstreams=["192.0.2.53"], gateways=["192.0.2.1"])
    upstream: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=upstream.append)
    await module.reconcile_once()
    assert upstream[-1] == ["fe80::53%12"]  # a scoped IPv6 literal is fine; an IPv4 literal has no zone


async def test_f2_3_upstreams_are_known_before_any_adapter_points_at_the_guard(tmp_path: Path) -> None:
    """T-116: the guard starts without upstreams, so pointing the PC at it first would cut every lookup."""
    seen: list[str] = []

    class Recording(FakeDnsConfigurator):
        def set_servers(self, index: int, family: Any, servers: tuple[str, ...]) -> None:
            seen.append("write")
            super().set_servers(index, family, servers)

    fake = Recording([AdapterDns(1, "Ethernet", "ipv4", True, True, ("192.0.2.53",))], upstreams=["192.0.2.53"])
    module = module_for(tmp_path, fake, set_upstream=lambda servers: seen.append(",".join(servers)))
    await module.reconcile_once()
    assert seen == ["192.0.2.53", "write"]


async def test_f4_5_upstreams_are_read_once_even_when_no_child_is_bound(tmp_path: Path) -> None:
    """T-116: adapters may still point here while the last removal is being undone; keep forwarding, write nothing."""
    fake = FakeDnsConfigurator(
        [AdapterDns(1, "Ethernet", "ipv4", True, False, ("127.0.0.1",))], upstreams=["192.0.2.53"]
    )
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append, nobody_bound=lambda: True)
    await module.reconcile_once()
    await module.reconcile_once()
    assert seen == [["192.0.2.53"]]
    assert fake.calls.count(("adapters",)) == 1
    assert not any(call[0] == "set_servers" for call in fake.calls)


async def test_f4_5_no_child_and_no_network_yet_asks_again_next_pass(tmp_path: Path) -> None:
    """T-116: an empty answer at boot must not count as known, or the guard would never forward."""
    fake = FakeDnsConfigurator()
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append, nobody_bound=lambda: True)
    await module.reconcile_once()
    fake.upstreams = ["192.0.2.53"]
    await module.reconcile_once()
    assert seen == [[], ["192.0.2.53"]]


# --- T-116: resolvers from the Registry while the first full read is still running --------------------------------


class QuickFake(FakeDnsConfigurator):
    """A fake that can also answer the quick question, like the Windows one."""

    def __init__(self, *answers: list[ConnectedDns], **kwargs: Any) -> None:
        super().__init__([AdapterDns(1, "Ethernet", "ipv4", True, True, LOOPBACK)], **kwargs)
        self.answers = list(answers)
        self.asked = 0
        self.release_full_read = threading.Event()

    def connected_dns(self, own_addresses: Sequence[str]) -> list[ConnectedDns]:
        self.asked += 1
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]

    def adapters(self) -> list[AdapterDns]:
        self.release_full_read.wait(5)  # stands for the slow PowerShell calls
        return super().adapters()


ETHERNET = ConnectedDns("aaaa", static=(), dhcp=("192.0.2.53",))


def write_backup(path: Path, *entries: dict[str, Any]) -> list[Any]:
    file = path / "dns_backup.json"
    base = {"index": 1, "alias": "LAN", "family": "ipv4", "dhcp": True, "servers": []}
    file.write_text(json.dumps([{**base, **entry} for entry in entries]), encoding="utf-8")
    return DnsBackup(file).load() or []


async def until(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(3):
        while not condition():  # noqa: ASYNC110 (the condition is plain data, there is no event)
            await asyncio.sleep(0.01)


async def test_f2_3_restart_forwards_before_the_slow_read_ends(tmp_path: Path) -> None:
    """Seen on the Windows PC: after each restart no name resolved until PowerShell had answered."""
    fake = QuickFake([ETHERNET], upstreams=["198.51.100.53"])
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append)
    await module.start()
    try:
        await until(lambda: bool(seen))
        assert seen == [["192.0.2.53"]]
        assert not any(call[0] == "set_servers" for call in fake.calls)  # the quick answer never changes the PC
        fake.release_full_read.set()
        await module.wait_first_pass()
        assert seen[-1] == ["198.51.100.53"]  # the full read has the last word
    finally:
        fake.release_full_read.set()
        await module.stop()


async def test_f2_3_quick_read_asks_again_until_the_network_is_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dns_config, "QUICK_RETRY_S", 0.01)
    fake = QuickFake([], [], [ETHERNET])
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append)
    await module.start()
    try:
        await until(lambda: bool(seen))
        assert seen == [["192.0.2.53"]]
        assert fake.asked == 3
    finally:
        fake.release_full_read.set()
        await module.stop()


async def test_f2_3_a_late_quick_answer_does_not_replace_the_full_one(tmp_path: Path) -> None:
    late = threading.Event()

    class Late(QuickFake):
        def connected_dns(self, own_addresses: Sequence[str]) -> list[ConnectedDns]:
            late.wait(5)
            return super().connected_dns(own_addresses)

    fake = Late([ETHERNET], upstreams=["198.51.100.53"])
    fake.release_full_read.set()
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append)
    await module.start()
    try:
        await module.wait_first_pass()
        late.set()
        await until(lambda: fake.asked == 1)
        await asyncio.sleep(0.05)
        assert seen == [["198.51.100.53"]]
    finally:
        late.set()
        await module.stop()


async def test_f2_3_a_late_quick_answer_does_not_replace_an_empty_full_one(tmp_path: Path) -> None:
    """The network went away during the quick read: its answer is older than "no resolver"."""
    late = threading.Event()

    class Late(QuickFake):
        def connected_dns(self, own_addresses: Sequence[str]) -> list[ConnectedDns]:
            late.wait(5)
            return super().connected_dns(own_addresses)

    fake = Late([ETHERNET])
    fake.release_full_read.set()
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append)
    await module.start()
    try:
        await module.wait_first_pass()
        late.set()
        await until(lambda: fake.asked == 1)
        await asyncio.sleep(0.05)
        assert seen == [[]]
    finally:
        late.set()
        await module.stop()


async def test_f2_3_stop_cancels_the_loop_before_waiting_for_the_quick_read(tmp_path: Path) -> None:
    module = module_for(tmp_path, QuickFake([]))
    loop_was_cancelled: list[bool] = []
    never = asyncio.Event()

    async def quick() -> None:
        try:
            await never.wait()
        finally:
            assert module._loop_task is not None
            loop_was_cancelled.append(module._loop_task.cancelling() > 0)

    module._loop_task = asyncio.create_task(never.wait())  # type: ignore[assignment,arg-type]
    module._quick_task = asyncio.create_task(quick())
    await asyncio.sleep(0)
    await module.stop()
    assert loop_was_cancelled == [True]


def test_f2_3_an_unplugged_card_does_not_count_as_connected(monkeypatch: pytest.MonkeyPatch) -> None:
    address = {"up": "192.0.2.10", "unplugged": "198.51.100.10"}
    monkeypatch.setattr(
        dns_config.psutil,
        "net_if_addrs",
        lambda: {name: [SimpleNamespace(family=socket.AF_INET, address=ip)] for name, ip in address.items()},
    )
    monkeypatch.setattr(
        dns_config.psutil, "net_if_stats", lambda: {name: SimpleNamespace(isup=name == "up") for name in address}
    )
    assert dns_config._connected_addresses() == ["192.0.2.10"]


async def test_f2_3_a_failed_quick_read_leaves_the_full_read_alone(tmp_path: Path) -> None:
    class Broken(QuickFake):
        def connected_dns(self, own_addresses: Sequence[str]) -> list[ConnectedDns]:
            raise PermissionError

    fake = Broken([], upstreams=["198.51.100.53"])
    fake.release_full_read.set()
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append)
    await module.start()
    try:
        await module.wait_first_pass()
        assert seen == [["198.51.100.53"]]
        assert (await module.health()).ok
    finally:
        await module.stop()


async def test_f2_3_names_resolve_again_soon_after_the_network_comes_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Seen on the Windows VM: the network dropped for a moment and no name resolved until the next slow read."""
    monkeypatch.setattr(dns_config, "QUICK_RETRY_S", 0.01)
    monkeypatch.setattr(dns_config, "QUICK_WATCH_S", 0.01)
    next_pass = asyncio.Event()

    async def wait_interval(_seconds: float) -> None:
        await next_pass.wait()
        next_pass.clear()

    fake = QuickFake([ETHERNET], upstreams=["192.0.2.53"])
    fake.release_full_read.set()
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append, wait_interval=wait_interval)
    await module.start()
    try:
        await module.wait_first_pass()
        await asyncio.sleep(0.05)  # the quick read has settled too
        fake.answers, fake.upstreams = [[]], []  # the network is gone: the next full read finds no resolver
        next_pass.set()
        await until(lambda: seen[-1] == [])
        fake.answers = [[ETHERNET]]  # it is back, and the next full read is still far away
        await until(lambda: seen[-1] == ["192.0.2.53"])
    finally:
        await module.stop()


async def test_f2_3_a_new_network_starts_a_full_read_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The quick read never replaces resolvers by itself: it cannot know every server a parent typed by hand."""
    monkeypatch.setattr(dns_config, "QUICK_WATCH_S", 0.01)

    async def wait_interval(_seconds: float) -> None:
        await asyncio.Event().wait()  # the next pass never comes by itself

    fake = QuickFake([ETHERNET], upstreams=["198.51.100.53"])
    fake.release_full_read.set()
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append, wait_interval=wait_interval)
    await module.start()
    try:
        await module.wait_first_pass()
        asked = fake.asked
        await until(lambda: fake.asked > asked + 2)
        count = len(seen)
        assert seen[-1] == ["198.51.100.53"]  # nothing changed, so the full answer stays
        fake.upstreams = ["198.51.100.99"]
        fake.answers = [[ConnectedDns("bbbb", static=(), dhcp=("203.0.113.53",))]]
        await until(lambda: seen[-1] == ["198.51.100.99"])
        asked = fake.asked
        await until(lambda: fake.asked > asked + 2)
        assert len(seen) == count + 1  # one full read for one change, and no quick answer in between
    finally:
        await module.stop()


async def test_f2_3_an_empty_full_read_from_before_the_network_came_back_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The full read takes many seconds: the network can come back while it is still running."""
    monkeypatch.setattr(dns_config, "QUICK_RETRY_S", 0.01)
    fake = QuickFake([], [], [ETHERNET])  # `upstreams` is empty: this full read finds nothing
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append)
    await module.start()
    try:
        await until(lambda: bool(seen))
        fake.release_full_read.set()
        await module.wait_first_pass()
        assert seen == [["192.0.2.53"]]
    finally:
        fake.release_full_read.set()
        await module.stop()


async def test_f2_3_a_backup_file_in_use_does_not_end_the_quick_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dns_config, "QUICK_RETRY_S", 0.01)
    fake = QuickFake([ETHERNET])
    seen: list[list[str]] = []
    module = module_for(tmp_path, fake, set_upstream=seen.append)
    real_load, tries = module.backup.load, 0

    def load() -> Any:
        nonlocal tries
        tries += 1
        if tries < 3:
            raise DnsBackupError("dns_backup_unreadable") from PermissionError()
        return real_load()

    monkeypatch.setattr(module.backup, "load", load)
    await module.start()
    try:
        await until(lambda: seen == [["192.0.2.53"]])
    finally:
        fake.release_full_read.set()
        await module.stop()


def test_f2_3_quick_upstreams_prefer_a_server_typed_by_hand(tmp_path: Path) -> None:
    """A parent who chose a filtering DNS must not get the router's DNS instead, not even for a minute."""
    saved = write_backup(tmp_path, {"dhcp": False, "servers": ["203.0.113.53"], "interface_guid": "{AAAA}"})
    assert quick_upstreams(QuickFake([ETHERNET]), saved, ["192.0.2.10"]) == ["203.0.113.53"]
    typed_now = ConnectedDns("aaaa", static=("203.0.113.99",), dhcp=("192.0.2.53",))
    assert quick_upstreams(QuickFake([typed_now]), saved, ["192.0.2.10"]) == ["203.0.113.99", "203.0.113.53"]


@pytest.mark.parametrize("guid", [None, "bbbb"])
def test_f2_3_quick_upstreams_wait_when_a_typed_server_has_no_known_adapter(tmp_path: Path, guid: str | None) -> None:
    saved = write_backup(tmp_path, {"dhcp": False, "servers": ["203.0.113.53"], "interface_guid": guid})
    assert quick_upstreams(QuickFake([ETHERNET]), saved, ["192.0.2.10"]) == []


def test_f2_3_quick_upstreams_skip_placeholders_and_own_addresses(tmp_path: Path) -> None:
    saved = write_backup(
        tmp_path,
        {"dhcp": False, "servers": ["fec0:0:0:ffff::1"], "family": "ipv6", "interface_guid": "cccc"},
        {"dhcp": False, "servers": ["127.0.0.1"], "interface_guid": "dddd"},
    )
    shared = ConnectedDns("aaaa", static=(), dhcp=("192.0.2.10", "192.0.2.53"))
    assert quick_upstreams(QuickFake([shared]), saved, ["192.0.2.10"]) == ["192.0.2.53"]
    assert quick_upstreams(FakeDnsConfigurator(), saved, ["192.0.2.10"]) == []  # cannot answer quickly


async def test_f2_3_a_failed_pass_is_reported_but_does_not_restart_the_module(tmp_path: Path) -> None:
    """Seen on the Windows PC: one failed pass, then the Supervisor restarted the module for two hours.

    It checked the health right after each restart, long before the new slow pass could end, still saw the old
    failure and stopped the module again. The loop retries by itself, so a failed pass is no reason to restart.
    """

    class FailsOnce(FakeDnsConfigurator):
        failed = False

        def adapters(self) -> list[AdapterDns]:
            if not self.failed:
                self.failed = True
                raise TimeoutError
            return super().adapters()

    next_pass = asyncio.Event()

    async def wait_interval(_seconds: float) -> None:
        await next_pass.wait()
        next_pass.clear()

    fake = FailsOnce([DHCP])
    module = module_for(tmp_path, fake, wait_interval=wait_interval)
    await module.start()
    try:
        await module.wait_first_pass()
        assert await module.health() == HealthReport(True, "adapter_drift")
        next_pass.set()
        await until(lambda: any(call[0] == "set_servers" for call in fake.calls))
        await until(lambda: not module._drift)
        assert await module.health() == HealthReport(True)
    finally:
        await module.stop()
