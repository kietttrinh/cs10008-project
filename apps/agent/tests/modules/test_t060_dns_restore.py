"""T-060: restore adapter DNS by adapter GUID, disconnected adapters included, never dropping an unmatched entry."""

import json
from dataclasses import replace
from pathlib import Path

from ogk_agent.modules.base import HealthReport
from ogk_agent.modules.dns_config import DnsBackup, DnsConfigModule, restore_adapters, restore_adapters_report
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.ports import AdapterDns
from ogk_agent.service.event_bus import EventBus

from apps.agent.tests.service.test_dns_guard_module import make_ctx

LOOPBACK = ("127.0.0.1",)
GUID_LAN = "11111111-1111-1111-1111-111111111111"
GUID_WIFI = "22222222-2222-2222-2222-222222222222"
GUID_OTHER = "33333333-3333-3333-3333-333333333333"
LAN = AdapterDns(1, "LAN", "ipv4", True, True, ("192.0.2.53",))
WIFI_DOWN = AdapterDns(2, "Wi-Fi", "ipv4", False, False, ("198.51.100.53",))  # an unplugged adapter with static DNS


def _module(path: Path, configurator: FakeDnsConfigurator) -> DnsConfigModule:
    async def healthy() -> HealthReport:
        return HealthReport(True)

    return DnsConfigModule(
        EventBus(),
        make_ctx(path),
        configurator=configurator,
        backup=DnsBackup(path / "dns_backup.json"),
        guard_health=healthy,
        upstream_setter=lambda _servers: None,
    )


def _saved(path: Path) -> list[dict[str, object]]:
    return json.loads((path / "dns_backup.json").read_bytes())


async def test_t060_dns_backup_records_disconnected_adapter(tmp_path: Path) -> None:
    fake = FakeDnsConfigurator([LAN, WIFI_DOWN], guids={1: GUID_LAN, 2: GUID_WIFI})
    await _module(tmp_path, fake).reconcile_once()

    entries = {entry["alias"]: entry for entry in _saved(tmp_path)}
    assert entries["LAN"]["interface_guid"] == GUID_LAN
    assert entries["Wi-Fi"]["interface_guid"] == GUID_WIFI  # recorded although it is down
    assert entries["Wi-Fi"]["servers"] == ["198.51.100.53"]
    # Apply is unchanged: only the adapter that is up is pointed at the proxy.
    assert ("set_servers", 1, "ipv4", LOOPBACK) in fake.calls
    assert not any(call[:2] == ("set_servers", 2) for call in fake.calls)


async def test_t060_dns_backup_records_a_disconnected_adapter_that_appears_later(tmp_path: Path) -> None:
    fake = FakeDnsConfigurator([LAN], guids={1: GUID_LAN})
    module = _module(tmp_path, fake)
    await module.reconcile_once()
    fake.add_adapter(WIFI_DOWN, guid=GUID_WIFI)
    await module.reconcile_once()
    assert {entry["alias"] for entry in _saved(tmp_path)} == {"LAN", "Wi-Fi"}


def test_t060_dns_restore_matches_by_guid(tmp_path: Path) -> None:
    """The adapter was renamed and renumbered since the backup: the GUID still finds it."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN], guids={1: GUID_LAN})
    renamed = replace(LAN, index=7, alias="Ethernet 2", servers=LOOPBACK, dhcp=False)
    fake = FakeDnsConfigurator([renamed], guids={7: GUID_LAN})

    assert restore_adapters(fake, backup) == 1
    assert ("reset_to_dhcp", 7, "ipv4") in fake.calls  # the CURRENT index is used, not the saved one
    assert not any(call[:1] == ("reset_to_dhcp",) and call[1] == 1 for call in fake.calls)


def test_t060_dns_restore_does_not_touch_an_adapter_that_reuses_the_index(tmp_path: Path) -> None:
    """Same index and name but another GUID: it is a different adapter, so the entry stays unmatched."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([replace(LAN, dhcp=False)], guids={1: GUID_LAN})
    stranger = replace(LAN, servers=("192.0.2.99",), dhcp=False)
    fake = FakeDnsConfigurator([stranger], guids={1: GUID_OTHER})

    report = restore_adapters_report(fake, backup)

    assert (report.restored, report.unmatched) == (0, 1)
    assert not any(call[0] in ("reset_to_dhcp", "set_servers") for call in fake.calls)


def test_t060_dns_restore_keeps_unmatched_entry(tmp_path: Path) -> None:
    path = tmp_path / "dns_backup.json"
    backup = DnsBackup(path)
    backup.save_if_absent([LAN, WIFI_DOWN], guids={1: GUID_LAN, 2: GUID_WIFI})
    before = path.read_bytes()
    fake = FakeDnsConfigurator([replace(LAN, servers=LOOPBACK)], guids={1: GUID_LAN})  # the Wi-Fi card is gone

    report = restore_adapters_report(fake, backup)

    assert (report.restored, report.unmatched) == (1, 1)
    assert path.read_bytes() == before  # nothing was deleted: the entry waits for the adapter to return
    assert restore_adapters(fake, backup) == 1  # the int-returning API still counts restored families


def test_t060_dns_restore_includes_disconnected_adapter(tmp_path: Path) -> None:
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([WIFI_DOWN], guids={2: GUID_WIFI})
    # While it was unplugged something left loopback on it (for example an earlier OGK run).
    down_on_loopback = replace(WIFI_DOWN, servers=LOOPBACK)
    fake = FakeDnsConfigurator([down_on_loopback], guids={2: GUID_WIFI})

    assert restore_adapters(fake, backup) == 1
    assert fake.adapters()[0].servers == WIFI_DOWN.servers
    assert fake.adapters()[0].up is False


def test_t060_old_backup_without_guid_still_loads(tmp_path: Path) -> None:
    path = tmp_path / "dns_backup.json"
    path.write_text(
        '[{"index":1,"alias":"LAN","family":"ipv4","dhcp":true,"servers":["192.0.2.53"]}]',
        encoding="utf-8",
    )
    loaded = DnsBackup(path).load()
    assert loaded is not None
    assert loaded[0].interface_guid is None

    fake = FakeDnsConfigurator([replace(LAN, servers=LOOPBACK)], guids={1: GUID_LAN})
    assert restore_adapters(fake, DnsBackup(path)) == 1  # matched by the old (index, name, family) key


def test_t060_backup_without_guid_data_keeps_the_old_file_format(tmp_path: Path) -> None:
    """A configurator that cannot tell GUIDs (the old port) writes exactly the old entry shape."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN])
    assert _saved(tmp_path) == [{"index": 1, "alias": "LAN", "family": "ipv4", "dhcp": True, "servers": ["192.0.2.53"]}]


def test_t060_add_missing_does_not_duplicate_a_renamed_adapter(tmp_path: Path) -> None:
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN], guids={1: GUID_LAN})
    renamed = replace(LAN, index=7, alias="Ethernet 2", servers=LOOPBACK)  # already on loopback, same GUID

    assert backup.add_missing([renamed], guids={7: GUID_LAN}) == 0
    assert len(_saved(tmp_path)) == 1
    assert _saved(tmp_path)[0]["servers"] == ["192.0.2.53"]  # the real original was not overwritten


def test_t060_dns_restore_ignores_unmatched_dhcp_only_entry(tmp_path: Path) -> None:
    """Item 16: a DHCP-only backup entry has nothing static to restore and does not count as unmatched."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN], guids={1: GUID_LAN})
    # Adapter 1 (DHCP-only) is gone -> nothing static to restore, so unmatched == 0.
    fake = FakeDnsConfigurator([])

    report = restore_adapters_report(fake, backup)
    assert (report.restored, report.unmatched) == (0, 0)


def test_t060_dns_restore_requires_guid_match_when_backup_has_guid(tmp_path: Path) -> None:
    """Item 17: if backup has a GUID and current enumeration has none, do not fall back to index/alias."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    # Save with uppercase/braced GUID to also verify normalization everywhere.
    backup.save_if_absent([WIFI_DOWN], guids={2: f"{{{GUID_WIFI.upper()}}}"})
    assert _saved(tmp_path)[0]["interface_guid"] == GUID_WIFI

    # Current adapter has same index & alias, but NO GUID -> must NOT restore by index/alias.
    fake_no_guid = FakeDnsConfigurator([replace(WIFI_DOWN, servers=LOOPBACK)], guids={})
    report = restore_adapters_report(fake_no_guid, backup)
    assert (report.restored, report.unmatched) == (0, 1)
    assert not any(call[0] in ("reset_to_dhcp", "set_servers") for call in fake_no_guid.calls)

    # With matching GUID (uppercase + braces), normalization matches and restores.
    fake_with_guid = FakeDnsConfigurator(
        [replace(WIFI_DOWN, index=9, alias="Renamed", servers=LOOPBACK)], guids={9: f"{{{GUID_WIFI.upper()}}}"}
    )
    report_ok = restore_adapters_report(fake_with_guid, backup)
    assert (report_ok.restored, report_ok.unmatched) == (1, 0)
