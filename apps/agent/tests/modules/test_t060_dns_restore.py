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


def _save_pointed(backup: DnsBackup, adapters: list[AdapterDns], guids: dict[int, str] | None = None) -> None:
    """Take the first snapshot, then mark every adapter as pointed at loopback, as a running service would."""
    backup.save_if_absent(adapters, guids=guids)
    backup.mark_pointed(adapters, guids=guids)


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
    _save_pointed(backup, [LAN], {1: GUID_LAN})
    renamed = replace(LAN, index=7, alias="Ethernet 2", servers=LOOPBACK, dhcp=False)
    fake = FakeDnsConfigurator([renamed], guids={7: GUID_LAN})

    assert restore_adapters(fake, backup) == 1
    assert ("reset_to_dhcp", 7, "ipv4") in fake.calls  # the CURRENT index is used, not the saved one
    assert not any(call[:1] == ("reset_to_dhcp",) and call[1] == 1 for call in fake.calls)


def test_t060_dns_restore_does_not_touch_an_adapter_that_reuses_the_index(tmp_path: Path) -> None:
    """Same index and name but another GUID: it is a different adapter, so the entry stays unmatched."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    _save_pointed(backup, [replace(LAN, dhcp=False)], {1: GUID_LAN})
    stranger = replace(LAN, servers=("192.0.2.99",), dhcp=False)
    fake = FakeDnsConfigurator([stranger], guids={1: GUID_OTHER})

    report = restore_adapters_report(fake, backup)

    assert (report.restored, report.unmatched) == (0, 1)
    assert not any(call[0] in ("reset_to_dhcp", "set_servers") for call in fake.calls)


def test_t060_dns_restore_keeps_unmatched_entry(tmp_path: Path) -> None:
    path = tmp_path / "dns_backup.json"
    backup = DnsBackup(path)
    _save_pointed(backup, [LAN, WIFI_DOWN], {1: GUID_LAN, 2: GUID_WIFI})
    before = path.read_bytes()
    fake = FakeDnsConfigurator([replace(LAN, servers=LOOPBACK)], guids={1: GUID_LAN})  # the Wi-Fi card is gone

    report = restore_adapters_report(fake, backup)

    assert (report.restored, report.unmatched) == (1, 1)
    assert path.read_bytes() == before  # nothing was deleted: the entry waits for the adapter to return
    assert restore_adapters(fake, backup) == 1  # the int-returning API still counts restored families


def test_t060_dns_restore_includes_disconnected_adapter(tmp_path: Path) -> None:
    backup = DnsBackup(tmp_path / "dns_backup.json")
    _save_pointed(backup, [WIFI_DOWN], {2: GUID_WIFI})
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
    assert loaded[0].pointed is True  # no field in an old file: the safe default is "OGK may have pointed it"

    fake = FakeDnsConfigurator([replace(LAN, servers=LOOPBACK)], guids={1: GUID_LAN})
    assert restore_adapters(fake, DnsBackup(path)) == 1  # matched by the old (index, name, family) key


def test_t060_backup_without_guid_data_keeps_the_old_file_format(tmp_path: Path) -> None:
    """A configurator that cannot tell GUIDs (the old port) writes the old entry shape, without a GUID."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN])
    # `pointed` is new (review round 2): a first snapshot starts "not pointed" until OGK writes to the adapter.
    assert _saved(tmp_path) == [
        {"index": 1, "alias": "LAN", "family": "ipv4", "dhcp": True, "servers": ["192.0.2.53"], "pointed": False}
    ]


def test_t060_add_missing_does_not_duplicate_a_renamed_adapter(tmp_path: Path) -> None:
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN], guids={1: GUID_LAN})
    renamed = replace(LAN, index=7, alias="Ethernet 2", servers=LOOPBACK)  # already on loopback, same GUID

    assert backup.add_missing([renamed], guids={7: GUID_LAN}) == 0
    assert len(_saved(tmp_path)) == 1
    assert _saved(tmp_path)[0]["servers"] == ["192.0.2.53"]  # the real original was not overwritten


def test_t060_dns_restore_ignores_unmatched_dhcp_only_entry(tmp_path: Path) -> None:
    """Round 2 rule: an unmatched DHCP-only entry counts only if OGK pointed it, and this one was never pointed."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN], guids={1: GUID_LAN})  # recorded, but OGK never wrote to it
    # Adapter 1 (DHCP-only, never pointed) is gone -> nothing to give back, so unmatched == 0.
    fake = FakeDnsConfigurator([])

    report = restore_adapters_report(fake, backup)
    assert (report.restored, report.unmatched) == (0, 0)


def test_t060_dns_restore_requires_guid_match_when_backup_has_guid(tmp_path: Path) -> None:
    """Item 17: if backup has a GUID and current enumeration has none, do not fall back to index/alias."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    # Save with uppercase/braced GUID to also verify normalization everywhere.
    _save_pointed(backup, [WIFI_DOWN], {2: f"{{{GUID_WIFI.upper()}}}"})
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


# ------------------------------------------------------------------------------------------ review round 2, item 4

HIDDEN = AdapterDns(3, "Teredo Tunneling Pseudo-Interface", "ipv6", False, False, ("2001:db8::53",))
WINDOWS_DEFAULT_V6 = ("fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3")


def _entries(path: Path) -> dict[str, dict[str, object]]:
    return {str(entry["alias"]): entry for entry in _saved(path)}


def test_t060_unmatched_pointed_dhcp_entry_blocks_the_deletion_gate(tmp_path: Path) -> None:
    """OGK pointed this adapter at the proxy; if it is gone, nobody knows it is clean, DHCP or static alike."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN], guids={1: GUID_LAN})  # a DHCP adapter
    backup.mark_pointed([LAN], guids={1: GUID_LAN})

    report = restore_adapters_report(FakeDnsConfigurator([]), backup)

    assert (report.restored, report.unmatched) == (0, 1)


def test_t060_unmatched_entry_that_ogk_never_pointed_does_not_block(tmp_path: Path) -> None:
    """A disconnected or pseudo adapter OGK never touched is recorded, but its absence proves nothing wrong."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([LAN, WIFI_DOWN], guids={1: GUID_LAN, 2: GUID_WIFI})  # neither one pointed

    report = restore_adapters_report(FakeDnsConfigurator([]), backup)

    assert (report.restored, report.unmatched) == (0, 0)


async def test_t060_an_untouched_hidden_adapter_is_never_written_by_restore(tmp_path: Path) -> None:
    fake = FakeDnsConfigurator([LAN, HIDDEN], guids={1: GUID_LAN, 3: GUID_OTHER})
    await _module(tmp_path, fake).reconcile_once()
    entries = _entries(tmp_path)
    assert entries["LAN"]["pointed"] is True  # OGK pointed it
    assert entries[HIDDEN.alias]["pointed"] is False  # recorded, but OGK never wrote to it
    fake.calls.clear()

    report = restore_adapters_report(fake, DnsBackup(tmp_path / "dns_backup.json"))

    assert (report.restored, report.unmatched) == (1, 0)
    assert not any(call[0] in ("set_servers", "reset_to_dhcp") and call[1] == 3 for call in fake.calls)


async def test_t060_pointed_is_saved_before_the_adapter_is_written(tmp_path: Path) -> None:
    """A crash right after the write must still leave the entry restorable, so the mark comes first."""
    seen: list[object] = []

    class _Checking(FakeDnsConfigurator):
        def set_servers(self, index: int, family: str, servers: tuple[str, ...]) -> None:  # type: ignore[override]
            seen.append(_entries(tmp_path)["LAN"]["pointed"])
            super().set_servers(index, family, servers)  # type: ignore[arg-type]

    await _module(tmp_path, _Checking([LAN], guids={1: GUID_LAN})).reconcile_once()

    assert seen == [True]


def test_t060_mark_pointed_only_flips_the_flag_and_never_goes_back(tmp_path: Path) -> None:
    path = tmp_path / "dns_backup.json"
    backup = DnsBackup(path)
    static_lan = replace(LAN, dhcp=False)
    backup.save_if_absent([static_lan, WIFI_DOWN], guids={1: GUID_LAN, 2: GUID_WIFI})
    before = _entries(tmp_path)

    assert backup.mark_pointed([static_lan], guids={1: GUID_LAN}) == 1
    assert backup.mark_pointed([static_lan], guids={1: GUID_LAN}) == 0  # already set: nothing to do
    after = _entries(tmp_path)
    for alias in ("LAN", "Wi-Fi"):
        assert {k: v for k, v in after[alias].items() if k != "pointed"} == {
            k: v for k, v in before[alias].items() if k != "pointed"
        }
    assert after["LAN"]["pointed"] is True
    assert after["Wi-Fi"]["pointed"] is False
    backup.add_missing([static_lan, WIFI_DOWN], guids={1: GUID_LAN, 2: GUID_WIFI})  # a later pass keeps it true
    assert _entries(tmp_path)["LAN"]["pointed"] is True


def test_t060_an_adapter_found_on_ogks_loopback_is_recorded_as_pointed(tmp_path: Path) -> None:
    """After a lost backup the adapter already sits on 127.0.0.1: restore must be allowed to give it back."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([replace(LAN, servers=LOOPBACK, dhcp=False)], guids={1: GUID_LAN})

    assert _entries(tmp_path)["LAN"]["pointed"] is True


def test_t060_the_windows_default_ipv6_resolvers_are_recorded_as_dhcp(tmp_path: Path) -> None:
    """`fec0:0:0:ffff::1-3` are what Windows shows when nothing is set; they are not static servers."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    v6 = AdapterDns(4, "Ethernet", "ipv6", True, False, WINDOWS_DEFAULT_V6)
    mixed = AdapterDns(5, "Ethernet 2", "ipv6", True, False, (WINDOWS_DEFAULT_V6[0], "2001:db8::53"))

    backup.save_if_absent([v6, mixed], guids={4: GUID_LAN, 5: GUID_WIFI})

    entries = _entries(tmp_path)
    assert entries["Ethernet"]["dhcp"] is True
    assert entries["Ethernet"]["servers"] == []
    assert entries["Ethernet 2"]["servers"] == ["2001:db8::53"]  # a real server next to the default is kept


def test_t060_a_saved_windows_default_is_never_written_back_as_a_static_server(tmp_path: Path) -> None:
    path = tmp_path / "dns_backup.json"
    path.write_text(
        '[{"index":4,"alias":"Ethernet","family":"ipv6","dhcp":false,'
        '"servers":["fec0:0:0:ffff::1","fec0:0:0:ffff::2"],"interface_guid":"' + GUID_LAN + '"}]',
        encoding="utf-8",
    )
    on_loopback = AdapterDns(4, "Ethernet", "ipv6", True, False, ("::1",))
    fake = FakeDnsConfigurator([on_loopback], guids={4: GUID_LAN})

    assert restore_adapters(fake, DnsBackup(path)) == 1
    assert ("reset_to_dhcp", 4, "ipv6") in fake.calls
    assert not any(call[0] == "set_servers" for call in fake.calls)


class _FailsOnFirstAdapter(FakeDnsConfigurator):
    """A virtual or broken adapter whose DNS cannot be written back."""

    def __init__(self, *args: object, broken_index: int, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self._broken = broken_index

    def reset_to_dhcp(self, index: int, family: str) -> None:
        if index == self._broken:
            raise OSError("simulated: adapter cannot be changed")
        super().reset_to_dhcp(index, family)  # type: ignore[arg-type]


def test_t060_one_failing_adapter_does_not_stop_the_restore_of_the_others(tmp_path: Path) -> None:
    """The service is already stopped when restore runs, so one bad adapter must not leave the rest on loopback."""
    backup = DnsBackup(tmp_path / "dns_backup.json")
    first = replace(LAN, index=1, alias="Virtual")
    second = replace(LAN, index=2, alias="Ethernet")
    _save_pointed(backup, [first, second], {1: GUID_LAN, 2: GUID_WIFI})
    on_loopback = [replace(a, servers=LOOPBACK, dhcp=False) for a in (first, second)]
    fake = _FailsOnFirstAdapter(on_loopback, guids={1: GUID_LAN, 2: GUID_WIFI}, broken_index=1)

    try:
        restore_adapters_report(fake, backup)
    except OSError:
        pass
    else:
        raise AssertionError("the failure must still reach the caller, so the deletion gate does not open")

    assert ("reset_to_dhcp", 2, "ipv4") in fake.calls  # the adapter after the broken one was still restored
    assert fake.calls[-1] == ("flush",) or ("flush",) in fake.calls
