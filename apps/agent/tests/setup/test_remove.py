"""TDD tests for `setup remove` strict ordering and safety (T-060).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from pathlib import Path

from ogk_agent.modules.dns_config import BACKUP_FILENAME, DnsBackup
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.firewall import FakeDohBlocker
from ogk_agent.platform.fake.setup_host import FakeSetupHost, dword_value
from ogk_agent.platform.ports import AdapterDns
from ogk_agent.platform.setup_ports import PathSecurity, RegistryValue, ServiceInfo
from ogk_agent.setup.install_state import INSTALL_STATE_FILENAME, SavedRegValue, save_install_state_if_absent
from ogk_agent.setup.remove import run_remove
from ogk_agent.setup.result import SERVICE_SUBPATH, StepResult


def _adapter(servers: tuple[str, ...], *, index: int = 1, dhcp: bool = False, up: bool = True) -> AdapterDns:
    return AdapterDns(index=index, alias="Ethernet", family="ipv4", up=up, dhcp=dhcp, servers=servers)


def test_t060_remove_executes_strict_order_and_cleans_up(tmp_path: Path) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)

    # Set up DNS backup (original 8.8.8.8; currently on loopback 127.0.0.1).
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    backup.save_if_absent([_adapter(("8.8.8.8",))])
    backup.mark_pointed([_adapter(("8.8.8.8",))])  # the running service pointed it at loopback
    dns = FakeDnsConfigurator([_adapter(("127.0.0.1",))])
    doh = FakeDohBlocker()

    # Save HideFastUserSwitching = absent before install; currently 1 (OGK's value).
    save_install_state_if_absent(data_dir / INSTALL_STATE_FILENAME, SavedRegValue(existed=False))

    # User profile with a regular prefs.json file.
    profile = tmp_path / "Users" / "kid"
    prefs_dir = profile / "AppData" / "Roaming" / "OGK"
    prefs_dir.mkdir(parents=True)
    prefs_file = prefs_dir / "prefs.json"
    prefs_file.write_text('{"locale": "vi"}\n', encoding="utf-8")

    host = FakeSetupHost(
        elevated=True,
        service=_ogk_service(install_dir),
        hide_fast_user_switching=dword_value(1),
        dns_lookup_ok=True,
        profile_dirs=[profile],
    )

    result = run_remove(
        host=host,
        dns_configurator=dns,
        dns_backup=backup,
        doh_blocker=doh,
        install_dir=install_dir,
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok"
    assert host.service.exists is False
    assert not data_dir.exists()
    assert not prefs_file.exists()
    assert not prefs_dir.exists()
    assert host.hide_fast_user_switching == RegistryValue(exists=False)
    assert dns.adapters()[0].servers == ("8.8.8.8",)

    # Verify strict order: disable -> clear_failure -> stop -> firewall/restore -> verify -> delete.
    names = [c[0] for c in host.calls]
    assert names.index("set_service_disabled") < names.index("clear_failure_actions")
    assert names.index("clear_failure_actions") < names.index("stop_service")
    assert names.index("stop_service") < names.index("remove_ogk_firewall_rules")
    assert names.index("remove_ogk_firewall_rules") < names.index("verify_dns_lookup")
    assert names.index("verify_dns_lookup") < names.index("delete_service")
    assert names.index("delete_service") < names.index("remove_tree_safe")


def test_t060_remove_aborts_before_delete_if_loopback_remains(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    profile = tmp_path / "Users" / "kid"
    prefs = profile / "AppData" / "Roaming" / "OGK" / "prefs.json"
    prefs.parent.mkdir(parents=True)
    prefs.write_text('{"locale": "vi"}\n', encoding="utf-8")

    # No DNS backup -> disconnected adapter stays on loopback 127.0.0.1!
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    dns = FakeDnsConfigurator([_adapter(("127.0.0.1",), up=False)])
    host = FakeSetupHost(
        elevated=True,
        service=_ogk_service(tmp_path / "pf"),
        profile_dirs=[profile],
    )

    result = run_remove(
        host=host,
        dns_configurator=dns,
        dns_backup=backup,
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 1
    assert result.result_code == "loopback_remains"
    assert host.service.exists is True
    assert data_dir.exists()
    assert prefs.exists()
    assert "delete_service" not in [c[0] for c in host.calls]
    assert "remove_tree_safe" not in [c[0] for c in host.calls]


def test_t060_remove_aborts_before_delete_if_renamed_adapter_stays_on_loopback(tmp_path: Path) -> None:
    """A renamed adapter without a matching GUID that stays on loopback must block deletion."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    profile = tmp_path / "Users" / "kid"
    prefs = profile / "AppData" / "Roaming" / "OGK" / "prefs.json"
    prefs.parent.mkdir(parents=True)
    prefs.write_text('{"locale": "vi"}\n', encoding="utf-8")

    # Old backup without GUID recorded "Ethernet", but the adapter was renamed to "Ethernet 2"
    # while still pointing at loopback 127.0.0.1.
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    original = AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("8.8.8.8",))
    backup.save_if_absent([original])
    backup.mark_pointed([original])
    renamed = AdapterDns(index=1, alias="Ethernet 2", family="ipv4", up=True, dhcp=False, servers=("127.0.0.1",))
    dns = FakeDnsConfigurator([renamed])
    host = FakeSetupHost(
        elevated=True,
        service=_ogk_service(tmp_path / "pf"),
        profile_dirs=[profile],
    )

    result = run_remove(
        host=host,
        dns_configurator=dns,
        dns_backup=backup,
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 1
    assert result.result_code == "loopback_remains"
    assert host.service.exists is True
    assert data_dir.exists()
    assert (data_dir / BACKUP_FILENAME).is_file()
    assert prefs.exists()


def test_t060_remove_aborts_before_delete_if_dns_backup_has_unmatched_entry(tmp_path: Path) -> None:
    """An unmatched DNS backup entry must abort with exit 1 so the backup survives."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    profile = tmp_path / "Users" / "kid"
    prefs = profile / "AppData" / "Roaming" / "OGK" / "prefs.json"
    prefs.parent.mkdir(parents=True)
    prefs.write_text('{"locale": "vi"}\n', encoding="utf-8")

    # Backup recorded two adapters; one (USB dongle) is absent at uninstall time.
    eth = AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("8.8.8.8",))
    usb = AdapterDns(index=2, alias="USB LAN", family="ipv4", up=False, dhcp=False, servers=("1.1.1.1",))
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    backup.save_if_absent([eth, usb], guids={1: "aaaa-1111", 2: "bbbb-2222"})
    backup.mark_pointed([eth, usb], guids={1: "aaaa-1111", 2: "bbbb-2222"})  # OGK pointed both
    backup_bytes_before = (data_dir / BACKUP_FILENAME).read_bytes()

    # Only Ethernet is currently present (on loopback before restore); USB LAN is missing.
    dns = FakeDnsConfigurator(
        [AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("127.0.0.1",))],
        guids={1: "aaaa-1111"},
    )
    host = FakeSetupHost(
        elevated=True,
        service=_ogk_service(tmp_path / "pf"),
        dns_lookup_ok=True,
        profile_dirs=[profile],
    )

    result = run_remove(
        host=host,
        dns_configurator=dns,
        dns_backup=backup,
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 1
    assert result.result_code == "dns_backup_unmatched"
    assert result.params == {"count": 1}
    # Present adapter was still restored, but nothing was deleted and the backup survived intact.
    assert dns.adapters()[0].servers == ("8.8.8.8",)
    assert host.service.exists is True
    assert data_dir.exists()
    assert (data_dir / BACKUP_FILENAME).read_bytes() == backup_bytes_before
    assert prefs.exists()
    assert "delete_service" not in [c[0] for c in host.calls]
    assert "remove_tree_safe" not in [c[0] for c in host.calls]


def test_t060_remove_aborts_before_delete_if_dns_lookup_fails(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    profile = tmp_path / "Users" / "kid"
    prefs = profile / "AppData" / "Roaming" / "OGK" / "prefs.json"
    prefs.parent.mkdir(parents=True)
    prefs.write_text('{"locale": "vi"}\n', encoding="utf-8")

    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    dns = FakeDnsConfigurator([_adapter(("8.8.8.8",))])
    host = FakeSetupHost(
        elevated=True,
        service=_ogk_service(tmp_path / "pf"),
        dns_lookup_ok=False,
        profile_dirs=[profile],
    )

    result = run_remove(
        host=host,
        dns_configurator=dns,
        dns_backup=backup,
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
        verify_host="lab.example.test",
        sleep=lambda _s: None,
    )

    assert result.exit_code == 1
    assert result.result_code == "dns_verify_failed"
    assert ("verify_dns_lookup", "lab.example.test") in host.calls
    assert host.service.exists is True
    assert data_dir.exists()
    assert prefs.exists()
    assert "delete_service" not in [c[0] for c in host.calls]
    assert "remove_tree_safe" not in [c[0] for c in host.calls]


def test_t060_remove_leaves_changed_hide_fast_user_switching_and_reports(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    save_install_state_if_absent(data_dir / INSTALL_STATE_FILENAME, SavedRegValue(existed=False))
    # Admin changed HideFastUserSwitching to 2 after install -> must NOT delete or overwrite it.
    host = FakeSetupHost(
        elevated=True,
        service=ServiceInfo(exists=False),
        hide_fast_user_switching=dword_value(2),
    )

    result = run_remove(
        host=host,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok_reported"
    assert host.hide_fast_user_switching == dword_value(2)


def test_t060_remove_corrupt_install_state_is_reported_and_never_deletes_reg_value(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    (data_dir / INSTALL_STATE_FILENAME).write_text("{corrupt", encoding="utf-8")
    host = FakeSetupHost(
        elevated=True,
        service=ServiceInfo(exists=False),
        hide_fast_user_switching=dword_value(1),
    )

    result = run_remove(
        host=host,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok_reported"
    assert host.hide_fast_user_switching == dword_value(1)


def test_t060_remove_skips_reparse_point_in_user_profile_appdata(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    profile = tmp_path / "Users" / "kid"
    target = tmp_path / "innocent_target"
    target.mkdir()
    victim = target / "prefs.json"
    victim.write_text("keep me", encoding="utf-8")

    ogk_dir = profile / "AppData" / "Roaming" / "OGK"
    ogk_dir.parent.mkdir(parents=True)
    ogk_dir.mkdir()
    (ogk_dir / "prefs.json").write_text("should not be touched via reparse", encoding="utf-8")

    host = FakeSetupHost(
        elevated=True,
        service=ServiceInfo(exists=False),
        profile_dirs=[profile],
        path_security={ogk_dir: PathSecurity(exists=True, is_reparse=True)},
    )

    result = run_remove(
        host=host,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    # Because `OGK` was flagged as a reparse point, nothing inside it was deleted.
    assert (ogk_dir / "prefs.json").exists()
    assert victim.exists()


def test_t060_remove_restores_disconnected_and_renamed_adapter_by_guid_and_passes_gate(tmp_path: Path) -> None:
    """When a disconnected, renamed adapter is matched by GUID and restored, the gate passes."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    original = AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("8.8.8.8",))
    backup.save_if_absent([original], guids={1: "aaaa-1111"})
    backup.mark_pointed([original], guids={1: "aaaa-1111"})
    # Same GUID, but now renamed, renumbered, disconnected, and still pointing at loopback.
    dns = FakeDnsConfigurator(
        [AdapterDns(index=9, alias="Office LAN", family="ipv4", up=False, dhcp=False, servers=("127.0.0.1",))],
        guids={9: "aaaa-1111"},
    )
    host = FakeSetupHost(elevated=True, service=_ogk_service(tmp_path / "pf"), dns_lookup_ok=True)

    result = run_remove(
        host=host,
        dns_configurator=dns,
        dns_backup=backup,
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok"
    assert dns.adapters()[0].servers == ("8.8.8.8",)
    assert ("verify_dns_lookup", "example.com") in host.calls
    assert host.service.exists is False
    assert not data_dir.exists()


def test_t060_remove_never_deletes_foreign_ogk_vpn_rule_with_no_doh_backup(tmp_path: Path) -> None:
    """Item 6: full remove path with a foreign `OGK VPN` rule and no DoH backup."""
    from ogk_agent.platform.windows.firewall import WindowsDohBlocker

    from apps.agent.tests.platform.test_windows_doh_blocker import FakeRegistry, FakeRunner, MemoryBackup

    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    runner = FakeRunner()
    backup_store = MemoryBackup()
    blocker = WindowsDohBlocker(
        runner=runner, backup_store=backup_store, registry=FakeRegistry(backup_store), environ={}
    )
    host = FakeSetupHost(elevated=True, service=ServiceInfo(exists=False), dns_lookup_ok=True)

    result = run_remove(
        host=host,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=blocker,
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    commands = "\n".join(" ".join(c) for c in runner.calls)
    # Must NEVER use the broad `'OGK *'` wildcard that would match `OGK VPN`.
    assert "'OGK *'" not in commands
    assert "'OGK block *'" in commands
    assert "'OGK-hard-*'" in commands


def test_t060_remove_reports_unrestored_doh_policies(tmp_path: Path) -> None:
    """Item 7: changed browser policies left by doh_restore produce ok_reported with their names."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    doh = FakeDohBlocker()
    doh.script_changed_policies("Edge/DnsOverHttpsMode", "Chrome/ProxySettings")
    host = FakeSetupHost(elevated=True, service=ServiceInfo(exists=False), dns_lookup_ok=True)

    result = run_remove(
        host=host,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=doh,
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok_reported"
    detail = str(result.params["detail"])
    assert "Edge/DnsOverHttpsMode" in detail
    assert "Chrome/ProxySettings" in detail


def test_t060_remove_keeps_doh_backup_when_dns_gate_aborts(tmp_path: Path) -> None:
    """Item 7: an unmatched DNS entry after doh_restore leaves the DoH backup snapshot on disk."""
    from ogk_agent.platform.windows.firewall import WindowsDohBlocker

    from apps.agent.tests.platform.test_windows_doh_blocker import ENDPOINTS, FakeRegistry, FakeRunner, MemoryBackup

    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    runner = FakeRunner()
    doh_backup = MemoryBackup()
    blocker = WindowsDohBlocker(runner=runner, backup_store=doh_backup, registry=FakeRegistry(doh_backup), environ={})
    blocker.apply(ENDPOINTS)
    assert doh_backup.get("browser_policies") is not None

    # DNS backup has an unplugged adapter with static DNS -> gate will abort.
    eth = AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("8.8.8.8",))
    usb = AdapterDns(index=2, alias="USB LAN", family="ipv4", up=False, dhcp=False, servers=("1.1.1.1",))
    dns_backup = DnsBackup(data_dir / BACKUP_FILENAME)
    dns_backup.save_if_absent([eth, usb], guids={1: "aaaa-1111", 2: "bbbb-2222"})
    dns_backup.mark_pointed([eth, usb], guids={1: "aaaa-1111", 2: "bbbb-2222"})
    dns = FakeDnsConfigurator([eth], guids={1: "aaaa-1111"})
    host = FakeSetupHost(elevated=True, service=_ogk_service(tmp_path / "pf"), dns_lookup_ok=True)

    result = run_remove(
        host=host,
        dns_configurator=dns,
        dns_backup=dns_backup,
        doh_blocker=blocker,
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 1
    assert result.result_code == "dns_backup_unmatched"
    assert doh_backup.get("browser_policies") is not None


def test_t060_remove_is_idempotent_when_hide_fus_already_matches_saved_value(tmp_path: Path) -> None:
    """Item 13: after a gate abort where HideFastUserSwitching was already restored, re-run reports nothing."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    save_install_state_if_absent(data_dir / INSTALL_STATE_FILENAME, SavedRegValue(existed=False))
    # First run already deleted HideFastUserSwitching (so current == saved == absent).
    host = FakeSetupHost(
        elevated=True,
        service=ServiceInfo(exists=False),
        hide_fast_user_switching=RegistryValue(exists=False),
        dns_lookup_ok=True,
    )

    result = run_remove(
        host=host,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok"


def test_t060_remove_refuses_reparse_profile_root_and_continues_on_profile_oserror(
    tmp_path: Path, monkeypatch: __import__("pytest").MonkeyPatch
) -> None:
    """Item 14: refuse reparse profile root; catch OSError per profile, report, and continue."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)

    # Profile 1: profile root itself is a reparse point -> must be skipped untouched.
    reparse_profile = tmp_path / "Users" / "reparse_user"
    reparse_prefs = reparse_profile / "AppData" / "Roaming" / "OGK" / "prefs.json"
    reparse_prefs.parent.mkdir(parents=True)
    reparse_prefs.write_text("keep", encoding="utf-8")

    # Profile 2: unlink raises PermissionError -> reported as prefs_cleanup_skipped, continues to profile 3.
    failing_profile = tmp_path / "Users" / "locked_user"
    failing_prefs = failing_profile / "AppData" / "Roaming" / "OGK" / "prefs.json"
    failing_prefs.parent.mkdir(parents=True)
    failing_prefs.write_text("locked", encoding="utf-8")

    # Profile 3: normal profile -> still cleaned up!
    good_profile = tmp_path / "Users" / "good_user"
    good_prefs = good_profile / "AppData" / "Roaming" / "OGK" / "prefs.json"
    good_prefs.parent.mkdir(parents=True)
    good_prefs.write_text("remove me", encoding="utf-8")

    real_unlink = Path.unlink

    def flaky_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == failing_prefs:
            raise PermissionError("file in use")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", flaky_unlink)

    host = FakeSetupHost(
        elevated=True,
        service=ServiceInfo(exists=False),
        dns_lookup_ok=True,
        profile_dirs=[reparse_profile, failing_profile, good_profile],
        path_security={reparse_profile: PathSecurity(exists=True, is_reparse=True)},
    )

    result = run_remove(
        host=host,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok_reported"
    assert "prefs_cleanup_skipped" in str(result.params["detail"])
    assert reparse_prefs.exists()
    assert not good_prefs.exists()


def test_t060_remove_retries_dns_lookup_5_times_with_2s_pauses(tmp_path: Path) -> None:
    """Item 15: verify_dns_lookup retries up to 5 times with 2 s pauses before failing."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    pauses: list[float] = []

    class _FlakyDnsHost(FakeSetupHost):
        def __init__(self, succeed_on: int | None) -> None:
            super().__init__(elevated=True, service=ServiceInfo(exists=False))
            self._succeed_on = succeed_on
            self._attempts = 0

        def verify_dns_lookup(self, hostname: str) -> bool:
            self.calls.append(("verify_dns_lookup", hostname))
            self._attempts += 1
            return self._succeed_on is not None and self._attempts >= self._succeed_on

    # Succeeds on 3rd attempt -> passes after 2 pauses of 2.0 s.
    host_ok = _FlakyDnsHost(succeed_on=3)
    res_ok = run_remove(
        host=host_ok,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
        verify_host="check.example.test",
        sleep=pauses.append,
    )
    assert res_ok.exit_code == 0
    assert pauses == [2.0, 2.0]

    # Fails all 5 attempts -> aborts after 4 pauses of 2.0 s.
    data_dir.mkdir(parents=True, exist_ok=True)
    pauses.clear()
    host_fail = _FlakyDnsHost(succeed_on=None)
    res_fail = run_remove(
        host=host_fail,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
        verify_host="check.example.test",
        sleep=pauses.append,
    )
    assert res_fail.exit_code == 1
    assert res_fail.result_code == "dns_verify_failed"
    assert pauses == [2.0, 2.0, 2.0, 2.0]
    assert host_fail.calls.count(("verify_dns_lookup", "check.example.test")) == 5


def test_t060_remove_succeeds_under_locked_secrets_failure_model(tmp_path: Path) -> None:
    """Item 4 fake-host model: remove takes ownership of SYSTEM-only secrets before removing tree."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    secrets_dir = data_dir / "secrets"
    secrets_dir.mkdir(parents=True)
    host = FakeSetupHost(elevated=True, service=_ogk_service(tmp_path / "pf"), dns_lookup_ok=True)
    host.lock_secrets_dir(secrets_dir)

    result = run_remove(
        host=host,
        dns_configurator=FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )

    assert result.exit_code == 0
    assert not data_dir.exists()


# ------------------------------------------------------------------------------------------ review round 2


def _ogk_service(install_dir: Path, *, state: str = "RUNNING", pid: int | None = 555) -> ServiceInfo:
    """An `OGKService` registered at the pinned, quoted image path of `install_dir`."""
    return ServiceInfo(exists=True, bin_path=f'"{install_dir / SERVICE_SUBPATH}"', state=state, pid=pid)


def _remove(host: FakeSetupHost, tmp_path: Path, data_dir: Path, dns: FakeDnsConfigurator | None = None) -> StepResult:
    return run_remove(
        host=host,
        dns_configurator=dns or FakeDnsConfigurator([_adapter(("8.8.8.8",))]),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=FakeDohBlocker(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
        sleep=lambda _s: None,
    )


def test_t060_remove_step6_never_aborts_when_a_profile_cannot_be_inspected(tmp_path: Path) -> None:
    """Item 5: step 6 runs after the service and data are gone, so a failing profile is only reported."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    profile = tmp_path / "Users" / "kid"
    profile.mkdir(parents=True)
    host = FakeSetupHost(
        elevated=True,
        service=_ogk_service(tmp_path / "pf"),
        profile_dirs=[profile],
        failures={"inspect_path": "path_attributes_failed"},
    )

    result = _remove(host, tmp_path, data_dir)

    assert (result.exit_code, result.result_code) == (0, "ok_reported")
    assert "prefs_cleanup_skipped" in str(result.params["detail"])
    assert host.service.exists is False
    assert not data_dir.exists()


def test_t060_remove_step6_never_aborts_when_the_profile_list_cannot_be_read(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    host = FakeSetupHost(
        elevated=True,
        service=_ogk_service(tmp_path / "pf"),
        failures={"list_user_profile_dirs": "profile_list_failed"},
    )

    result = _remove(host, tmp_path, data_dir)

    assert (result.exit_code, result.result_code) == (0, "ok_reported")
    assert "prefs_cleanup_skipped" in str(result.params["detail"])
    assert not data_dir.exists()


def test_t060_remove_skips_disable_and_stop_for_a_service_already_pending_delete(tmp_path: Path) -> None:
    """Item 8: a DELETE_PENDING service (error 1072) cannot be changed or stopped; carry on, no image-path conflict."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    host = FakeSetupHost(elevated=True, service=ServiceInfo(exists=True, state="DELETE_PENDING", bin_path=None))

    result = _remove(host, tmp_path, data_dir)

    names = [call[0] for call in host.calls]
    assert (result.exit_code, result.result_code) == (0, "ok")
    assert "set_service_disabled" not in names
    assert "clear_failure_actions" not in names
    assert "stop_service" not in names
    assert "delete_service" in names  # the wait for the SCM to finish still happens
    assert not data_dir.exists()


def test_t060_remove_stops_with_service_conflict_when_the_image_path_is_not_ogk(tmp_path: Path) -> None:
    """Item 9: another program registered under the name `OGKService`; touch nothing, not even DNS."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    backup.save_if_absent([_adapter(("8.8.8.8",))])
    before = (data_dir / BACKUP_FILENAME).read_bytes()
    host = FakeSetupHost(
        elevated=True,
        service=ServiceInfo(exists=True, bin_path=r'"C:\Tools\other-service.exe"', state="RUNNING", pid=9),
    )
    dns = FakeDnsConfigurator([_adapter(("127.0.0.1",))])

    result = _remove(host, tmp_path, data_dir, dns)

    names = [call[0] for call in host.calls]
    assert (result.exit_code, result.result_code) == (1, "service_conflict")
    assert not {"set_service_disabled", "clear_failure_actions", "stop_service", "delete_service"} & set(names)
    assert not any(call[0] in ("set_servers", "reset_to_dhcp") for call in dns.calls)
    assert (data_dir / BACKUP_FILENAME).read_bytes() == before
    assert host.service.exists is True


def test_t060_remove_rechecks_the_image_path_before_deleting_the_service(tmp_path: Path) -> None:
    """Item 9: the path is checked again right before the delete; a swapped registration is never deleted."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)

    class _SwappingHost(FakeSetupHost):
        def verify_dns_lookup(self, hostname: str) -> bool:
            # After the first check passed and the gate is being verified, someone re-registers the service.
            self.service = ServiceInfo(exists=True, bin_path=r'"C:\Tools\other-service.exe"', state="STOPPED")
            return super().verify_dns_lookup(hostname)

    host = _SwappingHost(elevated=True, service=_ogk_service(tmp_path / "pf"))

    result = _remove(host, tmp_path, data_dir)

    assert (result.exit_code, result.result_code) == (1, "service_conflict")
    assert "delete_service" not in [call[0] for call in host.calls]
    assert data_dir.exists()


def test_t060_remove_gate_blocks_on_an_unmatched_pointed_dhcp_entry(tmp_path: Path) -> None:
    """Round 2 rule: a pointed adapter that cannot be found may still be on loopback, DHCP or not."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    gone = _adapter(("192.0.2.53",), index=4, dhcp=True)
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    backup.save_if_absent([gone], guids={4: "cccc-3333"})
    backup.mark_pointed([gone], guids={4: "cccc-3333"})
    host = FakeSetupHost(elevated=True, service=_ogk_service(tmp_path / "pf"))

    result = _remove(host, tmp_path, data_dir, FakeDnsConfigurator([]))

    assert (result.exit_code, result.result_code) == (1, "dns_backup_unmatched")
    assert data_dir.exists()
    assert "delete_service" not in [call[0] for call in host.calls]


def test_t060_remove_gate_ignores_an_unmatched_entry_that_ogk_never_pointed(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    hidden = _adapter(("198.51.100.53",), index=4, dhcp=False, up=False)
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    backup.save_if_absent([hidden], guids={4: "cccc-3333"})  # recorded, never pointed
    host = FakeSetupHost(elevated=True, service=_ogk_service(tmp_path / "pf"))

    result = _remove(host, tmp_path, data_dir, FakeDnsConfigurator([]))

    assert (result.exit_code, result.result_code) == (0, "ok")
    assert not data_dir.exists()


def test_t060_remove_failure_after_the_service_is_deleted_does_not_claim_nothing_was_deleted(tmp_path: Path) -> None:
    """Step 5 can fail after `OGKService` is gone; the parent must not read "stopped before deleting any files"."""
    from ogk_agent.platform.setup_ports import SetupHostError

    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    host = FakeSetupHost(elevated=True, service=_ogk_service(tmp_path / "pf"))

    def locked(_path: Path) -> None:
        raise SetupHostError("remove_tree_failed")

    host.remove_tree_safe = locked  # type: ignore[method-assign]

    result = _remove(host, tmp_path, data_dir)

    assert "delete_service" in [call[0] for call in host.calls]
    assert (result.exit_code, result.result_code) == (1, "remove_tree_failed")
    assert result.message_key == "installer.uninstall.incomplete"
    assert result.params == {"code": "remove_tree_failed"}


def test_t060_remove_failure_before_step_5_still_says_nothing_was_deleted(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    host = FakeSetupHost(elevated=True, service=_ogk_service(tmp_path / "pf"))

    def broken(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("simulated: firewall provider failed")

    host.remove_ogk_firewall_rules = broken  # type: ignore[method-assign]

    result = _remove(host, tmp_path, data_dir)

    assert (result.exit_code, result.result_code) == (1, "remove_failed")
    assert result.message_key == "installer.uninstall.failed"
    assert "delete_service" not in [call[0] for call in host.calls]
