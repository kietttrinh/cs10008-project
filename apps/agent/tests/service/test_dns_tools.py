"""Test maintenance commands with fake adapters on any operating system."""

import sys
from pathlib import Path
from types import ModuleType

import pytest
from ogk_agent.modules.dns_config import DnsBackup
from ogk_agent.platform.fake.diagnose import FakePortOwnerProbe
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.firewall import FakeDohBlocker
from ogk_agent.platform.fake.service_entry import FakeServiceEntry
from ogk_agent.platform.ports import AdapterDns, DohEndpoint, PortOwner
from ogk_agent.service import __main__ as entry
from ogk_agent.service.dns_tools import diagnose, doh_restore


def no_service() -> FakeServiceEntry:
    pytest.fail("a maintenance command must not start the service framework")


def test_f2_3_port_in_use_diagnosis(capsys: pytest.CaptureFixture[str]) -> None:
    probe = FakePortOwnerProbe([PortOwner("udp", 42, "svchost.exe", "SharedAccess")])
    assert entry.main(["ogk-service", "diagnose"], platform="win32", load_entry=no_service, port_probe=probe) == 0
    assert capsys.readouterr().out == "udp pid=42 process=svchost.exe service=SharedAccess\n"
    assert probe.calls == [("owners_of", 53)]
    assert diagnose(FakePortOwnerProbe()) == ["port 53 is free"]


def test_dns_restore_prints_count(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    adapter = AdapterDns(7, "LAN", "ipv4", True, True, ("192.0.2.53",))
    fake = FakeDnsConfigurator([adapter])
    fake.set_servers(7, "ipv4", ("127.0.0.1",))
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([adapter])
    assert (
        entry.main(
            ["ogk-service", "dns-restore"],
            platform="win32",
            load_entry=no_service,
            dns_configurator=fake,
            dns_backup=backup,
        )
        == 0
    )
    assert capsys.readouterr().out == "restored=1\n"
    assert fake.adapters() == [adapter]


def test_dns_restore_reports_corruption(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "dns_backup.json"
    path.write_text("{", encoding="utf-8")
    assert (
        entry.main(
            ["ogk-service", "dns-restore"],
            platform="win32",
            load_entry=no_service,
            dns_configurator=FakeDnsConfigurator(),
            dns_backup=DnsBackup(path),
        )
        == 1
    )
    assert capsys.readouterr().err == "dns_backup_corrupt\n"
    assert path.read_text(encoding="utf-8") == "{"


def test_f2_6_doh_restore_command_reports_the_removed_rules(capsys: pytest.CaptureFixture[str]) -> None:
    """The command prints what the blocker removed. Which rules are removed is tested on the real blocker."""
    blocker = FakeDohBlocker()
    endpoint = DohEndpoint("resolver.test", ("192.0.2.53",))
    blocker.apply([endpoint])
    blocker.apply([endpoint])
    assert blocker.endpoints == [endpoint]
    removed = blocker.status().firewall_rules
    assert removed > 0
    assert (
        entry.main(
            ["ogk-service", "doh-restore"],
            platform="win32",
            load_entry=no_service,
            doh_blocker=blocker,
        )
        == 0
    )
    assert capsys.readouterr().out == f"restored={removed}\n"
    assert blocker.status().browser_policies == ()
    assert doh_restore(blocker) == 0


@pytest.mark.parametrize("command", ["dns-restore", "doh-restore", "diagnose"])
def test_dns_commands_are_windows_only(
    command: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Off Windows the command is refused before anything is loaded, not run against a fake."""

    def must_not_load(_platform: str) -> None:
        pytest.fail("a refused command must not load any adapter, blocker or probe")

    for loader in ("_load_dns_configurator", "_load_doh_blocker", "_load_port_probe"):
        monkeypatch.setattr(entry, loader, must_not_load)
    assert entry.main(["ogk-service", command], platform="darwin", load_entry=no_service) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"{command}: Windows only\n"


def test_loaders_give_fakes_off_windows_and_windows_classes_on_windows(tmp_path: Path) -> None:
    """The loaders are plain factories: test both branches directly instead of through a CLI path."""
    from ogk_agent.platform.windows.diagnose import WindowsPortOwnerProbe
    from ogk_agent.platform.windows.dns_config import WindowsDnsConfigurator
    from ogk_agent.platform.windows.firewall import WindowsDohBlocker

    assert isinstance(entry._load_dns_configurator("linux"), FakeDnsConfigurator)
    assert isinstance(entry._load_doh_blocker("linux"), FakeDohBlocker)
    assert isinstance(entry._load_port_probe("linux"), FakePortOwnerProbe)
    assert isinstance(entry._load_dns_configurator("win32"), WindowsDnsConfigurator)
    assert isinstance(entry._load_doh_blocker("win32"), WindowsDohBlocker)
    assert isinstance(entry._load_port_probe("win32"), WindowsPortOwnerProbe)


def test_unknown_command_is_still_refused() -> None:
    service = FakeServiceEntry(command_line_result=2)
    argv = ["ogk-service", "unknown"]
    assert entry.main(argv, platform="win32", load_entry=lambda: service) == 2
    assert service.calls == [("handle_command_line", tuple(argv))]


def test_doh_restore_loads_the_windows_blocker_with_the_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = ModuleType("ogk_agent.platform.windows.firewall")
    blocker = FakeDohBlocker()

    def make_blocker(*, data_dir: Path) -> FakeDohBlocker:
        assert data_dir == tmp_path / "OGK"
        return blocker

    module.WindowsDohBlocker = make_blocker
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    assert entry.main(["ogk-service", "doh-restore"], platform="win32", load_entry=no_service) == 0
    assert capsys.readouterr().out == "restored=0\n"
    assert ("restore",) in blocker.calls


class _FlakyConfigurator(FakeDnsConfigurator):
    """Windows sometimes answers "Call cancelled" to a CIM query for a moment (seen on the test machine)."""

    def __init__(self, adapters: list[AdapterDns], *, failures: int) -> None:
        super().__init__(adapters)
        self.failures = failures

    def adapters(self) -> list[AdapterDns]:
        if self.failures:
            self.failures -= 1
            raise OSError("Call cancelled")
        return super().adapters()


def test_dns_restore_retries_a_transient_failure(tmp_path: Path) -> None:
    from ogk_agent.service.dns_tools import dns_restore

    original = AdapterDns(1, "Ethernet", "ipv4", True, True, ("192.0.2.1",))
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([original])
    configurator = _FlakyConfigurator([original], failures=2)
    configurator.set_servers(1, "ipv4", ("127.0.0.1",))
    sleeps: list[float] = []
    assert dns_restore(configurator, backup, sleep=sleeps.append) == 1
    assert sleeps == [2.0, 2.0]  # two failures, two short pauses, then it worked
    assert configurator.adapters()[0].servers == ("192.0.2.1",)


def test_dns_restore_gives_up_after_four_attempts_and_the_command_explains_the_manual_fix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ogk_agent.service.dns_tools.time.sleep", lambda _seconds: None)
    original = AdapterDns(1, "Ethernet", "ipv4", True, True, ("192.0.2.1",))
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([original])
    configurator = _FlakyConfigurator([original], failures=99)
    code = entry._run_dns_command(
        "dns-restore", "win32", dns_configurator=configurator, dns_backup=backup, doh_blocker=None, port_probe=None
    )
    assert code == 1
    err = capsys.readouterr().err
    assert "dns_restore_failed" in err
    assert "netsh interface ipv4 delete dnsservers" in err  # the way out that needs no OGK code
