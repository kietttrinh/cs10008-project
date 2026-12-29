"""Test maintenance commands with fake adapters on any operating system."""

import sys
from pathlib import Path
from types import ModuleType

import pytest
from ogk_agent.modules.dns_config import DnsBackup, DnsBackupError
from ogk_agent.platform.fake.diagnose import FakePortOwnerProbe
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.firewall import FakeDohBlocker
from ogk_agent.platform.fake.service_entry import FakeServiceEntry
from ogk_agent.platform.ports import AdapterDns, DohBackupError, DohBusyError, DohEndpoint, DohStatus, PortOwner
from ogk_agent.service import __main__ as entry
from ogk_agent.service.config import ConfigError
from ogk_agent.service.dns_tools import diagnose, doh_apply, doh_restore


@pytest.fixture(autouse=True)
def _keep_win32_data_dir_in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point `PROGRAMDATA` at the test folder for every test in this module.

    Why: several commands here run with `platform="win32"` on macOS or Linux, where
    `PROGRAMDATA` is unset. The data folder then falls back to the literal `C:\\ProgramData`,
    which outside Windows is a relative folder name, so the test run created a stray
    `C:\\ProgramData/OGK` folder in the working directory.
    """
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))


def no_service() -> FakeServiceEntry:
    pytest.fail("a maintenance command must not start the service framework")


def test_f2_3_port_in_use_diagnosis(capsys: pytest.CaptureFixture[str]) -> None:
    probe = FakePortOwnerProbe([PortOwner("udp", 42, "svchost.exe", "SharedAccess")])
    blocker = FakeDohBlocker()
    blocker.apply([DohEndpoint("resolver.test", ("192.0.2.53",))])
    assert (
        entry.main(
            ["ogk-service", "diagnose"], platform="win32", load_entry=no_service, port_probe=probe, doh_blocker=blocker
        )
        == 0
    )
    output = capsys.readouterr().out
    assert output.startswith("udp pid=42 process=svchost.exe service=SharedAccess\n")
    assert "rules=4 doh=2 dot=2 dns=0" in output
    assert "Brave/ProxySettings" in output
    assert "resolver.test" not in output and "192.0.2.53" not in output
    assert probe.calls == [("owners_of", 53)]
    assert diagnose(FakePortOwnerProbe()) == ["port 53 is free"]


def test_dns_restore_prints_count(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    adapter = AdapterDns(7, "LAN", "ipv4", True, True, ("192.0.2.53",))
    fake = FakeDnsConfigurator([adapter])
    fake.set_servers(7, "ipv4", ("127.0.0.1",))
    backup = DnsBackup(tmp_path / "dns_backup.json")
    backup.save_if_absent([adapter])
    backup.mark_pointed([adapter])  # the running service pointed it at loopback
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


class _BrokenStatusBlocker(FakeDohBlocker):
    """Raise on the chosen `status()` calls so `doh_restore` cannot rely on counting."""

    def __init__(self, *, fail_calls: set[int]) -> None:
        super().__init__()
        self._fail_calls = fail_calls
        self._status_calls = 0

    def status(self) -> DohStatus:
        self._status_calls += 1
        if self._status_calls in self._fail_calls:
            raise RuntimeError("Get-NetFirewallRule failed")
        return super().status()


@pytest.mark.parametrize("fail_calls", [{1}, {2}, {1, 2}])
def test_f2_6_doh_restore_still_restores_when_status_fails(
    fail_calls: set[int], capsys: pytest.CaptureFixture[str]
) -> None:
    """Counting rules is best effort: a broken `status()` must never skip `restore()`."""
    blocker = _BrokenStatusBlocker(fail_calls=fail_calls)
    blocker.apply([DohEndpoint("resolver.test", ("192.0.2.53",))])
    assert (
        entry.main(
            ["ogk-service", "doh-restore"],
            platform="win32",
            load_entry=no_service,
            doh_blocker=blocker,
        )
        == 0
    )
    assert capsys.readouterr().out == "restored=unknown\n"
    assert blocker.endpoints == []
    assert ("restore",) in blocker.calls


@pytest.mark.parametrize("command", ["dns-restore", "doh-restore", "doh-apply", "diagnose"])
def test_dns_commands_are_windows_only(
    command: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Off Windows the command is refused before anything is loaded, not run against a fake."""

    def must_not_load(_argument: object) -> None:
        pytest.fail("a refused command must not load any adapter, blocker, probe or endpoint list")

    for loader in ("_load_dns_configurator", "_load_doh_blocker", "_load_port_probe"):
        monkeypatch.setattr(entry, loader, must_not_load)
    argv = ["ogk-service", command]
    assert entry.main(argv, platform="darwin", load_entry=no_service, load_doh_endpoints=must_not_load) == 2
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
    backup.mark_pointed([original])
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


# ---------------------------------------------------------------- doh-apply (T-052)

FIVE_ENDPOINTS = tuple(DohEndpoint(f"r{n}.resolver.test", (f"192.0.2.{n}",)) for n in range(1, 6))


@pytest.fixture
def program_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep the "win32" data folder inside the test folder on every operating system."""
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    return tmp_path / "OGK"


def run_doh_apply(**injected: object) -> int:
    return entry.main(["ogk-service", "doh-apply"], platform="win32", load_entry=no_service, **injected)


def test_f2_6_doh_apply_command_applies_the_list_and_prints_counts(
    program_data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocker = FakeDohBlocker()
    folders: list[Path] = []

    def load(data_dir: Path) -> tuple[DohEndpoint, ...]:
        folders.append(data_dir)
        return FIVE_ENDPOINTS

    assert run_doh_apply(doh_blocker=blocker, load_doh_endpoints=load) == 0
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("rules=12 policies=13\n", "")
    assert blocker.endpoints == list(FIVE_ENDPOINTS)
    assert folders == [program_data]


def test_f2_6_doh_apply_reads_the_provisioned_list_and_loads_the_windows_blocker(
    program_data: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without injected parts the command reads the data folder and builds the blocker for it."""
    program_data.mkdir()
    csv_text = "host,ip,note\nresolver.test,192.0.2.53,n\n"
    (program_data / "doh_endpoints.csv").write_text(csv_text, encoding="utf-8")
    module = ModuleType("ogk_agent.platform.windows.firewall")
    blocker = FakeDohBlocker()

    def make_blocker(*, data_dir: Path) -> FakeDohBlocker:
        assert data_dir == program_data
        return blocker

    module.WindowsDohBlocker = make_blocker
    monkeypatch.setitem(sys.modules, module.__name__, module)
    assert run_doh_apply() == 0
    assert capsys.readouterr().out == "rules=4 policies=13\n"
    assert blocker.endpoints == [DohEndpoint("resolver.test", ("192.0.2.53",))]


def test_f2_6_doh_apply_without_endpoints_touches_nothing(
    program_data: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(entry, "_load_doh_blocker", lambda _platform: pytest.fail("nothing to apply"))
    blocker = FakeDohBlocker()
    for injected in ({"doh_blocker": blocker}, {}):
        assert run_doh_apply(load_doh_endpoints=lambda _data_dir: (), **injected) == 1
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == ("", "doh_apply_failed: no endpoints\n")
    assert blocker.calls == []


class _HalfwayBlocker(FakeDohBlocker):
    """Fails in the middle of `apply`, with a message that must not reach the console."""

    def apply(self, endpoints: object, *, allow_proxy: bool = False) -> None:
        raise RuntimeError(r"New-NetFirewallRule failed at C:\secret\path for 192.0.2.53")


def test_t083_a_failed_apply_says_no_protection_was_removed_and_to_run_it_again(
    program_data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_doh_apply(doh_blocker=_HalfwayBlocker(), load_doh_endpoints=lambda _data_dir: FIVE_ENDPOINTS) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == 'doh_apply_failed\nno protection was removed; run "doh-apply" again\n'
    assert "doh-restore" not in captured.err  # restore would remove all the hardening
    assert "secret" not in captured.err and "192.0.2.53" not in captured.err  # NT2: no path, address or raw text


@pytest.mark.parametrize("reason", ["doh_apply_timeout", "doh_stage_mismatch", "PowerShell exited with code 1"])
def test_f2_6_a_failed_apply_prints_the_reason_when_it_is_a_fixed_text(
    reason: str, program_data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    class Blocker(FakeDohBlocker):
        def apply(self, endpoints: object, *, allow_proxy: bool = False) -> None:
            raise RuntimeError(reason)

    assert run_doh_apply(doh_blocker=Blocker(), load_doh_endpoints=lambda _d: FIVE_ENDPOINTS) == 1
    first, second = capsys.readouterr().err.splitlines()
    assert first == f"doh_apply_failed reason={reason}"
    assert second == 'no protection was removed; run "doh-apply" again'


def test_f2_6_the_general_code_is_not_repeated_as_its_own_reason(
    program_data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    class Blocker(FakeDohBlocker):
        def apply(self, endpoints: object, *, allow_proxy: bool = False) -> None:
            raise RuntimeError("doh_apply_failed")

    assert run_doh_apply(doh_blocker=Blocker(), load_doh_endpoints=lambda _d: FIVE_ENDPOINTS) == 1
    assert capsys.readouterr().err.splitlines()[0] == "doh_apply_failed"


def test_f2_6_ctrl_c_during_apply_prints_a_message_and_no_traceback(
    program_data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    class Blocker(FakeDohBlocker):
        def apply(self, endpoints: object, *, allow_proxy: bool = False) -> None:
            raise KeyboardInterrupt

    assert run_doh_apply(doh_blocker=Blocker(), load_doh_endpoints=lambda _d: FIVE_ENDPOINTS) == 130
    assert capsys.readouterr().err == 'doh_apply_interrupted\nrun "doh-apply" again, or "doh-restore" to undo it\n'


class _BusyBlocker(FakeDohBlocker):
    """Another `doh-apply` or `doh-restore` holds the writer lock."""

    def apply(self, endpoints: object, *, allow_proxy: bool = False) -> None:
        raise DohBusyError

    def restore(self) -> None:
        raise DohBusyError


def test_t083_apply_with_a_busy_lock_prints_the_fixed_code_only(
    program_data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_doh_apply(doh_blocker=_BusyBlocker(), load_doh_endpoints=lambda _d: FIVE_ENDPOINTS) == 1
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "doh_apply_busy\n")


def test_t083_restore_with_a_busy_lock_prints_the_fixed_code_only(capsys: pytest.CaptureFixture[str]) -> None:
    result = entry.main(
        ["ogk-service", "doh-restore"], platform="win32", load_entry=no_service, doh_blocker=_BusyBlocker()
    )
    captured = capsys.readouterr()
    assert (result, captured.out, captured.err) == (1, "", "doh_apply_busy\n")


class _StatusFailsAfterApply(FakeDohBlocker):
    def status(self) -> DohStatus:
        raise RuntimeError(r"Get-NetFirewallRule failed at C:\secret\path")


def test_t083_a_failing_status_after_a_finished_apply_is_reported_separately_and_exits_zero(
    program_data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocker = _StatusFailsAfterApply()
    assert run_doh_apply(doh_blocker=blocker, load_doh_endpoints=lambda _d: FIVE_ENDPOINTS) == 0
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("doh_applied\n", "doh_status_failed\n")
    assert blocker.endpoints == list(FIVE_ENDPOINTS)  # the apply itself ran


def test_t083_doh_apply_returns_none_when_only_the_status_query_fails() -> None:
    assert doh_apply(_StatusFailsAfterApply(), FIVE_ENDPOINTS) is None
    assert doh_apply(FakeDohBlocker(), FIVE_ENDPOINTS) is not None
    with pytest.raises(RuntimeError):
        doh_apply(_HalfwayBlocker(), FIVE_ENDPOINTS)  # a failed apply is never hidden


def test_t081_doh_apply_reads_allow_proxy_from_config(program_data: Path, capsys: pytest.CaptureFixture[str]) -> None:
    program_data.mkdir()
    (program_data / "config.toml").write_text("allow_proxy = true\n", encoding="utf-8")
    blocker = FakeDohBlocker()
    assert run_doh_apply(doh_blocker=blocker, load_doh_endpoints=lambda _: FIVE_ENDPOINTS) == 0
    assert capsys.readouterr().out == "rules=12 policies=8\n"
    assert all("Proxy" not in name for name in blocker.status().browser_policies)


def test_t081_doh_apply_with_a_bad_config_prints_the_code_and_changes_nothing(
    program_data: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    program_data.mkdir()
    (program_data / "config.toml").write_text("surprise = true\n", encoding="utf-8")
    blocker = FakeDohBlocker()
    assert run_doh_apply(doh_blocker=blocker, load_doh_endpoints=lambda _: FIVE_ENDPOINTS) == 1
    assert capsys.readouterr() == ("", "config_unknown_key\n")

    def unknown_code(_path: Path) -> None:
        raise ConfigError(r"cannot read C:\ProgramData\OGK\config.toml")  # type: ignore[arg-type]

    monkeypatch.setattr(entry, "load_config_lenient", unknown_code)
    assert run_doh_apply(doh_blocker=blocker, load_doh_endpoints=lambda _: FIVE_ENDPOINTS) == 1
    assert capsys.readouterr() == ("", "config_error\n")
    assert blocker.calls == []


class _DamagedBackupBlocker(FakeDohBlocker):
    """Stands for a damaged `doh_backup.json`: the blocker refuses with a fixed code."""

    def restore(self) -> None:
        raise DohBackupError("doh_backup_corrupt")

    def apply(self, endpoints: object, *, allow_proxy: bool = False) -> None:
        raise DohBackupError("doh_backup_corrupt")


def test_nt1_doh_restore_with_a_damaged_backup_prints_the_code_only(capsys: pytest.CaptureFixture[str]) -> None:
    result = entry.main(
        ["ogk-service", "doh-restore"], platform="win32", load_entry=no_service, doh_blocker=_DamagedBackupBlocker()
    )
    assert result == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "doh_backup_corrupt\n"


def test_nt1_doh_apply_with_a_damaged_backup_prints_the_code_only(
    program_data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_doh_apply(doh_blocker=_DamagedBackupBlocker(), load_doh_endpoints=lambda _d: FIVE_ENDPOINTS) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "doh_backup_corrupt\n"


@pytest.mark.parametrize(
    "code", ["doh_backup_corrupt", "doh_backup_unreadable", "doh_backup_too_large", "doh_backup_invalid"]
)
def test_nt1_doh_commands_print_each_documented_backup_code(code: str, capsys: pytest.CaptureFixture[str]) -> None:
    class Blocker(FakeDohBlocker):
        def restore(self) -> None:
            raise DohBackupError(code)

    result = entry.main(["ogk-service", "doh-restore"], platform="win32", load_entry=no_service, doh_blocker=Blocker())
    assert result == 1 and capsys.readouterr().err == f"{code}\n"


def test_nt1_doh_commands_never_print_an_unknown_error_text(capsys: pytest.CaptureFixture[str]) -> None:
    class Blocker(FakeDohBlocker):
        def restore(self) -> None:
            raise DohBackupError(r"cannot read C:\ProgramData\OGK\doh_backup.json")

    result = entry.main(["ogk-service", "doh-restore"], platform="win32", load_entry=no_service, doh_blocker=Blocker())
    assert result == 1 and capsys.readouterr().err == "backup_error\n"


@pytest.mark.parametrize(
    ("settings", "server", "notice"),
    [
        ('dot_mode = "off"', None, ""),
        ('dot_mode = "opportunistic"', None, ""),
        ('dot_mode = "strict"\ndot_server = "10.0.0.53"', "10.0.0.53", ""),
        ('dot_mode = "strict"\ndot_server = "::ffff:192.0.2.53"', None, "ipv4_mapped"),
        ('dot_mode = "strict"\ndot_server = "10.0.0.53"\ndot_typo = true', None, "config_bad_value"),
    ],
)
def test_t082_apply_uses_only_valid_strict_config(
    program_data: Path,
    capsys: pytest.CaptureFixture[str],
    settings: str,
    server: str | None,
    notice: str,
) -> None:
    program_data.mkdir()
    config = program_data / "config.toml"
    pin = "ab" * 32
    pins = f'\ndot_pin_sha256 = ["{pin}"]' if "dot_server" in settings else ""
    config.write_text(settings + pins + "\nallow_proxy = true\n", encoding="utf-8")
    blocker = FakeDohBlocker()
    assert run_doh_apply(doh_blocker=blocker, load_doh_endpoints=lambda _: FIVE_ENDPOINTS) == 0
    out, err = capsys.readouterr()
    assert blocker.dot_server == server
    assert out == "rules=12 policies=8\n"
    assert err == (f"dot_exemption_skipped reason={notice}\n" if notice else "")
    assert all(value not in out + err for value in ("10.0.0.53", "192.0.2.53", pin, str(config)))


def test_t082_bad_dot_pin_applies_full_block_without_echoing_values(
    program_data: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    program_data.mkdir()
    config = program_data / "config.toml"
    address, pin = "10.0.0.53", "private-pin-text"
    config.write_text(
        f'dot_mode = "strict"\ndot_server = "{address}"\ndot_pin_sha256 = ["{pin}"]\n',
        encoding="utf-8",
    )
    blocker = FakeDohBlocker()
    assert run_doh_apply(doh_blocker=blocker, load_doh_endpoints=lambda _: FIVE_ENDPOINTS) == 0
    out, err = capsys.readouterr()
    assert blocker.dot_server is None
    assert (out, err) == ("rules=12 policies=13\n", "dot_exemption_skipped reason=config_bad_value\n")
    assert all(value not in out + err + caplog.text for value in (address, pin, str(config)))


@pytest.mark.parametrize("unreadable", [False, True])
def test_t082_base_error_aborts_even_if_dot_config_is_invalid(
    program_data: Path,
    capsys: pytest.CaptureFixture[str],
    unreadable: bool,
) -> None:
    program_data.mkdir()
    config = program_data / "config.toml"
    if unreadable:
        config.mkdir()
    else:
        config.write_text('allow_proxy = "yes"\ndot_mode = "typo"\n', encoding="utf-8")
    blocker = FakeDohBlocker()
    assert run_doh_apply(doh_blocker=blocker, load_doh_endpoints=lambda _: FIVE_ENDPOINTS) == 1
    assert capsys.readouterr() == ("", "config_unreadable\n" if unreadable else "config_bad_value\n")
    assert blocker.calls == []


STRICT = 'dot_mode = "strict"\ndot_server = "10.0.0.53"'
FULL = "full block"  # what `doh-apply` installs when no exemption is wanted


@pytest.mark.parametrize(
    ("settings", "installed", "status"),
    [
        # Not strict: report the mode, unless an old exemption is still in the firewall.
        ('dot_mode = "off"', None, "not_strict"),
        ('dot_mode = "off"', FULL, "not_strict"),
        ('dot_mode = "off"', "10.0.0.53", "mismatch"),
        ('dot_mode = "opportunistic"', FULL, "not_strict"),
        ('dot_mode = "opportunistic"', "10.0.0.53", "mismatch"),
        # Refused settings: the apply installs the full block, so a leftover hole is a mismatch.
        ('dot_mode = "strict"', None, "refused"),
        ('dot_mode = "strict"', FULL, "refused"),
        ('dot_mode = "strict"', "10.0.0.53", "mismatch"),
        ('dot_mode = "strict"\ndot_server = "::ffff:192.0.2.53"', FULL, "refused"),
        ('dot_mode = "strict"\ndot_server = "::ffff:192.0.2.53"', "10.0.0.53", "mismatch"),
        ('dot_mode = "strict"\ndot_server = "10.0.0.53"\ndot_pin_sha256 = ["bad"]', FULL, "refused"),
        ('dot_mode = "strict"\ndot_server = "10.0.0.53"\ndot_pin_sha256 = ["bad"]', "10.0.0.53", "mismatch"),
        ('allow_proxy = "yes"', FULL, "refused"),
        ('allow_proxy = "yes"', "10.0.0.53", "mismatch"),
        # Strict and valid: the firewall must hold exactly this resolver.
        (STRICT, None, "missing"),
        (STRICT, "10.0.0.53", "ok"),
        (STRICT, "10.0.0.54", "mismatch"),
        (STRICT, FULL, "mismatch"),
    ],
)
def test_t082_diagnose_reports_exactly_one_exemption_status(
    program_data: Path,
    capsys: pytest.CaptureFixture[str],
    settings: str,
    installed: str | None,
    status: str,
) -> None:
    program_data.mkdir()
    config = program_data / "config.toml"
    pin = "ab" * 32
    needs_pin = "dot_server" in settings and "dot_pin_sha256" not in settings
    config.write_text(settings + (f'\ndot_pin_sha256 = ["{pin}"]' if needs_pin else ""), encoding="utf-8")
    blocker = FakeDohBlocker()
    if installed is not None:
        blocker.apply(FIVE_ENDPOINTS, dot_server=None if installed == FULL else installed)
        blocker.calls.clear()
    assert (
        entry.main(
            ["ogk-service", "diagnose"],
            platform="win32",
            load_entry=no_service,
            port_probe=FakePortOwnerProbe(),
            doh_blocker=blocker,
        )
        == 0
    )
    out, err = capsys.readouterr()
    assert [line for line in out.splitlines() if line.startswith("dot_exemption=")] == [f"dot_exemption={status}"]
    assert not err
    assert all(value not in out for value in ("10.0.0.53", "10.0.0.54", "192.0.2.53", pin, str(config)))
    # The firewall is read in every branch, so a stale hole cannot hide behind a mode label.
    assert blocker.calls == [("status",), ("dot_exemption_status",)]


@pytest.mark.parametrize(
    ("programs", "dot_server", "dot_rules"),
    [(0, None, 2), (3, None, 2), (0, "10.0.0.53", 2), (3, "10.0.0.53", 5)],
)
def test_t082_fake_counts_the_per_program_dot_rules_only_when_an_exemption_is_set(
    programs: int, dot_server: str | None, dot_rules: int
) -> None:
    blocker = FakeDohBlocker(program_count=programs)
    blocker.apply(FIVE_ENDPOINTS, dot_server=dot_server)
    status = blocker.status()
    assert status.dot_rules == dot_rules
    assert status.firewall_rules == status.doh_rules + dot_rules


def test_t082_fake_exemption_status_matches_the_real_blocker_contract() -> None:
    blocker = FakeDohBlocker()
    assert blocker.dot_exemption_status(None) == "missing"
    blocker.apply(FIVE_ENDPOINTS, dot_server="10.0.0.53")
    assert blocker.dot_exemption_status("10.0.0.53") == "ok"
    assert blocker.dot_exemption_status(None) == "mismatch"  # a hole is not a full block
    assert blocker.dot_exemption_status("127.0.0.1") == "mismatch"  # an ineligible address never matches
    blocker.apply(FIVE_ENDPOINTS)
    assert blocker.dot_exemption_status(None) == "ok"
    assert blocker.dot_exemption_status("10.0.0.53") == "mismatch"
    assert blocker.dot_exemption_status("127.0.0.1") == "mismatch"  # even if the full block is installed


def test_t082_startup_does_not_load_the_firewall_blocker(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_if_loaded(_platform: str) -> FakeDohBlocker:
        pytest.fail("service startup must not read the firewall")

    monkeypatch.setattr(entry, "_load_doh_blocker", fail_if_loaded)
    service = FakeServiceEntry()
    assert entry.main(["ogk-service"], platform="win32", load_entry=lambda: service) == 0
    assert service.calls == [("run_under_scm",)]


def test_f2_3_dns_restore_without_administrator_rights_says_what_to_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Seen on the Windows PC: only a code was printed, so nobody knew that the window was the problem (T-116)."""

    def denied(_path: Path) -> bytes:
        raise PermissionError("C:\\secret\\path")

    monkeypatch.setattr(Path, "read_bytes", denied)
    code = entry.main(
        ["ogk-service", "dns-restore"],
        platform="win32",
        dns_configurator=FakeDnsConfigurator(),
        dns_backup=DnsBackup(tmp_path / "dns_backup.json"),
    )
    err = capsys.readouterr().err
    assert code == 1
    assert err.startswith("dns_backup_unreadable\n")
    assert "Run as administrator" in err
    assert "secret" not in err


def test_f2_3_a_file_in_use_is_not_reported_as_missing_rights() -> None:
    in_use = PermissionError()
    in_use.winerror = 32  # type: ignore[attr-defined, unused-ignore]
    error = DnsBackupError("dns_backup_unreadable")
    error.__cause__ = in_use
    assert entry._backup_code(error) == "dns_backup_unreadable"
