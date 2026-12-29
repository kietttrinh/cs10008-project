"""TDD tests for `setup preflight` and `setup stop` (T-060).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from pathlib import Path

import pytest
from ogk_agent.modules.dns_config import BACKUP_FILENAME, DnsBackup
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.setup_host import FakeSetupHost
from ogk_agent.platform.ports import AdapterDns
from ogk_agent.platform.setup_ports import SID_ADMINISTRATORS, SID_SYSTEM, PathSecurity, ServiceInfo
from ogk_agent.setup.cli import run_setup_cli
from ogk_agent.setup.preflight import run_preflight
from ogk_agent.setup.result import SERVICE_SUBPATH
from ogk_agent.setup.stop import run_stop
from ogk_agent.setup.texts import bilingual_message


def _adapter(servers: tuple[str, ...], *, index: int = 1, dhcp: bool = True) -> AdapterDns:
    return AdapterDns(index=index, alias="Ethernet", family="ipv4", up=True, dhcp=dhcp, servers=servers)


def test_t060_preflight_passes_for_clean_machine(tmp_path: Path, make_bundle: Callable[..., Path]) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"})
    dns = FakeDnsConfigurator([_adapter(("192.168.1.1",))])
    bundle = make_bundle()

    result = run_preflight(
        host=host,
        dns_configurator=dns,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=bundle,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok"
    # Phase A changes nothing on disk.
    assert not install_dir.exists()
    assert not data_dir.exists()


def test_t109_preflight_passes_for_clean_machine_without_bundle(tmp_path: Path) -> None:
    """An update or an added child runs preflight with no folder."""
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"})
    dns = FakeDnsConfigurator([_adapter(("192.168.1.1",))])

    result = run_preflight(
        host=host,
        dns_configurator=dns,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=None,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok"
    assert not install_dir.exists()
    assert not data_dir.exists()


_PIN = base64.b64encode(b"\x11" * 32).decode("ascii")
_CONNECTION = f'server_url = "https://127.0.0.1"\nca_file = "ca.pem"\nspki_pins = ["{_PIN}"]\n'


@pytest.mark.parametrize(
    ("config", "with_ca", "expected"),
    [
        (_CONNECTION, True, "ok"),
        (_CONNECTION, False, "bundle_invalid"),
        (_CONNECTION.replace("https", "http"), True, "bundle_invalid"),
        (_CONNECTION.replace(_PIN, "short"), True, "bundle_invalid"),
        (_CONNECTION + "allow_proxy = true\n", True, "bundle_invalid"),
        (None, True, "bundle_invalid"),
    ],
    ids=["valid", "no-ca", "http", "bad-pin", "extra-key", "no-config"],
)
def test_t109_preflight_checks_the_connection_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], config: str | None, with_ca: bool, expected: str
) -> None:
    """A folder that cannot work is refused here, while the old service runs and nothing was copied."""
    folder = tmp_path / "connection"
    folder.mkdir()
    if config is not None:
        (folder / "config.toml").write_text(config, encoding="utf-8")
    if with_ca:
        (folder / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    code = run_setup_cli(
        ["preflight", "--child=kid", f"--connection={folder}"],
        host=FakeSetupHost(elevated=True, accounts={"kid": "standard"}),
        dns_configurator=FakeDnsConfigurator([_adapter(("192.168.1.1",))]),
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
    )
    assert capsys.readouterr().out.splitlines()[-1] == f"RESULT {expected}"
    assert code == (0 if expected == "ok" else 1)
    assert not (tmp_path / "pd").exists()


def test_t060_preflight_refuses_non_elevated(tmp_path: Path) -> None:
    host = FakeSetupHost(elevated=False, accounts={"kid": "standard"})
    result = run_preflight(
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        child_account="kid",
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
    )
    assert result.exit_code == 1
    assert result.result_code == "not_elevated"


def test_t060_preflight_refuses_admin_child_account(tmp_path: Path) -> None:
    host = FakeSetupHost(elevated=True, accounts={"kid": "admin"})
    result = run_preflight(
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        child_account="kid",
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
    )
    assert result.exit_code == 1
    assert result.result_code == "child_is_admin"


def test_t060_preflight_refuses_missing_child_account(tmp_path: Path) -> None:
    host = FakeSetupHost(elevated=True, accounts={})
    result = run_preflight(
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        child_account="nobody",
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
    )
    assert result.exit_code == 1
    assert result.result_code == "child_not_found"


def test_t060_preflight_refuses_foreign_service_bin_path(tmp_path: Path) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    host = FakeSetupHost(
        elevated=True,
        accounts={"kid": "standard"},
        service=ServiceInfo(exists=True, bin_path=r'"C:\OtherApp\other.exe"'),
    )
    result = run_preflight(
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        child_account="kid",
        install_dir=install_dir,
        data_dir=tmp_path / "pd",
    )
    assert result.exit_code == 1
    assert result.result_code == "service_conflict"


def test_t060_preflight_accepts_existing_ogk_service_on_upgrade(tmp_path: Path) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    expected_exe = install_dir / "ogk-service" / "ogk-service.exe"
    host = FakeSetupHost(
        elevated=True,
        accounts={"kid": "standard"},
        service=ServiceInfo(exists=True, bin_path=f'"{expected_exe}"'),
    )
    # On upgrade, loopback DNS owned by OGK (with backup present) is allowed.
    dns = FakeDnsConfigurator([_adapter(("127.0.0.1",), dhcp=False)])
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    backup.save_if_absent([_adapter(("8.8.8.8",), dhcp=False)])
    backup.mark_pointed([_adapter(("8.8.8.8",), dhcp=False)])  # the service marks before it points (round 2)

    result = run_preflight(
        host=host,
        dns_configurator=dns,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
    )
    assert result.exit_code == 0
    assert result.result_code == "ok"


def test_t060_preflight_refuses_mixed_ogk_and_foreign_loopback_adapters(tmp_path: Path) -> None:
    """Item 19: an existing backup only exempts adapters that match a backup entry."""
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    expected_exe = install_dir / "ogk-service" / "ogk-service.exe"
    host = FakeSetupHost(
        elevated=True,
        accounts={"kid": "standard"},
        service=ServiceInfo(exists=True, bin_path=f'"{expected_exe}"'),
    )
    # Backup only knows about adapter 1 (GUID aaaa-1111).
    DnsBackup(data_dir / BACKUP_FILENAME).save_if_absent(
        [AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("8.8.8.8",))],
        guids={1: "aaaa-1111"},
    )
    # Current machine has adapter 1 on loopback (OGK's) AND adapter 2 on loopback (foreign!).
    dns = FakeDnsConfigurator(
        [
            AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("127.0.0.1",)),
            AdapterDns(index=2, alias="VPN", family="ipv4", up=True, dhcp=False, servers=("127.0.0.1",)),
        ],
        guids={1: "aaaa-1111", 2: "bbbb-2222"},
    )

    result = run_preflight(
        host=host,
        dns_configurator=dns,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
    )
    assert result.exit_code == 1
    assert result.result_code == "loopback_conflict"


def test_t060_preflight_refuses_reparse_or_writable_or_untrusted_path(tmp_path: Path) -> None:
    install_dir = tmp_path / "pf"
    data_dir = tmp_path / "pd"
    bad_cases = [
        PathSecurity(exists=True, is_reparse=True, owner_sid=SID_SYSTEM, non_admin_writable=False),
        PathSecurity(exists=True, is_reparse=False, owner_sid="S-1-5-21-999-1001", non_admin_writable=False),
        PathSecurity(exists=True, is_reparse=False, owner_sid=SID_ADMINISTRATORS, non_admin_writable=True),
    ]
    for sec in bad_cases:
        host = FakeSetupHost(elevated=True, accounts={"kid": "standard"}, path_security={data_dir: sec})
        result = run_preflight(
            host=host,
            dns_configurator=FakeDnsConfigurator(),
            child_account="kid",
            install_dir=install_dir,
            data_dir=data_dir,
        )
        assert result.exit_code == 1
        assert result.result_code == "unsafe_path"
        assert all(str(data_dir) in line for line in bilingual_message(result.message_key, **result.params))


def test_t060_preflight_refuses_foreign_loopback_dns(tmp_path: Path) -> None:
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"})
    dns = FakeDnsConfigurator([_adapter(("127.0.0.1",), dhcp=False)])
    result = run_preflight(
        host=host,
        dns_configurator=dns,
        child_account="kid",
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
    )
    assert result.exit_code == 1
    assert result.result_code == "loopback_conflict"


def test_t060_preflight_refuses_invalid_bundle(tmp_path: Path) -> None:
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"})
    empty_bundle = tmp_path / "empty_bundle"
    empty_bundle.mkdir()
    result = run_preflight(
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        child_account="kid",
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
        bundle_dir=empty_bundle,
    )
    assert result.exit_code == 1
    assert result.result_code == "bundle_invalid"


def test_t060_stop_clears_failure_actions_stops_service_and_tray(tmp_path: Path) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    ours = ServiceInfo(exists=True, bin_path=f'"{install_dir / SERVICE_SUBPATH}"', state="RUNNING", pid=1234)
    host = FakeSetupHost(elevated=True, service=ours)
    result = run_stop(host=host, install_dir=install_dir)
    assert result.exit_code == 0
    assert result.result_code == "ok"
    names = [call[0] for call in host.calls]
    assert names.index("clear_failure_actions") < names.index("stop_service") < names.index("stop_tray_processes")
    assert host.stopped_tray_paths == [install_dir / "ogk-tray" / "ogk-tray.exe"]


# ------------------------------------------------------------------------------------------ review round 2


def _preflight_on_upgrade(tmp_path: Path, current: AdapterDns, *, guid: str = "aaaa-1111", pointed: bool = True) -> str:
    """Run preflight on an upgrade where `current` carries the GUID that the backup already knows."""
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    host = FakeSetupHost(
        elevated=True,
        accounts={"kid": "standard"},
        service=ServiceInfo(exists=True, bin_path=f'"{install_dir / "ogk-service" / "ogk-service.exe"}"'),
    )
    DnsBackup(data_dir / BACKUP_FILENAME).save_if_absent(
        [AdapterDns(index=1, alias="Ethernet", family=current.family, up=True, dhcp=False, servers=("192.0.2.9",))],
        guids={1: guid},
    )
    if pointed:
        DnsBackup(data_dir / BACKUP_FILENAME).mark_pointed([current], guids={current.index: guid})
    return run_preflight(
        host=host,
        dns_configurator=FakeDnsConfigurator([current], guids={current.index: guid}),
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
    ).result_code


def test_t060_preflight_refuses_a_foreign_loopback_on_a_backed_up_adapter(tmp_path: Path) -> None:
    """Item 10: the adapter is in the backup, but 127.0.0.53 is not what OGK writes, so it is somebody else's."""
    current = AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("127.0.0.53",))
    assert _preflight_on_upgrade(tmp_path, current) == "loopback_conflict"


def test_t060_preflight_refuses_loopback_mixed_with_a_real_server_on_a_backed_up_adapter(tmp_path: Path) -> None:
    mixed = ("127.0.0.1", "9.9.9.9")
    current = AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=mixed)
    assert _preflight_on_upgrade(tmp_path, current) == "loopback_conflict"


@pytest.mark.parametrize(
    ("family", "servers"),
    [("ipv4", ("127.0.0.1",)), ("ipv6", ("::1",)), ("ipv6", ("::1%12",))],
)
def test_t060_preflight_accepts_exactly_the_loopback_configuration_ogk_writes(
    tmp_path: Path, family: str, servers: tuple[str, ...]
) -> None:
    current = AdapterDns(index=1, alias="Ethernet", family=family, up=True, dhcp=False, servers=servers)  # type: ignore[arg-type]
    assert _preflight_on_upgrade(tmp_path, current) == "ok"


def test_t060_preflight_refuses_ipv4_loopback_written_on_an_ipv6_entry(tmp_path: Path) -> None:
    """Each family has its own OGK address: 127.0.0.1 on an IPv6 entry is not what OGK writes there."""
    current = AdapterDns(index=1, alias="Ethernet", family="ipv6", up=True, dhcp=False, servers=("127.0.0.1",))
    assert _preflight_on_upgrade(tmp_path, current) == "loopback_conflict"


def test_t060_preflight_refuses_loopback_on_a_backed_up_adapter_that_ogk_never_pointed(tmp_path: Path) -> None:
    """Remove restores only pointed entries, so accepting this adapter would end the uninstall in loopback_remains."""
    current = AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("127.0.0.1",))
    assert _preflight_on_upgrade(tmp_path, current, pointed=False) == "loopback_conflict"


def test_t060_stop_refuses_a_service_that_is_not_ours(tmp_path: Path) -> None:
    """`stop` must not clear the recovery actions of, or stop, a program that only borrowed the name."""
    foreign = ServiceInfo(exists=True, bin_path=r"C:\evil\x.exe", state="RUNNING", pid=9)
    host = FakeSetupHost(elevated=True, service=foreign)

    result = run_stop(host=host, install_dir=tmp_path / "Program Files" / "OGK")

    assert (result.exit_code, result.result_code) == (1, "service_conflict")
    names = [call[0] for call in host.calls]
    assert "clear_failure_actions" not in names
    assert "stop_service" not in names
