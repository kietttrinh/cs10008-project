"""Exercise DNS settings without changing the test machine's network."""

import subprocess
import sys
from collections.abc import Sequence
from pathlib import PureWindowsPath
from typing import Any

import pytest
from ogk_agent.platform.ports import AdapterDns, DohEndpoint
from ogk_agent.platform.windows.commandrun import CommandResult, SubprocessCommandRunner
from ogk_agent.platform.windows.diagnose import WindowsPortOwnerProbe
from ogk_agent.platform.windows.dns_config import WindowsDnsConfigurator
from ogk_agent.platform.windows.firewall import WindowsDohBlocker


class FakeRunner:
    """Return canned JSON so each command can be checked without PowerShell."""

    def __init__(self, *outputs: str) -> None:
        self.outputs = iter(outputs)
        self.calls: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
        self.calls.append(tuple(args))
        return CommandResult(0, next(self.outputs), "")


UP_ADAPTER = '{"InterfaceIndex":7,"Name":"Wi-Fi $(x); calc","Status":"Up","InterfaceGuid":"{a}"}'
ADAPTERS = (
    f"[{UP_ADAPTER},"
    '{"InterfaceIndex":9,"Name":"Virtual","Status":"Disconnected","InterfaceGuid":"{b}"},'
    '{"InterfaceIndex":11,"Name":"Wired","Status":"Up","InterfaceGuid":"{c}"}]'
)
IPV4 = '[{"InterfaceIndex":7,"ServerAddresses":["192.0.2.1"]},{"InterfaceIndex":11,"ServerAddresses":[]}]'
IPV4_DHCP = '[{"InterfaceIndex":7,"Dhcp":true},{"InterfaceIndex":11,"Dhcp":true}]'
IPV6 = '{"InterfaceIndex":7,"ServerAddresses":["2001:db8::53"]}'
IPV6_DHCP = '{"InterfaceIndex":7,"Dhcp":false}'


def test_adapter_join_leaves_alias_in_json_and_skips_missing_ipv6() -> None:
    runner = FakeRunner(ADAPTERS, IPV4, IPV4_DHCP, IPV6, IPV6_DHCP)
    config = WindowsDnsConfigurator(runner, read_registry=lambda _path, _name: None)

    assert config.adapters() == [
        AdapterDns(7, "Wi-Fi $(x); calc", "ipv4", True, True, ("192.0.2.1",)),
        AdapterDns(7, "Wi-Fi $(x); calc", "ipv6", True, False, ("2001:db8::53",)),
        AdapterDns(11, "Wired", "ipv4", True, True, ()),
    ]
    json_arguments = ("|", "ConvertTo-Json", "-Compress")
    expected = [("Get-NetAdapter", "-IncludeHidden", "|", "Select-Object", "InterfaceIndex,Name,Status,InterfaceGuid")]
    missing = "} catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } } }"
    for family in ("IPv4", "IPv6"):
        expected.extend(
            [
                (
                    "& { try {",
                    "Get-DnsClientServerAddress",
                    "-AddressFamily",
                    family,
                    missing,
                    "|",
                    "Select-Object",
                    "InterfaceIndex,ServerAddresses",
                ),
                (
                    "& { try {",
                    "Get-NetIPInterface",
                    "-AddressFamily",
                    family,
                    missing,
                    "|",
                    "Select-Object",
                    "InterfaceIndex,@{Name='Dhcp';Expression={[int]$_.Dhcp -eq 1}}",
                ),
            ]
        )
    assert [call[7:] for call in runner.calls] == [(*command, *json_arguments) for command in expected]
    assert all("$(x)" not in " ".join(call) for call in runner.calls)


@pytest.mark.parametrize("output", ["", "  ", "null", "[]"])
def test_empty_adapter_and_route_output(output: str) -> None:
    config = WindowsDnsConfigurator(FakeRunner(output, output))
    assert config.adapters() == []
    assert config.default_gateways() == []


def test_reset_reapplies_static_dns_even_when_ip_dhcp_is_enabled() -> None:
    runner = FakeRunner(UP_ADAPTER, IPV4, IPV4_DHCP, IPV6, '{"InterfaceIndex":7,"Dhcp":true}', "", "")
    config = WindowsDnsConfigurator(
        runner,
        read_registry=lambda path, name: "2001:db8::53" if "Tcpip6" in path and name == "NameServer" else None,
    )

    config.reset_to_dhcp(7, "ipv4")

    assert [call[7:] for call in runner.calls[-2:]] == [
        ("Set-DnsClientServerAddress", "-InterfaceIndex", "7", "-ResetServerAddresses"),
        ("Set-DnsClientServerAddress", "-InterfaceIndex", "7", "-ServerAddresses", "('2001:db8::53')"),
    ]


def test_reset_reapplies_a_static_ipv4_list_when_ipv6_is_reset() -> None:
    """The mirror case: the other family is IPv4, static and up, and must survive the reset."""
    runner = FakeRunner(UP_ADAPTER, IPV4, IPV4_DHCP, IPV6, '{"InterfaceIndex":7,"Dhcp":true}', "", "")
    config = WindowsDnsConfigurator(
        runner,
        read_registry=lambda path, name: "192.0.2.1" if path.endswith("Tcpip\\Parameters\\Interfaces\\{a}") else None,
    )

    config.reset_to_dhcp(7, "ipv6")

    assert [call[7:] for call in runner.calls[-2:]] == [
        ("Set-DnsClientServerAddress", "-InterfaceIndex", "7", "-ResetServerAddresses"),
        ("Set-DnsClientServerAddress", "-InterfaceIndex", "7", "-ServerAddresses", "('192.0.2.1')"),
    ]


def test_reset_leaves_other_dhcp_family_alone() -> None:
    runner = FakeRunner(UP_ADAPTER, IPV4, IPV4_DHCP, IPV6, IPV6_DHCP, "")
    config = WindowsDnsConfigurator(runner, read_registry=lambda _path, _name: None)
    config.reset_to_dhcp(7, "ipv6")
    assert runner.calls[-1][7:] == ("Set-DnsClientServerAddress", "-InterfaceIndex", "7", "-ResetServerAddresses")
    assert len(runner.calls) == 6


def test_server_gateway_and_cache_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SystemRoot", r"D:\Windows Root")
    runner = FakeRunner(
        "", "", '[{"NextHop":"192.0.2.1"},{"NextHop":"0.0.0.0"},{"NextHop":"192.0.2.1"},{"NextHop":"192.0.2.2"}]'
    )
    config = WindowsDnsConfigurator(runner)
    config.set_servers(7, "ipv4", ("127.0.0.1", "192.0.2.5"))
    config.flush()

    assert config.default_gateways() == ["192.0.2.1", "192.0.2.2"]
    assert runner.calls[0] == (
        str(PureWindowsPath(r"D:\Windows Root\System32\WindowsPowerShell\v1.0\powershell.exe")),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);",
        "Set-DnsClientServerAddress",
        "-InterfaceIndex",
        "7",
        "-ServerAddresses",
        "('127.0.0.1','192.0.2.5')",
    )
    assert runner.calls[1][7:] == ("Clear-DnsClientCache",)


def test_gateway_query_uses_the_ipv4_default_route() -> None:
    runner = FakeRunner("")
    WindowsDnsConfigurator(runner).default_gateways()
    assert runner.calls[0][7:] == (
        "& { try {",
        "Get-NetRoute",
        "-DestinationPrefix",
        "0.0.0.0/0",
        "} catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } } }",
        "|",
        "Sort-Object",
        "RouteMetric",
        "|",
        "Select-Object",
        "NextHop",
        "|",
        "ConvertTo-Json",
        "-Compress",
    )


def test_dhcp_upstreams_use_up_adapter_guids_and_filter_loopback() -> None:
    runner = FakeRunner(ADAPTERS)
    reads: list[tuple[str, str]] = []

    def read(path: str, name: str) -> object:
        reads.append((path, name))
        if path.endswith("{a}"):
            if name == "DhcpNameServer":
                return "127.5.2.1, ::1 2001:db8::53 192.0.2.5"
            return ["192.0.2.6", "::ffff:127.1.1.1", "bad", "192.0.2.5"]
        return None

    assert WindowsDnsConfigurator(runner, read_registry=read).dhcp_upstreams() == [
        "192.0.2.5",
        "192.0.2.6",
        "2001:db8::53",
    ]
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    assert reads == [
        (rf"{base}\{guid}", name) for guid in ("{a}", "{c}") for name in ("DhcpNameServer", "DhcpNameServerBackup")
    ]


@pytest.mark.parametrize("hostile", ['"; calc"', "$(x)", "with spaces", "7 "])
def test_f2_3_commands_have_no_interpolated_strings(hostile: str) -> None:
    runner = FakeRunner()
    config = WindowsDnsConfigurator(runner)
    with pytest.raises(ValueError):
        config.set_servers(hostile, "ipv4", ("127.0.0.1",))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        config.set_servers(7, "ipv4", (hostile,))
    with pytest.raises(ValueError):
        config.reset_to_dhcp(hostile, "ipv6")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        WindowsPortOwnerProbe(runner).owners_of(hostile)  # type: ignore[arg-type]
    blocker = WindowsDohBlocker(runner=runner)
    with pytest.raises(ValueError):
        blocker.apply([DohEndpoint("valid.test", ("192.0.2.9",)), DohEndpoint(hostile, ("192.0.2.1",))])
    with pytest.raises(ValueError):
        blocker.apply([DohEndpoint("valid.test", ("192.0.2.9",)), DohEndpoint("bad.test", (hostile,))])
    assert runner.calls == []


def test_ip_validation_rejects_injected_ipv6_scope_and_wrong_family() -> None:
    runner = FakeRunner()
    config = WindowsDnsConfigurator(runner)
    with pytest.raises(ValueError):
        config.set_servers(7, "ipv6", ("fe80::1%';calc;'",))
    with pytest.raises(ValueError):
        config.set_servers(7, "ipv4", ("::1",))
    assert runner.calls == []


def test_subprocess_runner_uses_argument_list_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert args == ["powershell.exe", "-NoProfile"]
        assert kwargs == {"shell": False, "capture_output": True, "text": True, "encoding": "utf-8", "timeout": 3.5}
        return subprocess.CompletedProcess(args, 7, "output", "error")

    monkeypatch.setattr(subprocess, "run", run)
    assert SubprocessCommandRunner().run(["powershell.exe", "-NoProfile"], timeout=3.5) == CommandResult(
        7, "output", "error"
    )


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows DNS client and registry")
def test_real_windows_reads_up_adapters_and_dhcp() -> None:
    from ipaddress import ip_address

    config = WindowsDnsConfigurator()
    assert any(adapter.up for adapter in config.adapters())
    assert all(not ip_address(server).is_loopback for server in config.dhcp_upstreams())
