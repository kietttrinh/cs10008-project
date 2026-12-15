"""Exercise the port owner lookup with the JSON shape PowerShell emits."""

import sys
from collections.abc import Sequence

import pytest
from ogk_agent.platform.ports import PortOwner
from ogk_agent.platform.windows.commandrun import CommandResult, SubprocessCommandRunner
from ogk_agent.platform.windows.diagnose import WindowsPortOwnerProbe


class FakeRunner:
    """Record arguments so the test can see which port and PIDs were queried."""

    def __init__(self, *results: str) -> None:
        self.results = iter(results)
        self.calls: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
        self.calls.append(tuple(args[7:]))
        return CommandResult(0, next(self.results), "")


def test_owners_deduplicate_per_protocol_and_keep_unknown_names() -> None:
    runner = FakeRunner(
        '[{"OwningProcess":27},{"OwningProcess":27}]',
        '[{"OwningProcess":27},{"OwningProcess":33}]',
        '{"ProcessName":"svchost"}',
        '[{"Name":"SharedAccess"},{"Name":"OtherService"}]',
        "",
        "null",
    )
    assert WindowsPortOwnerProbe(runner).owners_of(53) == [
        PortOwner("udp", 27, "svchost", "SharedAccess"),
        PortOwner("tcp", 27, "svchost", "SharedAccess"),
        PortOwner("tcp", 33, None, None),
    ]
    json_suffix = ("|", "ConvertTo-Json", "-Compress")

    def optional_lookup(column: str, *args: str) -> tuple[str, ...]:
        return (
            "& { try {",
            *args,
            "} catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } } }",
            "|",
            "Select-Object",
            column,
            *json_suffix,
        )

    def service_lookup(pid: str) -> tuple[str, ...]:
        return (
            "Get-CimInstance",
            "Win32_Service",
            "-Filter",
            f"'ProcessId = {pid}'",
            "|",
            "Select-Object",
            "Name",
            *json_suffix,
        )

    assert runner.calls == [
        optional_lookup("OwningProcess", "Get-NetUDPEndpoint", "-LocalPort", "53"),
        optional_lookup("OwningProcess", "Get-NetTCPConnection", "-LocalPort", "53", "-State", "Listen"),
        optional_lookup("ProcessName", "Get-Process", "-Id", "27"),
        service_lookup("27"),
        optional_lookup("ProcessName", "Get-Process", "-Id", "33"),
        service_lookup("33"),
    ]


def test_empty_ports_do_not_query_processes() -> None:
    runner = FakeRunner("", "[]")
    assert WindowsPortOwnerProbe(runner).owners_of(53) == []
    assert len(runner.calls) == 2


def test_failed_command_does_not_look_like_an_unused_port() -> None:
    class FailingRunner:
        def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
            return CommandResult(1, "", "access denied")

    with pytest.raises(RuntimeError, match="exited with code 1"):
        WindowsPortOwnerProbe(FailingRunner()).owners_of(53)


class _PatientRunner(SubprocessCommandRunner):
    """Give each real PowerShell call much longer than the agent allows.

    The probe starts several PowerShell processes. On a busy CI runner the first call that loads a
    network or process provider took more than the agent's 20 seconds (seen in CI). This test checks
    that the probe parses real output, not how fast the runner is, so it waits longer.

    Owner: SV-Client · Task: T-091
    """

    def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
        return super().run(args, timeout=max(timeout, 120.0))


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows network and process providers")
def test_real_windows_port_53_owners() -> None:
    owners = WindowsPortOwnerProbe(_PatientRunner()).owners_of(53)
    assert isinstance(owners, list)
    assert all(isinstance(owner, PortOwner) for owner in owners)


@pytest.mark.parametrize("pid", ["1; calc", "1' -or $true", True, -1, 2**40, None, 1.5])
def test_names_refuse_a_pid_that_is_not_a_plain_number(pid: object) -> None:
    runner = FakeRunner()
    with pytest.raises(ValueError):
        WindowsPortOwnerProbe(runner)._names(pid)  # type: ignore[arg-type]
    assert runner.calls == []
