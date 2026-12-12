"""Identify listeners so a port conflict can be reported by the agent."""

from __future__ import annotations

from typing import Literal

from ogk_agent.platform.ports import PortOwner, PortOwnerProbe
from ogk_agent.platform.windows.commandrun import CommandRunner, PowerShell, allow_missing, checked_int

type ProtocolName = Literal["udp", "tcp"]


class WindowsPortOwnerProbe(PortOwnerProbe):
    """Look up local port owners through the Windows network and process providers."""

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self._shell = PowerShell(runner)

    def owners_of(self, port: int) -> list[PortOwner]:
        port_text = str(checked_int(port, minimum=1, maximum=65535))
        udp = self._shell.rows(
            *allow_missing("Get-NetUDPEndpoint", "-LocalPort", port_text), "|", "Select-Object", "OwningProcess"
        )
        tcp = self._shell.rows(
            *allow_missing("Get-NetTCPConnection", "-LocalPort", port_text, "-State", "Listen"),
            "|",
            "Select-Object",
            "OwningProcess",
        )
        endpoints: tuple[tuple[ProtocolName, list[int]], ...] = (
            ("udp", [row["OwningProcess"] for row in udp]),
            ("tcp", [row["OwningProcess"] for row in tcp]),
        )
        owners = []
        names: dict[int, tuple[str | None, str | None]] = {}
        for protocol, pids in endpoints:
            # Multiple bound addresses can have the same owner. Share name lookups across protocols.
            for raw_pid in dict.fromkeys(pids):
                pid = checked_int(raw_pid)
                if pid not in names:
                    names[pid] = self._names(pid)
                process, service = names[pid]
                owners.append(PortOwner(protocol, pid, process, service))
        return owners

    def _names(self, pid: int) -> tuple[str | None, str | None]:
        """Handle a process that exits while its endpoint is being inspected."""
        pid = checked_int(pid)  # the number is pasted into the -Filter text below
        processes = self._shell.rows(
            *allow_missing("Get-Process", "-Id", str(pid)), "|", "Select-Object", "ProcessName"
        )
        services = (
            self._shell.rows(
                "Get-CimInstance", "Win32_Service", "-Filter", f"'ProcessId = {pid}'", "|", "Select-Object", "Name"
            )
            if pid
            else []
        )
        return processes[0]["ProcessName"] if processes else None, services[0]["Name"] if services else None
