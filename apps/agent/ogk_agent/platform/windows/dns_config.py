"""Read and configure adapter DNS while leaving DNS policy to the caller.

Owner: SV-Client · Tasks: T-031, T-060
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal

from ogk_agent.platform.ports import AdapterDns, SystemDnsConfigurator
from ogk_agent.platform.windows.commandrun import (
    CommandRunner,
    PowerShell,
    address_list,
    allow_missing,
    checked_address,
    checked_int,
)

type Family = Literal["ipv4", "ipv6"]
_FAMILIES: tuple[tuple[Family, str], ...] = (("ipv4", "IPv4"), ("ipv6", "IPv6"))


def _read_registry(path: str, name: str) -> object:
    """Load winreg on demand so fake-runner tests can import this on any OS."""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


def _interface_key(guid: str, family: Family) -> str:
    """Use the adapter GUID because the display name can change."""
    service = "Tcpip" if family == "ipv4" else "Tcpip6"
    return rf"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{{{guid.strip('{}')}}}"


def _upstream_addresses(value: object) -> list[IPv4Address | IPv6Address]:
    """Discard placeholder, invalid and loopback addresses before forwarding DNS."""
    if isinstance(value, list):
        return [address for item in value for address in _upstream_addresses(item)]
    if not isinstance(value, str):
        return []
    addresses: list[IPv4Address | IPv6Address] = []
    for token in re.split(r"[,\s]+", value.strip()):
        try:
            address = checked_address(token, allow_scope=True)
        except ValueError:
            continue
        mapped = address.ipv4_mapped if isinstance(address, IPv6Address) else None
        effective = mapped if mapped is not None else address
        if not effective.is_loopback and not effective.is_unspecified:
            addresses.append(address)
    return addresses


_MISSING_FAMILY_IS_EMPTY = "} catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } } }"


class WindowsDnsConfigurator(SystemDnsConfigurator):
    """Use interface indexes for changes so adapter names stay out of commands."""

    def __init__(
        self,
        runner: CommandRunner | None = None,
        *,
        read_registry: Callable[[str, str], object] = _read_registry,
    ) -> None:
        self._shell = PowerShell(runner)
        self._read_registry = read_registry
        # Interface index to GUID from this thread's latest adapters() call. Per thread, because a restore and
        # the background read may run at once, and each must match the GUIDs of its own adapter list (T-116).
        self._latest = threading.local()

    def _all_adapters(self) -> list[dict[str, Any]]:
        """Every adapter row, connected, disconnected, or hidden (T-060)."""
        return self._shell.rows(
            "Get-NetAdapter",
            "-IncludeHidden",
            "|",
            "Select-Object",
            "InterfaceIndex,Name,Status,InterfaceGuid",
        )

    def _up_adapters(self) -> list[dict[str, Any]]:
        """Use the adapter status so disconnected interfaces are left alone."""
        return [row for row in self._all_adapters() if row["Status"] == "Up"]

    def adapter_guids(self) -> dict[int, str]:
        """Interface index to adapter GUID (lower case, no braces) as of this thread's latest `adapters()` call.

        The GUID is what survives a rename or a new interface index, so the DNS backup stores it. It is read
        from the same PowerShell answer as the adapter list: no extra command runs.
        """
        return dict(getattr(self._latest, "guids", {}))

    def _family_settings(self, name: str) -> tuple[dict[int, tuple[str, ...]], dict[int, bool]]:
        """Index both lists by interface for a join that does not depend on their order."""
        # A machine without IPv6 answers "object not found" for that family: that is an empty
        # list, not an error. Any other failure is still raised.
        dns = self._shell.rows(
            "& { try {",
            "Get-DnsClientServerAddress",
            "-AddressFamily",
            name,
            _MISSING_FAMILY_IS_EMPTY,
            "|",
            "Select-Object",
            "InterfaceIndex,ServerAddresses",
        )
        ip = self._shell.rows(
            "& { try {",
            "Get-NetIPInterface",
            "-AddressFamily",
            name,
            _MISSING_FAMILY_IS_EMPTY,
            "|",
            "Select-Object",
            "InterfaceIndex,@{Name='Dhcp';Expression={[int]$_.Dhcp -eq 1}}",
        )
        servers = {row["InterfaceIndex"]: tuple(row["ServerAddresses"] or ()) for row in dns}
        dhcp = {row["InterfaceIndex"]: row["Dhcp"] for row in ip}
        return servers, dhcp

    def adapters(self) -> list[AdapterDns]:
        """Every adapter and family; `up` tells the connected ones apart, so callers change only those."""
        rows = self._all_adapters()
        if not rows:
            self._latest.guids = {}
            return []
        settings = [(family, *self._family_settings(name)) for family, name in _FAMILIES]
        result: list[AdapterDns] = []
        guids: dict[int, str] = {}
        for row in rows:
            index = checked_int(row["InterfaceIndex"], minimum=1)
            raw_guid = row.get("InterfaceGuid")
            guid = raw_guid.strip().strip("{}").lower() if isinstance(raw_guid, str) else ""
            if guid:
                guids[index] = guid
            up = row["Status"] == "Up"
            for family, servers, dhcp in settings:
                if index not in servers:
                    continue
                # DHCP for the adapter IP can stay enabled after DNS has been set by hand.
                static = self._read_registry(_interface_key(guid, family), "NameServer") if guid else None
                # Keep DNS rows even when Get-NetIPInterface has no row (e.g. hidden/not-present adapters).
                is_dhcp = dhcp.get(index, not servers[index]) and not static
                result.append(AdapterDns(index, row["Name"], family, up, is_dhcp, servers[index]))
        self._latest.guids = guids
        return result

    def set_servers(self, index: int, family: Family, servers: tuple[str, ...]) -> None:
        index = checked_int(index, minimum=1)
        version = {"ipv4": 4, "ipv6": 6}.get(family)
        addresses = [checked_address(server, allow_scope=True) for server in servers]
        if version is None or not addresses or any(address.version != version for address in addresses):
            raise ValueError("Expected a nonempty DNS server list for the requested IP family")
        self._shell.run(
            "Set-DnsClientServerAddress",
            "-InterfaceIndex",
            str(index),
            "-ServerAddresses",
            address_list([str(address) for address in addresses]),
        )

    def reset_to_dhcp(self, index: int, family: Family) -> None:
        """ResetServerAddresses resets both families, so put back the other static list."""
        index = checked_int(index, minimum=1)
        if family not in ("ipv4", "ipv6"):
            raise ValueError("Unknown IP family")
        other = next(
            (row for row in self.adapters() if row.index == index and row.family != family and not row.dhcp), None
        )
        self._shell.run("Set-DnsClientServerAddress", "-InterfaceIndex", str(index), "-ResetServerAddresses")
        if other is not None and other.servers:
            self.set_servers(index, other.family, other.servers)

    def dhcp_upstreams(self) -> list[str]:
        addresses: list[IPv4Address | IPv6Address] = []
        for row in self._up_adapters():
            path = _interface_key(row["InterfaceGuid"], "ipv4")
            for name in ("DhcpNameServer", "DhcpNameServerBackup"):
                addresses.extend(_upstream_addresses(self._read_registry(path, name)))
        return list(dict.fromkeys(str(address) for address in sorted(addresses, key=lambda address: address.version)))

    def default_gateways(self) -> list[str]:
        rows = self._shell.rows(
            *allow_missing("Get-NetRoute", "-DestinationPrefix", "0.0.0.0/0"),
            "|",
            "Sort-Object",
            "RouteMetric",
            "|",
            "Select-Object",
            "NextHop",
        )
        return list(dict.fromkeys(str(address) for row in rows for address in _upstream_addresses(row["NextHop"])))

    def flush(self) -> None:
        self._shell.run("Clear-DnsClientCache")
