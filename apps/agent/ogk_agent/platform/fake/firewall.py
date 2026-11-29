"""Count DoH rules and browser policies in memory so tests never touch the firewall.

The fake only models what OGK itself created. Whether restore leaves other rules alone is a
property of the real blocker's name filter, tested in `test_windows_doh_blocker.py`.

Owner: SV-Client · Task: T-052
"""

from collections.abc import Sequence

from ogk_agent.platform.ports import DohEndpoint, DohStatus


class FakeDohBlocker:
    """Remember the endpoints written by this blocker."""

    def __init__(self) -> None:
        self.endpoints: list[DohEndpoint] = []
        self.calls: list[tuple[object, ...]] = []
        self._browser_policies: tuple[str, ...] = ()

    def apply(self, endpoints: Sequence[DohEndpoint]) -> None:
        self.calls.append(("apply", tuple(endpoints)))
        self.endpoints = list(endpoints)
        self._browser_policies = (
            "Chrome/DnsOverHttpsMode",
            "Edge/DnsOverHttpsMode",
            "Firefox/DNSOverHTTPS/Enabled",
            "Firefox/DNSOverHTTPS/Locked",
        )

    def restore(self) -> None:
        self.calls.append(("restore",))
        self.endpoints.clear()
        self._browser_policies = ()

    def status(self) -> DohStatus:
        self.calls.append(("status",))
        hosts = {endpoint.host for endpoint in self.endpoints if endpoint.ips}
        # Each host has a TCP and a UDP rule for each of the two blocked ports.
        return DohStatus(4 * len(hosts), self._browser_policies)
