"""Model firewall rule ownership so tests can check what restore removes.

Owner: SV-Client · Task: T-052
"""

from collections.abc import Iterable, Sequence

from ogk_agent.platform.ports import DohEndpoint, DohStatus


class FakeDohBlocker:
    """Keep foreign rules separate from the endpoints written by this blocker."""

    def __init__(self, *, foreign_rules: Iterable[str] = ()) -> None:
        self.foreign_rules = set(foreign_rules)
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
