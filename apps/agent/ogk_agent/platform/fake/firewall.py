"""Count DoH rules and browser policies in memory so tests never touch the firewall.

The fake only models what OGK itself created. Whether restore leaves other rules alone is a
property of the real blocker's name filter, tested in `test_windows_doh_blocker.py`.

Owner: SV-Client · Task: T-081
"""

from collections.abc import Sequence
from ipaddress import ip_address

from ogk_agent.platform.ports import DohEndpoint, DohStatus


class FakeDohBlocker:
    """Remember the endpoints written by this blocker."""

    def __init__(self) -> None:
        self.endpoints: list[DohEndpoint] = []
        self.calls: list[tuple[object, ...]] = []
        self._browser_policies: tuple[str, ...] = ()
        self._applied = False

    def apply(self, endpoints: Sequence[DohEndpoint], *, allow_proxy: bool = False) -> None:
        """Model the browser policies without inspecting the host's registry.

        Owner: SV-Client · Task: T-081
        """
        self.calls.append(("apply", tuple(endpoints)))
        self.endpoints = list(endpoints)
        self._applied = True
        self._browser_policies = (
            *(
                f"{browser}/{name}"
                for browser in ("Chrome", "Edge", "Brave")
                for name in ("DnsOverHttpsMode", "BuiltInDnsClientEnabled")
            ),
            "Firefox/DNSOverHTTPS/Enabled",
            "Firefox/DNSOverHTTPS/Locked",
        )
        if not allow_proxy:
            self._browser_policies += (
                "Chrome/ProxySettings",
                "Edge/ProxySettings",
                "Brave/ProxySettings",
                "Firefox/Proxy/Mode",
                "Firefox/Proxy/Locked",
            )

    def restore(self) -> None:
        self.calls.append(("restore",))
        self.endpoints.clear()
        self._applied = False
        self._browser_policies = ()

    def status(self) -> DohStatus:
        """Report two rules per host and two DoT rules after apply.

        Owner: SV-Client · Task: T-081
        """
        self.calls.append(("status",))
        hosts = {
            endpoint.host.lower()
            for endpoint in self.endpoints
            if any(not ip_address(address).is_loopback for address in endpoint.ips)
        }
        doh_rules = 2 * len(hosts)
        dot_rules = 2 if self._applied else 0
        return DohStatus(doh_rules + dot_rules, self._browser_policies, doh_rules=doh_rules, dot_rules=dot_rules)
