"""Count DoH rules and browser policies in memory so tests never touch the firewall.

The fake only models what OGK itself created. Whether restore leaves other rules alone is a
property of the real blocker's name filter, tested in `test_windows_doh_blocker.py`.

Owner: SV-Client · Tasks: T-081, T-060
"""

from collections.abc import Sequence
from ipaddress import ip_address

from ogk_agent.platform.ports import DohEndpoint, DohStatus, DotRuleStatus
from ogk_agent.platform.windows.address_ranges import validate_exempt_address


class FakeDohBlocker:
    """Remember the endpoints written by this blocker."""

    def __init__(self, *, program_count: int = 0) -> None:
        # How many listed programs the real blocker would find; each gets its own TCP 853 rule in strict mode.
        self._program_count = program_count
        self.endpoints: list[DohEndpoint] = []
        self.dot_server: str | None = None
        self.calls: list[tuple[object, ...]] = []
        self._browser_policies: tuple[str, ...] = ()
        self._applied = False
        self._scripted_changed: tuple[str, ...] = ()
        self._unrestored: tuple[str, ...] = ()

    @property
    def unrestored_policies(self) -> tuple[str, ...]:
        """Names the latest `restore()` left alone (scripted with `script_changed_policies`)."""
        return self._unrestored

    def script_changed_policies(self, *names: str) -> None:
        """Pretend an administrator changed these policy values after apply, so restore must leave them."""
        self._scripted_changed = names

    def apply(
        self, endpoints: Sequence[DohEndpoint], *, allow_proxy: bool = False, dot_server: str | None = None
    ) -> None:
        """Model the browser policies without inspecting the host's registry.

        Owner: SV-Client · Task: T-081
        """
        self.calls.append(("apply", tuple(endpoints)))
        self.endpoints = list(endpoints)
        target = validate_exempt_address(dot_server) if dot_server is not None else None
        self.dot_server = str(target) if target is not None and not isinstance(target, str) else None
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

    def restore(self, *, clear_backup: bool = True) -> None:
        self.calls.append(("restore",))
        self.endpoints.clear()
        self.dot_server = None
        self._applied = False
        self._browser_policies = ()
        self._unrestored, self._scripted_changed = self._scripted_changed, ()

    def status(self) -> DohStatus:
        """Report two rules per host, two DoT rules and, with an exemption, one more per listed program.

        Owner: SV-Client · Tasks: T-081, T-082
        """
        self.calls.append(("status",))
        hosts = {
            endpoint.host.lower()
            for endpoint in self.endpoints
            if any(not ip_address(address).is_loopback for address in endpoint.ips)
        }
        doh_rules = 2 * len(hosts)
        dot_rules = 0
        if self._applied:
            dot_rules = 2 + (self._program_count if self.dot_server is not None else 0)
        return DohStatus(doh_rules + dot_rules, self._browser_policies, doh_rules=doh_rules, dot_rules=dot_rules)

    def dot_exemption_status(self, address: str | None) -> DotRuleStatus:
        """Compare the wanted resolver (`None`: no exemption) with the last applied fake rule.

        Owner: SV-Client · Task: T-082
        """
        self.calls.append(("dot_exemption_status",))
        wanted = None if address is None else validate_exempt_address(address)
        if isinstance(wanted, str):
            return "mismatch"  # an ineligible address can never be what apply installed
        if not self._applied:
            return "missing"
        return "ok" if self.dot_server == (None if wanted is None else str(wanted)) else "mismatch"
