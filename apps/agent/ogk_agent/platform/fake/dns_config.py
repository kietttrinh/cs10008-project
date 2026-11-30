"""Keep adapter DNS settings in memory so tests never change the host.

Owner: SV-Client · Task: T-031
"""

from collections.abc import Sequence
from dataclasses import replace
from typing import Literal

from ogk_agent.platform.ports import AdapterDns


class FakeDnsConfigurator:
    """Keep the original DHCP lease separate from the active server list."""

    def __init__(
        self,
        adapters: Sequence[AdapterDns] = (),
        *,
        upstreams: Sequence[str] = (),
        gateways: Sequence[str] = (),
    ) -> None:
        self.upstreams = list(upstreams)
        self.gateways = list(gateways)
        self.calls: list[tuple[object, ...]] = []
        self._adapters: dict[tuple[int, str], AdapterDns] = {}
        self._leases: dict[tuple[int, str], tuple[str, ...]] = {}
        for adapter in adapters:
            self.add_adapter(adapter)

    def add_adapter(self, adapter: AdapterDns) -> None:
        """Script an adapter arriving after startup, with its own DNS settings."""
        key = (adapter.index, adapter.family)
        self._adapters[key] = adapter
        self._leases[key] = adapter.servers if adapter.dhcp else ()

    def adapters(self) -> list[AdapterDns]:
        self.calls.append(("adapters",))
        return list(self._adapters.values())

    def set_servers(self, index: int, family: Literal["ipv4", "ipv6"], servers: tuple[str, ...]) -> None:
        self.calls.append(("set_servers", index, family, servers))
        key = (index, family)
        self._adapters[key] = replace(self._adapters[key], dhcp=False, servers=servers)

    def reset_to_dhcp(self, index: int, family: Literal["ipv4", "ipv6"]) -> None:
        self.calls.append(("reset_to_dhcp", index, family))
        key = (index, family)
        self._adapters[key] = replace(self._adapters[key], dhcp=True, servers=self._leases[key])

    def dhcp_upstreams(self) -> list[str]:
        self.calls.append(("dhcp_upstreams",))
        return self.upstreams.copy()

    def default_gateways(self) -> list[str]:
        self.calls.append(("default_gateways",))
        return self.gateways.copy()

    def flush(self) -> None:
        self.calls.append(("flush",))
