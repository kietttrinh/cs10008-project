"""T-116: the quick Registry read that finds the resolvers without PowerShell.

Owner: SV-Client · Task: T-116
"""

from __future__ import annotations

from collections.abc import Sequence

from ogk_agent.platform.ports import ConnectedDns
from ogk_agent.platform.windows.dns_config import WindowsDnsConfigurator

V4 = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
V6 = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces"


def configurator(values: dict[tuple[str, str], object], names: Sequence[str]) -> WindowsDnsConfigurator:
    def no_powershell(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("the quick read must not start PowerShell")

    return WindowsDnsConfigurator(
        no_powershell,  # type: ignore[arg-type]
        read_registry=lambda path, name: values.get((path, name)),
        list_registry=lambda path: list(names) if path == V4 else [],
    )


def test_f2_3_only_the_adapter_that_holds_a_current_address_counts() -> None:
    """Windows keeps the last DHCP answer of a Wi-Fi network that is no longer connected."""
    values: dict[tuple[str, str], object] = {
        (rf"{V4}\{{aaaa}}", "DhcpIPAddress"): "192.0.2.10",
        (rf"{V4}\{{aaaa}}", "DhcpNameServer"): "192.0.2.53 192.0.2.54",
        (rf"{V4}\{{aaaa}}", "NameServer"): "127.0.0.1",
        (rf"{V6}\{{aaaa}}", "NameServer"): "::1",
        (rf"{V4}\{{bbbb}}", "DhcpIPAddress"): "198.51.100.10",
        (rf"{V4}\{{bbbb}}", "DhcpNameServer"): "198.51.100.53",
        (rf"{V4}\{{cccc}}", "DhcpIPAddress"): "0.0.0.0",
    }
    found = configurator(values, ["{AAAA}", "{bbbb}", "{cccc}"]).connected_dns(["127.0.0.1", "192.0.2.10"])
    assert found == [ConnectedDns("aaaa", static=(), dhcp=("192.0.2.53", "192.0.2.54"))]


def test_f2_3_hand_set_address_and_resolvers_of_both_families_are_read() -> None:
    values: dict[tuple[str, str], object] = {
        (rf"{V4}\{{aaaa}}", "EnableDHCP"): 0,
        (rf"{V4}\{{aaaa}}", "IPAddress"): ["192.0.2.10"],
        (rf"{V4}\{{aaaa}}", "DhcpNameServer"): "198.51.100.53",  # left over from before the fixed address
        (rf"{V4}\{{aaaa}}", "NameServer"): "203.0.113.53,203.0.113.54",
        (rf"{V6}\{{aaaa}}", "NameServer"): "2001:db8::53",
    }
    found = configurator(values, ["{aaaa}"]).connected_dns(["192.0.2.10"])
    assert found == [ConnectedDns("aaaa", static=("203.0.113.53", "203.0.113.54", "2001:db8::53"), dhcp=())]


def test_f2_3_a_left_over_fixed_address_does_not_make_an_adapter_connected() -> None:
    values: dict[tuple[str, str], object] = {
        (rf"{V4}\{{aaaa}}", "EnableDHCP"): 1,
        (rf"{V4}\{{aaaa}}", "IPAddress"): ["192.0.2.10"],
        (rf"{V4}\{{aaaa}}", "DhcpNameServer"): "198.51.100.53",
    }
    assert configurator(values, ["{aaaa}"]).connected_dns(["192.0.2.10"]) == []


def test_f2_3_two_adapters_with_the_same_address_on_record_give_no_answer() -> None:
    """Yesterday's Wi-Fi and today's cable both got 192.0.2.10: only the full read can tell them apart."""
    values: dict[tuple[str, str], object] = {}
    for guid, server in (("aaaa", "192.0.2.53"), ("bbbb", "198.51.100.53")):
        values[(rf"{V4}\{{{guid}}}", "DhcpIPAddress")] = "192.0.2.10"
        values[(rf"{V4}\{{{guid}}}", "DhcpNameServer")] = server
    assert configurator(values, ["{aaaa}", "{bbbb}"]).connected_dns(["192.0.2.10"]) == []
