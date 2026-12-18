"""Subtract one DNS resolver from the firewall's inclusive address ranges.

Owner: SV-Client · Task: T-082
"""

from collections.abc import Iterable
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Literal

type Address = IPv4Address | IPv6Address
type AddressRange = tuple[Address, Address]
type ExemptionRefusal = Literal[
    "invalid_literal",
    "ipv4_mapped",
    "link_local",
    "scoped",
    "unspecified",
    "multicast",
    "broadcast",
    "loopback",
    "not_unicast",
]


def exclude_address(ranges: Iterable[AddressRange], address: Address) -> list[AddressRange]:
    """Keep each inclusive range, splitting around the excluded address when it contains it."""
    result: list[AddressRange] = []
    excluded = int(address)
    for first, last in ranges:
        if first.version != address.version or not int(first) <= excluded <= int(last):
            result.append((first, last))
            continue
        # An endpoint equal to the excluded address leaves no piece on that side.
        if int(first) < excluded:
            result.append((first, address - 1))
        if excluded < int(last):
            result.append((address + 1, last))
    return result


def validate_exempt_address(text: str) -> Address | ExemptionRefusal:
    """Return a usable unicast literal or a fixed code safe to print."""
    try:
        address = ip_address(text)
    except ValueError:
        return "invalid_literal"
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return "ipv4_mapped"
    if address.is_link_local:
        return "link_local"
    if isinstance(address, IPv6Address) and address.scope_id is not None:
        return "scoped"
    if address.is_unspecified:
        return "unspecified"
    if address.is_multicast:
        return "multicast"
    if isinstance(address, IPv4Address) and int(address) == 2**32 - 1:
        return "broadcast"
    if address.is_loopback:
        return "loopback"
    # The library's private category includes documentation ranges and some reserved space.
    if address.is_reserved or not (address.is_global or address.is_private):
        return "not_unicast"
    if isinstance(address, IPv4Address) and int(address) < 2**24:
        return "not_unicast"  # The rest of 0/8 also denotes hosts on this network.
    if isinstance(address, IPv6Address) and address.is_site_local:
        return "not_unicast"
    return address
