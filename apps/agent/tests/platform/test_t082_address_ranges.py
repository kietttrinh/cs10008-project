"""Check that the firewall removes only the chosen resolver from its block ranges.

Owner: SV-Client · Task: T-082
"""

from ipaddress import IPv4Address, IPv6Address, ip_address

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_agent.platform.windows.address_ranges import exclude_address, validate_exempt_address
from ogk_agent.platform.windows.firewall import _NON_LOOPBACK_RANGES


@pytest.mark.parametrize(
    ("offset", "remaining"),
    [(0, [(1, 3)]), (1, [(0, 0), (2, 3)]), (3, [(0, 2)]), (4, [(0, 3)])],
)
@pytest.mark.parametrize("base", ["192.0.2.0", "2001:db8::"])
def test_t082_inclusive_boundaries(base: str, offset: int, remaining: list[tuple[int, int]]) -> None:
    start = ip_address(base)
    assert exclude_address([(start, start + 3)], start + offset) == [
        (start + first, start + last) for first, last in remaining
    ]
    assert exclude_address([(start, start)], start) == []


@given(
    st.sampled_from(["198.51.100.0", "2001:db8::"]),
    st.lists(st.tuples(st.integers(0, 31), st.integers(0, 31)), max_size=8),
    st.integers(0, 31),
)
def test_t082_subtraction_preserves_every_other_address(
    base: str,
    offsets: list[tuple[int, int]],
    removed: int,
) -> None:
    start = ip_address(base)
    ranges = [(start + min(a, b), start + max(a, b)) for a, b in offsets]
    result = exclude_address(ranges, start + removed)
    before = {value for first, last in ranges for value in range(int(first), int(last) + 1)}
    after = {value for first, last in result for value in range(int(first), int(last) + 1)}
    assert after == before - {int(start) + removed}
    assert all(first.version == last.version == start.version and first <= last for first, last in result)


@pytest.mark.parametrize("literal", ["10.0.0.1", "fd00::1", "192.0.2.1", "2001:db8::1"])
def test_t082_accepts_unicast_literals(literal: str) -> None:
    assert validate_exempt_address(literal) == ip_address(literal)


@pytest.mark.parametrize(
    ("literal", "reason"),
    [
        ("name.test", "invalid_literal"),
        ("::ffff:192.0.2.1", "ipv4_mapped"),
        (str(IPv6Address(0xFE80 << 112 | 1)), "link_local"),
        (f"{IPv6Address(0xFE80 << 112 | 1)}%3", "link_local"),
        (str(IPv4Address(0)), "unspecified"),
        (str(IPv6Address(0)), "unspecified"),
        (str(IPv4Address(224 << 24 | 1)), "multicast"),
        (str(IPv6Address(0xFF02 << 112 | 1)), "multicast"),
        (str(IPv4Address(2**32 - 1)), "broadcast"),
        (str(IPv4Address(127 << 24 | 1)), "loopback"),
        (str(IPv6Address(1)), "loopback"),
        ("fd00::1%3", "scoped"),
        (str(IPv4Address(100 << 24 | 64 << 16 | 1)), "not_unicast"),
        (str(IPv4Address(240 << 24 | 1)), "not_unicast"),
        ("169.254.0.1", "link_local"),
        ("0.0.0.1", "not_unicast"),  # the rest of 0.0.0.0/8 also means "this network"
        ("0.255.255.255", "not_unicast"),
        ("fec0::1", "not_unicast"),  # deprecated site-local space
    ],
)
def test_t082_refuses_non_exemptable_targets(literal: str, reason: str) -> None:
    assert validate_exempt_address(literal) == reason


@pytest.mark.parametrize(
    ("first", "last"),
    [
        ("0.0.0.0", "0.0.0.3"),
        ("255.255.255.252", "255.255.255.255"),
        ("::", "::3"),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ],
)
def test_t082_ends_of_the_address_space_do_not_overflow(first: str, last: str) -> None:
    low, high = ip_address(first), ip_address(last)
    # Removing the very first or last address must not compute `low - 1` or `high + 1`.
    assert exclude_address([(low, high)], low) == [(low + 1, high)]
    assert exclude_address([(low, high)], high) == [(low, high - 1)]
    assert exclude_address([(low, low)], low) == []


@pytest.mark.parametrize("loopback", ["127.0.0.1", "127.255.255.255", "::1"])
def test_t082_loopback_is_already_outside_the_block_so_nothing_changes(loopback: str) -> None:
    ranges = [(ip_address(first), ip_address(last)) for first, last in _NON_LOOPBACK_RANGES]
    assert exclude_address(ranges, ip_address(loopback)) == ranges


def test_t082_an_address_never_splits_a_range_of_the_other_ip_version() -> None:
    # The integer 5 lies inside both ranges, so only the version check keeps IPv4 intact.
    v4, v6 = (ip_address("0.0.0.0"), ip_address("0.0.0.10")), (ip_address("::"), ip_address("::a"))
    assert exclude_address([v4, v6], ip_address("::5")) == [
        v4,
        (ip_address("::"), ip_address("::4")),
        (ip_address("::6"), ip_address("::a")),
    ]
    assert exclude_address([v4, v6], ip_address("0.0.0.5")) == [
        (ip_address("0.0.0.0"), ip_address("0.0.0.4")),
        (ip_address("0.0.0.6"), ip_address("0.0.0.10")),
        v6,
    ]
