"""The client's real IP behind Caddy: X-Forwarded-For only from a trusted proxy (04 §5.2).

Owner: SV-Server · Task: T-011, T-050, T-085
"""

from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address

import pytest
from ogk_server.api import client_ip
from ogk_server.api.client_ip import rate_limit_key, real_client_ip
from structlog.testing import capture_logs

CADDY = frozenset({IPv4Address("127.0.0.1"), IPv6Address("::1")})


@pytest.mark.parametrize(
    ("peer", "xff", "expected"),
    [
        ("203.0.113.7", None, "203.0.113.7"),  # direct connection
        ("203.0.113.7", "198.51.100.1", "203.0.113.7"),  # untrusted peer: its header is ignored
        ("127.0.0.1", None, "127.0.0.1"),
        ("127.0.0.1", "203.0.113.7", "203.0.113.7"),  # through Caddy
        ("::1", "2001:db8::7", "2001:db8::7"),
        ("127.0.0.1", "1.2.3.4, 203.0.113.7", "203.0.113.7"),  # client forged the left part; Caddy appended
        ("127.0.0.1", "203.0.113.7, 127.0.0.1", "203.0.113.7"),  # a chain of trusted proxies is skipped
        ("127.0.0.1", "not-an-ip", "127.0.0.1"),  # unreadable: fall back to the peer
        ("127.0.0.1", "", "127.0.0.1"),
        (None, None, "unknown"),
        ("not-an-ip-3", None, "unknown"),  # Uvicorn --proxy-headers passed on garbage from XFF as the peer
        ("testclient", "203.0.113.7", "unknown"),
    ],
)
def test_f4_5_real_client_ip(peer: str | None, xff: str | None, expected: str) -> None:
    assert real_client_ip(peer, xff, CADDY) == expected


def test_f4_5_xff_ignored_from_untrusted_peer() -> None:
    """Spec name: an attacker cannot pick a fresh 'IP' per request to dodge the rate limit."""
    seen = {real_client_ip("203.0.113.7", f"10.0.0.{i}", CADDY) for i in range(20)}
    assert seen == {"203.0.113.7"}


def test_f4_5_result_is_always_a_valid_address_or_unknown() -> None:
    result = real_client_ip("127.0.0.1", "203.0.113.7", CADDY)
    ip_address(result)


@pytest.mark.parametrize(
    ("peer", "xff", "expected"),
    [
        ("::ffff:127.0.0.1", "203.0.113.7", "203.0.113.7"),  # Caddy seen through a dual-stack socket
        ("::ffff:203.0.113.7", None, "203.0.113.7"),  # one client = one key, whatever the socket family
        ("127.0.0.1", "::ffff:203.0.113.7", "203.0.113.7"),
    ],
)
def test_f4_5_ipv4_mapped_addresses_are_plain_ipv4(peer: str, xff: str | None, expected: str) -> None:
    """Uvicorn bound to `::` reports IPv4 peers as ::ffff:a.b.c.d: still the same trusted proxy / client."""
    assert real_client_ip(peer, xff, CADDY) == expected


@pytest.mark.parametrize(
    ("ip", "key"),
    [
        ("203.0.113.7", "203.0.113.7"),  # IPv4: one address, one bucket
        ("2001:db8:1:2::7", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),  # same /64: same bucket
        ("2001:db8:1:3::7", "2001:db8:1:3::/64"),
        ("::1", "::/64"),
        ("unknown", "unknown"),
    ],
)
def test_ipv6_clients_are_rate_limited_per_64(ip: str, key: str) -> None:
    """A home or phone gets a whole /64 and may pick any address in it (spec T-050 §2)."""
    assert rate_limit_key(ip) == key


def test_f5_forwarded_for_from_untrusted_peer_warns_once_without_the_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Spec T-085 §3.8: a proxy missing from OGK_TRUSTED_PROXIES puts every client in one bucket."""
    monkeypatch.setattr(client_ip, "_warned_untrusted", False)
    with capture_logs() as logs:
        real_client_ip("127.0.0.1", "203.0.113.7", CADDY)  # trusted: no warning
        real_client_ip("203.0.113.9", None, CADDY)  # no header: no warning
        for i in range(3):
            real_client_ip("203.0.113.9", f"198.51.100.{i}", CADDY)
    assert [e["event"] for e in logs] == ["forwarded_for_untrusted_peer"]
    assert logs[0]["log_level"] == "warning"
    assert "203.0.113" not in repr(logs)
    assert "198.51.100" not in repr(logs)


def test_no_warning_when_uvicorn_already_resolved_the_peer(monkeypatch: pytest.MonkeyPatch) -> None:
    """T-085 review #145: with ``--proxy-headers`` the peer is the client, which is also the header's last hop."""
    monkeypatch.setattr(client_ip, "_warned_untrusted", False)
    with capture_logs() as logs:
        assert real_client_ip("203.0.113.7", "203.0.113.7", CADDY) == "203.0.113.7"
        assert real_client_ip("203.0.113.7", "10.9.9.9, 203.0.113.7", CADDY) == "203.0.113.7"
    assert logs == []


def test_untrusted_peer_warning_compares_with_the_rightmost_untrusted_hop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review #145 round 2, nit: Uvicorn copies the right-most untrusted hop into the peer, so only that
    hop means "already resolved"; a peer found further left in the header is still a missing proxy."""
    monkeypatch.setattr(client_ip, "_warned_untrusted", False)
    with capture_logs() as logs:
        assert real_client_ip("203.0.113.7", "203.0.113.7, 127.0.0.1", CADDY) == "203.0.113.7"  # trusted hop skipped
    assert logs == []
    with capture_logs() as logs:
        assert real_client_ip("203.0.113.7", "203.0.113.7, 198.51.100.4", CADDY) == "203.0.113.7"
    assert [e["event"] for e in logs] == ["forwarded_for_untrusted_peer"]
