"""The client's real IP behind the reverse proxy (04 §5.2), for rate limiting and the audit log.

``X-Forwarded-For`` is read **only** when the TCP peer is a trusted proxy (Caddy on the same host),
and from the **right**: each proxy appends the address it saw, so the left part is whatever the
client chose to send. Walking right to left and skipping trusted proxies gives the first address
no client can forge. Anything unreadable falls back to the peer itself.

Rate limits key IPv6 clients by their ``/64`` (``rate_limit_key``): one home or phone usually gets
a whole ``/64`` and can pick any address in it, so a per-address key would give it 2^64 buckets.
The audit log keeps the exact address.

A request whose ``X-Forwarded-For`` comes from a peer that is not trusted logs one WARNING
``forwarded_for_untrusted_peer`` per process (no address): behind a proxy missing from
``OGK_TRUSTED_PROXIES`` every client shares the proxy's bucket (spec T-085 §3.8). Not when the peer
is the header's right-most untrusted hop: Uvicorn's ``--proxy-headers`` has then already put the
client's address in the peer, which is the correct deployment (review #145).

Owner: SV-Server · Task: T-011, T-050, T-085
"""

from __future__ import annotations

from collections.abc import Collection
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address

import structlog
from fastapi import Request

IPAddress = IPv4Address | IPv6Address
log = structlog.get_logger(__name__)
_warned_untrusted = False


def _parse(text: str) -> IPAddress | None:
    """An address, with IPv4-mapped IPv6 (``::ffff:a.b.c.d``, a dual-stack socket) as plain IPv4."""
    try:
        address = ip_address(text.strip())
    except ValueError:
        return None
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def real_client_ip(peer: str | None, x_forwarded_for: str | None, trusted_proxies: Collection[IPAddress]) -> str:
    """The address to rate-limit and audit; ``"unknown"`` if there is no usable peer address.

    A peer that is not an address happens behind Uvicorn's ``--proxy-headers`` (on by default):
    it copies the right-most untrusted ``X-Forwarded-For`` entry, even garbage, into the peer.
    Returning it would let a client pick a fresh rate-limit key per request; ``"unknown"`` is one
    shared bucket instead.
    """
    peer_ip = _parse(peer) if peer is not None else None
    if peer_ip is None:
        return "unknown"
    if not x_forwarded_for:
        return str(peer_ip)
    if peer_ip not in trusted_proxies:
        if peer_ip != _rightmost_untrusted(x_forwarded_for, trusted_proxies):
            _warn_untrusted_once()  # a proxy that OGK_TRUSTED_PROXIES does not list
        return str(peer_ip)
    for hop in reversed(x_forwarded_for.split(",")):
        address = _parse(hop)
        if address is None:
            return str(peer_ip)  # garbled header: trust nothing in it
        if address not in trusted_proxies:
            return str(address)
    return str(peer_ip)


def _rightmost_untrusted(x_forwarded_for: str, trusted_proxies: Collection[IPAddress]) -> IPAddress | None:
    """The hop Uvicorn's ``--proxy-headers`` puts in the peer: the right-most one that is not trusted
    (``None`` when that hop is not an address: Uvicorn copied garbage, already refused above)."""
    for hop in reversed(x_forwarded_for.split(",")):
        address = _parse(hop)
        if address is None or address not in trusted_proxies:
            return address
    return None


def _warn_untrusted_once() -> None:
    global _warned_untrusted
    if not _warned_untrusted:
        _warned_untrusted = True
        log.warning("forwarded_for_untrusted_peer")


def rate_limit_key(ip: str) -> str:
    """The rate-limit bucket of an address from ``real_client_ip``: IPv6 → its ``/64``, else unchanged."""
    address = _parse(ip)
    if isinstance(address, IPv6Address):
        return str(IPv6Network((address, 64), strict=False))
    return ip


async def client_ip(request: Request) -> str:
    """FastAPI dependency using ``app.state.trusted_proxies`` (``Settings.trusted_proxies``)."""
    peer = request.client.host if request.client else None
    return real_client_ip(peer, request.headers.get("x-forwarded-for"), request.app.state.trusted_proxies)
