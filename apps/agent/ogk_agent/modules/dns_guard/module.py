"""DnsGuard as an agent Module: start / stop / health plus hot rule swaps (F2.3).

The DNS filtering logic lives in `pipeline.py`. This file only wraps it so the future
Supervisor can start it, stop it, ask "are you really serving?" and hand it new rules
without a restart. While the guard is down the PC has no DNS at all (system DNS points
at loopback): that is the intended fail-closed behaviour, never a silent fallback.

Owner: SV-Client · Task: T-005
"""

from __future__ import annotations

import contextlib
import errno
import ipaddress
from collections.abc import Callable, Sequence

from ogk_core.domain.domain_matcher import SuffixTrie

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.dns_guard.pipeline import (
    AlwaysAllowFilter,
    CacheFilter,
    DnsFilter,
    DnsServer,
    DohCanaryFilter,
    Next,
    Pipeline,
    PolicyFilter,
    SafeSearchFilter,
    ValidateFilter,
    Verdict,
)
from ogk_agent.service.event_bus import EventBus

# "IPv6 is not present on this PC" errnos. Anything else (above all EADDRINUSE) is a
# real failure: another process on [::1]:53 would answer the child's IPv6 queries.
_IPV6_ABSENT = (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL)


def _ignore_block(name: str, verdict: Verdict) -> None:
    """Default block callback: do nothing."""


def _check_loopback(listen: Sequence[tuple[str, int]]) -> None:
    """Refuse any address that is not a loopback IP literal.

    A DNS filter listening on a LAN address would become an open resolver that other
    machines could use (and abuse for amplification attacks).
    """
    for host, _port in listen:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:  # not an IP literal, for example a host name
            is_loopback = False
        if not is_loopback:
            raise ValueError(f"DnsGuard only binds loopback IP addresses, got {host!r}")


def _is_ipv6(host: str) -> bool:
    return ipaddress.ip_address(host).version == 6


class DnsGuard(Module):
    """Web-filtering DNS proxy on loopback, started and watched like every other Module.

    Owner: SV-Client · Task: T-005
    """

    name = "dns_guard"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        upstream: Next,
        rules: SuffixTrie | None = None,
        on_block: Callable[[str, Verdict], None] = _ignore_block,
        allowlist: Sequence[str] = (),
        extra_filters: Sequence[DnsFilter] = (),
        listen: Sequence[tuple[str, int]] = (("127.0.0.1", 53), ("::1", 53)),
    ) -> None:
        super().__init__(bus, ctx)
        _check_loopback(listen)
        self._listen = tuple(listen)
        self._policy = PolicyFilter(rules or SuffixTrie(), on_block)
        self._cache = CacheFilter()
        # Order matters: validate first (garbage never reaches other filters), then the
        # NT6 allowlist (sets verdict.reason == "nt6" so later filters leave the name
        # alone), and only then anything a caller adds.
        self._pipeline = Pipeline(
            [
                ValidateFilter(),
                AlwaysAllowFilter(allowlist),
                *extra_filters,
                DohCanaryFilter(),
                SafeSearchFilter(upstream),
                self._policy,
                self._cache,
            ],
            terminal=upstream,
        )
        self._servers: list[DnsServer] = []
        self._starting = False
        self._ipv6_unavailable = False

    async def start(self) -> None:
        """Open every listener; if any required one fails, close what was opened and raise."""
        if self._starting or self._servers:
            raise RuntimeError("DnsGuard is already started")
        self._starting = True
        self._ipv6_unavailable = False
        started: list[DnsServer] = []
        try:
            for host, port in self._listen:
                srv = DnsServer(self._pipeline, host, port)
                try:
                    await srv.start()
                except OSError as exc:
                    if not (_is_ipv6(host) and exc.errno in _IPV6_ABSENT):
                        raise
                    self._ipv6_unavailable = True  # no IPv6 stack: nothing to leak through
                    continue
                started.append(srv)
            self._servers = started
        except BaseException:  # BaseException on purpose: a cancelled start must clean up too
            for srv in started:
                with contextlib.suppress(Exception):  # keep the ORIGINAL error visible
                    await srv.aclose()
            raise
        finally:
            self._starting = False

    async def stop(self) -> None:
        """Close every listener and wait until its sockets and tasks are gone. Safe to repeat."""
        servers, self._servers = self._servers, []
        self._ipv6_unavailable = False
        first_error: Exception | None = None
        for i, srv in enumerate(servers):
            try:
                await srv.aclose()
            except Exception as exc:  # keep closing the others, report the first problem after
                first_error = first_error or exc
            except BaseException:  # cancelled: still release the rest without waiting
                for rest in servers[i + 1 :]:
                    rest.close()
                raise
        if first_error is not None:
            raise first_error

    async def health(self) -> HealthReport:
        """Report from the real sockets, not from a flag, so a dead listener is noticed."""
        if not self._servers:
            return HealthReport(False, "not_serving", "not_started")
        for srv in self._servers:
            family = "6" if _is_ipv6(srv.host) else "4"
            udp_ok, tcp_ok = srv.status()
            if not udp_ok:
                return HealthReport(False, "not_serving", f"udp{family}")  # protocol only, never an address
            if not tcp_ok:
                return HealthReport(False, "not_serving", f"tcp{family}")
        return HealthReport(True, "ok", "ipv6_unavailable" if self._ipv6_unavailable else "")

    def endpoints(self) -> list[tuple[str, int]]:
        """(host, real bound port) of every started listener. Tests use it with port 0."""
        return [(srv.host, srv.port) for srv in self._servers]

    def apply_rules(self, rules: SuffixTrie) -> None:
        """Swap in a new rule trie without a restart or a dropped query.

        The swap is ONE reference assignment: on the event loop it cannot be seen half
        done, and PolicyFilter reads `self.rules` once per query, so each query is judged
        by a whole old trie or a whole new one, never a mix. (Never edit the old trie in
        place: a reader could see it half changed.) The answer cache is cleared too, so a
        cached answer from the old rules cannot outlive them (docs/en/05 section 4.5).
        Flushing the Windows resolver cache is a platform call and belongs to T-031.
        """
        self._policy.rules = rules
        self._cache.c.clear()
