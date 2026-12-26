"""DnsGuard as an agent Module: start / stop / health plus hot rule swaps (F2.3).

The DNS filtering logic lives in `pipeline.py`. This file only wraps it so the future
Supervisor can start it, stop it, ask "are you really serving?" and hand it new rules
without a restart. While the guard is down the PC has no DNS at all (system DNS points
at loopback): that is the intended fail-closed behaviour, never a silent fallback.

On a shared PC (T-084) the rules follow the child at the console; with no child the guard
only forwards. A query that started under the previous child is answered SERVFAIL, so the
client asks again under the new rules.

Owner: SV-Client · Task: T-005, T-084
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import ipaddress
from collections.abc import Callable, Sequence

import structlog
from dnslib import RCODE, DNSRecord
from ogk_core.domain.domain_matcher import SuffixTrie
from ogk_core.domain.policy import Policy

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.dns_guard.dot_policy import DotPolicyUpstream, FailClosedUpstream
from ogk_agent.modules.dns_guard.pipeline import (
    AlwaysAllowFilter,
    CacheFilter,
    Ctx,
    DnsFilter,
    DnsServer,
    DohCanaryFilter,
    DohHostFilter,
    Next,
    Pipeline,
    PolicyFilter,
    QueryAdmit,
    QueryObserver,
    SafeSearchFilter,
    ValidateFilter,
    Verdict,
)
from ogk_agent.modules.profile_scope import ProfileScope
from ogk_agent.service.bus_messages import ActiveProfileChanged, BudgetsChanged, PolicyActivated
from ogk_agent.service.event_bus import EventBus

log = structlog.get_logger()

# "IPv6 is not present on this PC" errnos. Anything else (above all EADDRINUSE) is a
# real failure: another process on [::1]:53 would answer the child's IPv6 queries.
_IPV6_ABSENT = (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL)
_FLUSH_RETRY_SEC = (1.0, 2.0, 4.0, 8.0, 30.0)  # the last one repeats until the flush works


def _ignore_block(name: str, verdict: Verdict) -> None:
    """Default block callback: do nothing."""


def _check_loopback(listen: Sequence[tuple[str, int]]) -> None:
    """Refuse any address that is not a loopback IP literal, and require an IPv4 one.

    A DNS filter listening on a LAN address would become an open resolver that other
    machines could use (and abuse for amplification attacks). IPv4 loopback is required
    because it is the address the system DNS setting points at: a guard without it
    would "start" but serve nobody. IPv6 is optional (some PCs have none).
    """
    has_ipv4 = False
    for host, _port in listen:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:  # not an IP literal, for example a host name
            raise ValueError(f"DnsGuard only binds loopback IP addresses, got {host!r}") from None
        if not address.is_loopback:
            raise ValueError(f"DnsGuard only binds loopback IP addresses, got {host!r}")
        has_ipv4 = has_ipv4 or address.version == 4
    if not has_ipv4:
        raise ValueError("DnsGuard needs at least one IPv4 loopback address in `listen`")


def _is_ipv6(host: str) -> bool:
    return ipaddress.ip_address(host).version == 6


class _SkipForNt6(DnsFilter):
    """Wraps an extra filter so it never sees an NT6 name.

    The NT6 allowlist (the OGK server, always reachable) must win over everything. An
    extra filter could block such a name or overwrite `ctx.verdict` and erase the "nt6"
    mark, so for those names the wrapper passes the query straight on.

    Owner: SV-Client · Task: T-005
    """

    def __init__(self, inner: DnsFilter) -> None:
        self._inner = inner

    async def handle(self, ctx: Ctx, nxt: Next) -> DNSRecord:
        if ctx.verdict.reason == "nt6":
            return await nxt(ctx)
        return await self._inner.handle(ctx, nxt)


class _SwitchablePipeline(Pipeline):
    """Choose the forwarding path once per query so a gate change cannot reorder filters."""

    def __init__(self, common: list[DnsFilter], enforcement: list[DnsFilter], upstream: Next) -> None:
        super().__init__([*common, *enforcement], terminal=upstream)
        self.enforcing = True
        self.profile_epoch = 0  # grows when another child (or none) reaches the console
        self._forwarder_filters = common

    async def resolve(self, req: DNSRecord, *admission: object) -> tuple[DNSRecord, Ctx | None]:
        """Discard a reply that was started under another child's rules.

        The NT6 names are the same for everyone, so their replies are always delivered.
        """
        epoch = self.profile_epoch
        reply, ctx = await super().resolve(req, *admission)
        if epoch == self.profile_epoch or (ctx is not None and ctx.verdict.reason == "nt6"):
            return reply, ctx
        failed = req.reply()
        failed.header.rcode = RCODE.SERVFAIL
        return failed, None

    def _active_filters(self) -> list[DnsFilter]:
        return self.filters if self.enforcing else self._forwarder_filters


def _enforcement_filters(
    upstream: Next,
    policy: PolicyFilter,
    cache: CacheFilter,
    extra_filters: Sequence[DnsFilter],
    doh_hosts: Sequence[str],
    on_block: Callable[[str, Verdict], None],
) -> list[DnsFilter]:
    """The filters that run only while the NT1 gate is open, in the order they run.

    They follow ValidateFilter (garbage never reaches other filters) and the NT6 allowlist
    (sets verdict.reason == "nt6"; later filters leave the name alone). Caller extras come
    first (wrapped, so they cannot touch NT6 names), then the DoH canary and the DoH host
    names, both before the policy so that a parent "allow" rule cannot re-open them. The
    policy comes BEFORE SafeSearch: a name the parent blocked must be answered with the
    block, not with a SafeSearch CNAME (otherwise "www.site" would escape a block on
    "site"). The cache is last, so only final answers are stored.

    Owner: SV-Client · Task: T-005, T-052
    """
    return [
        *(_SkipForNt6(extra) for extra in extra_filters),
        DohCanaryFilter(),
        DohHostFilter(doh_hosts, on_block),
        policy,
        SafeSearchFilter(upstream),
        cache,
    ]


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
        exact_hosts: Sequence[str] = (),  # NT6 for exactly these names, not for their sub-domains (the OGK server)
        extra_filters: Sequence[DnsFilter] = (),
        doh_hosts: Sequence[str] = (),
        listen: Sequence[tuple[str, int]] = (("127.0.0.1", 53), ("::1", 53)),
        flush_resolver: Callable[[], None] | None = None,
        flush_retry_delays: Sequence[float] = _FLUSH_RETRY_SEC,
    ) -> None:
        super().__init__(bus, ctx)
        _check_loopback(listen)
        self._listen = tuple(listen)
        self._upstream = upstream  # kept so stop() can close it and health() can look at its DoT state
        self._rules = rules or SuffixTrie()
        self._policy = PolicyFilter(self._rules, on_block)
        self._cache = CacheFilter()
        # Order matters: see _enforcement_filters. The first list also runs in forwarder mode.
        self._pipeline = _SwitchablePipeline(
            [ValidateFilter(), AlwaysAllowFilter(allowlist, exact_hosts)],
            _enforcement_filters(upstream, self._policy, self._cache, extra_filters, doh_hosts, on_block),
            upstream,
        )
        self._servers: list[DnsServer] = []
        # start() and stop() take turns: one can never run in the middle of the other.
        self._lock = asyncio.Lock()
        self._ipv6_unavailable = False
        self._current_policy: Policy | None = None
        self._applied_version = -1
        self._exhausted: frozenset[str] = frozenset()
        self._scope = ProfileScope()
        self._wanted = True  # what the NT1 gate asked for
        self._passthrough = False  # no child at the console
        self._flush_resolver = flush_resolver
        self._flush_delays = tuple(flush_retry_delays)
        self._flush_task: asyncio.Task[None] | None = None
        self._flush_again = False
        bus.subscribe(ActiveProfileChanged, self._on_profile)
        # The engine can publish the cached policy before the DNS listeners start.
        bus.subscribe(PolicyActivated, self._on_policy_activated)
        bus.subscribe(BudgetsChanged, self._on_budgets_changed)

    @property
    def attribution(self) -> tuple[str | None, str | None]:
        """`(child_id, policy_id)` of the rules in force, for the block notice (T-084)."""
        policy = self._current_policy
        return (None, None) if policy is None else (policy.child_id, policy.policy_id)

    async def _on_profile(self, event: ActiveProfileChanged) -> None:
        """Drop everything of the previous child before the next policy arrives."""
        if not self._scope.switch(event):
            return
        self._pipeline.profile_epoch += 1
        self._current_policy, self._applied_version = None, -1
        self._exhausted = frozenset()
        self._passthrough = event.child_id is None
        self.apply_rules(SuffixTrie())  # also clears the answer cache
        self._update_enforcing()
        self._request_flush()

    async def _on_policy_activated(self, event: PolicyActivated) -> None:
        if not self._scope.accepts(event.policy.child_id):
            return
        self._scope.learn(event.policy.child_id)
        # A slow subscriber can delay an older activation until after a newer one.
        if event.policy.version >= self._applied_version:
            first = self._current_policy is None and self._scope.epoch > 0
            self._apply_policy(event.policy)
            if first:
                self._request_flush()  # Windows may have cached an unfiltered answer in between

    async def _on_budgets_changed(self, event: BudgetsChanged) -> None:
        if not self._scope.accepts(event.child_id):
            return
        # Remember this even if the policy has not arrived yet.
        self._exhausted = event.exhausted
        if self._current_policy is not None:
            self._apply_policy(self._current_policy)

    def _apply_policy(self, policy: Policy) -> None:
        """Build a complete trie before swapping it in so a failed rebuild keeps DNS working."""
        try:
            self.apply_rules(policy.domain_trie(self._exhausted))
        except Exception:
            log.error("dns_policy_update_failed")
        else:
            self._current_policy = policy
            self._applied_version = policy.version

    def _request_flush(self) -> None:
        """Ask for a resolver-cache flush without waiting; requests made meanwhile are merged."""
        if self._flush_resolver is None:
            return
        self._flush_again = True
        if self._flush_task is None or self._flush_task.done():
            self._flush_task = asyncio.create_task(self._flush_until_done(), name="ogk-dns-flush")

    async def _flush_until_done(self) -> None:
        assert self._flush_resolver is not None
        failures = 0
        while self._flush_again:
            self._flush_again = False
            try:
                await asyncio.to_thread(self._flush_resolver)
            except Exception:
                log.warning("dns_resolver_flush_failed")
                await asyncio.sleep(self._flush_delays[min(failures, len(self._flush_delays) - 1)])
                failures += 1
                self._flush_again = True

    async def _cancel_flush(self) -> None:
        task, self._flush_task = self._flush_task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def start(self) -> None:
        """Open every listener; if any required one fails, close what was opened and raise."""
        async with self._lock:
            if self._servers:
                raise RuntimeError("DnsGuard is already started")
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
                if not started:  # cannot happen (IPv4 is required), but never "start" with nothing open
                    raise RuntimeError("DnsGuard started no listener")
                self._servers = started
            except BaseException:  # BaseException on purpose: a cancelled start must clean up too
                for srv in started:
                    with contextlib.suppress(Exception):  # keep the ORIGINAL error visible
                        await srv.aclose()
                raise

    async def stop(self) -> None:
        """Close every listener and wait until its sockets and tasks are gone. Safe to repeat.

        All servers are closed at the same time, so one slow or failing close cannot delay
        the others. The list is emptied only after they are closed, so a start() that
        waited for this stop() never finds a half-closed guard.
        """
        await self._cancel_flush()
        async with self._lock:
            servers = list(self._servers)
            self._ipv6_unavailable = False
            try:
                results = await asyncio.gather(*(srv.aclose() for srv in servers), return_exceptions=True)
            except asyncio.CancelledError:
                # Cancelled before some closers even ran: release those sockets synchronously.
                for srv in servers:
                    srv.close()
                self._servers = []
                self._abort_upstream()  # the same for the upstream's DoT sockets: no await is possible here
                raise
            self._servers = []
            first_error = next((result for result in results if isinstance(result, Exception)), None)
            try:
                await self._close_upstream()  # after the listeners: no query can reach the upstream any more
            except Exception as exc:
                first_error = first_error or exc  # never hide the first problem behind a later one
            if first_error is not None:
                raise first_error  # reported after everything was closed

    async def _close_upstream(self) -> None:
        """Close the DoT connections if the upstream has any. `UdpUpstream` has none and is left alone."""
        closer = getattr(self._upstream, "aclose", None)
        if closer is not None:
            await closer()

    def _abort_upstream(self) -> None:
        """Synchronously drop the upstream's connections if it can (a plain UDP upstream has none to drop)."""
        aborter = getattr(self._upstream, "abort_all", None)
        if aborter is not None:
            with contextlib.suppress(Exception):  # the cancellation being handled must stay the visible error
                aborter()

    async def health(self) -> HealthReport:
        """Report from the real sockets, not from a flag, so a dead listener is noticed.

        Two DNS-over-TLS (T-064) additions to the detail of a healthy report, fixed codes only (never an
        address, a pin or a name): `dot_config_invalid:<code>` for an upstream that fails closed, and the latest
        event code of a DoT policy upstream. A fail-closed guard is deliberately HEALTHY: its listeners work, so
        the adapters are pointed at it and the PC's DNS stops loudly (SERVFAIL) instead of bypassing the filter,
        and the Supervisor does not restart it in a loop.
        """
        if not self._servers:
            return HealthReport(False, "not_serving", "not_started")
        for srv in self._servers:
            family = "6" if _is_ipv6(srv.host) else "4"
            udp_ok, tcp_ok = srv.status()
            if not udp_ok:
                return HealthReport(False, "not_serving", f"udp{family}")  # protocol only, never an address
            if not tcp_ok:
                return HealthReport(False, "not_serving", f"tcp{family}")
        details = ["ipv6_unavailable"] if self._ipv6_unavailable else []
        if isinstance(self._upstream, FailClosedUpstream):
            details.append(f"dot_config_invalid:{self._upstream.code}")
        elif isinstance(self._upstream, DotPolicyUpstream) and self._upstream.last_code is not None:
            details.append(self._upstream.last_code)
        return HealthReport(True, "ok", ",".join(details))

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
        self._rules = rules
        if self._pipeline.enforcing:
            self._policy.rules = rules
        self._cache.clear()  # also invalidates queries that are still waiting for the upstream

    def set_query_observer(self, observer: QueryObserver, admit: QueryAdmit | None = None) -> None:
        """Connect reporting to both forwarding modes without adding a DNS filter.

        `admit` is called when a query arrives and its answer is handed back to `observer` after the reply is sent.
        """
        self._pipeline.observer = observer
        self._pipeline.admit = admit

    def flush_cache(self) -> None:
        """Forget every cached answer and invalidate queries still waiting for the upstream.

        Called when the resolver list changes (a roam): an answer that was fetched through the old resolver must
        not be served any more, above all in strict DoT mode where "no pinned server" must mean SERVFAIL.
        """
        self._cache.clear()

    def set_enforcing(self, enforcing: bool) -> None:
        """Keep DNS available while the tray is absent, and reuse the latest rules when it returns."""
        self._wanted = enforcing
        self._update_enforcing()

    def _update_enforcing(self) -> None:
        # `extra_filters` is empty in production; if one is ever added it must also check `enforcing`.
        enforcing = self._wanted and not self._passthrough
        if self._pipeline.enforcing == enforcing:
            return
        self._pipeline.enforcing = enforcing
        self._policy.rules = self._rules if enforcing else SuffixTrie()
        self._cache.clear()
        if enforcing:
            self._request_flush()  # Windows cached unfiltered answers while nothing was enforced
