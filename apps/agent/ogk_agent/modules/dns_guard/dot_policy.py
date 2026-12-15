"""DotPolicyUpstream: decides WHICH resolver to ask and HOW (DNS-over-TLS or clear text) (F2.3, T-064).

Why this exists: `DotUpstream` only talks to one address over TLS and `UdpUpstream` only talks clear text. Somebody
has to own the rules that combine them, otherwise those rules end up spread over the transports:
- opportunistic: try DoT; if a fresh connection to the resolver fails (it does not speak DoT), remember that for
  10 minutes and use clear text on THAT SAME address. Any other DoT failure (a bad reply, a timeout on a working
  connection) falls back for that one query only. Go to the next address only after the current one is
  exhausted, so clear text is never sent to address B before B's own DoT attempt.
- strict: ordinary names use ONLY the one resolver the parent pinned, and never port 53. Failure means SERVFAIL.
- strict + NT6 names (the OGK server and the emergency list): DoT first, then clear text on ANY DoT failure, so the
  child can always reach the server and emergency help even after a roam or a key change.

This class owns no sockets: both transports are passed in, which also makes every rule testable with fakes.
Logs carry fixed codes only (never a query name, an address or a pin) because the program must not leak what the
child looks up.

Owner: SV-Client · Task: T-064
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable, Iterable
from typing import Literal, Protocol

import structlog
from dnslib import RCODE, DNSRecord
from ogk_core.domain.clock import Clock

from ogk_agent.modules.dns_guard.dot_upstream import (
    DotBusyError,
    DotConnectError,
    DotPinMismatchError,
    DotTransportError,
)
from ogk_agent.modules.dns_guard.pipeline import Ctx, Next

log = structlog.get_logger()

DOT_PORT = 853  # DNS-over-TLS (RFC 7858)
UDP_PORT = 53  # clear-text DNS
_NT6 = "nt6"  # the verdict reason set for the always-allowed names

# Fixed event codes (the only text that reaches the logs).
_FALLBACK = "dot_fallback"
_PIN_MISMATCH = "dot_pin_mismatch"
_NT6_FALLBACK = "dot_nt6_fallback"
_SERVER_ABSENT = "dot_server_absent"
_BUSY = "dot_busy"  # the query waited too long for its turn on the connection and was never sent


class _DotPort(Protocol):
    """The part of `DotUpstream` this class uses (a Protocol so tests can pass a fake)."""

    @property
    def has_pins(self) -> bool: ...
    async def query_server(self, host: str, port: int, query: DNSRecord) -> DNSRecord: ...
    async def forget_server(self, host: str, port: int) -> None: ...
    async def aclose(self) -> None: ...
    def abort_all(self) -> None: ...


class _UdpPort(Protocol):
    """The part of `UdpUpstream` this class uses."""

    async def query_server(
        self, host: str, port: int, ctx: Ctx, still_listed: Callable[[str], bool] | None = None
    ) -> DNSRecord | None: ...


def _servfail(req: DNSRecord) -> DNSRecord:
    """An answer that tells the client "the upstream failed" (the client may retry or show an error)."""
    reply = req.reply()
    reply.header.rcode = RCODE.SERVFAIL
    return reply


def _canonical(address: str) -> str:
    """One spelling per address, so `2001:DB8::1` and `2001:db8:0:0:0:0:0:1` compare equal.

    A link-local IPv6 address may carry a zone (the interface number, as in `fe80::53%12`); it is part of the
    identity because the same address on another interface is another machine, so it is kept after the `%`.
    A text that is not an IP literal is returned unchanged (it can never match a valid address).
    """
    base, has_zone, zone = address.partition("%")
    try:
        text = str(ipaddress.ip_address(base))
    except ValueError:
        return address
    return f"{text}%{zone}" if has_zone else text


def canonical_addresses(servers: Iterable[str]) -> list[str]:
    """The resolver list in one canonical, ordered form: canonical spelling, repeats removed, order kept.

    The order is part of the meaning (the first address is asked first), so two lists with the same addresses in
    another order are different. Used to tell whether the adapter pass really changed the list.

    Owner: SV-Client · Task: T-064
    """
    return list(dict.fromkeys(_canonical(server) for server in servers))


class FailClosedUpstream:
    """Answers SERVFAIL to ordinary names. Used when the DoT settings are invalid.

    Why: a typo in a strict pin must not silently turn into plain clear-text DNS. Failing closed is loud
    (the child's DNS stops, the health shows the code) and a parent notices and fixes it.

    NT6 names are the exception, for the same reason as in strict mode: the agent must still reach the OGK server
    (and the child emergency help) to be repaired or told about the problem. They are a short allowlist
    (the OGK server and the installation's emergency names), so sending them in clear text through
    `nt6_fallback` reveals only that this family runs OGK and which host and portal it uses; an on-path
    observer can see that already from the connection itself.

    Owner: SV-Client · Task: T-064
    """

    def __init__(self, code: str, nt6_fallback: Next | None = None) -> None:
        self.code = code  # the config error code, shown in the DNS module's health
        self.nt6_fallback = nt6_fallback  # a plain upstream used for NT6 names only (None: they fail too)

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        if ctx.verdict.reason == _NT6 and self.nt6_fallback is not None:
            return await self.nt6_fallback(ctx)
        return _servfail(ctx.req)


class DotPolicyUpstream:
    """The pipeline's terminal step when DoT is on: chooses the resolver and the transport for each query.

    Owner: SV-Client · Task: T-064
    """

    def __init__(
        self,
        *,
        dot: _DotPort,
        udp: _UdpPort,
        servers: list[str],
        mode: Literal["opportunistic", "strict"],
        strict_server: str | None,
        clock: Clock,
        cooldown_seconds: float = 600.0,
    ) -> None:
        if mode not in ("opportunistic", "strict"):
            raise ValueError("dot_mode_invalid")  # "off" never builds this class
        if mode == "strict" and not dot.has_pins:
            # Strict means "only a server whose key matches a pin". A DoT upstream without pins would accept ANY
            # certificate, so refuse to build the policy instead of silently running unauthenticated.
            raise ValueError("dot_pins_missing")
        self._dot = dot
        self._udp = udp
        self._mode = mode
        self._strict = _canonical(strict_server) if strict_server else None
        self._clock = clock
        self._cooldown = cooldown_seconds
        self._servers: list[str] = canonical_addresses(servers)
        self._until: dict[str, float] = {}  # address -> monotonic time until which DoT is not tried
        self._seen: set[tuple[str, str]] = set()  # (address, code) events already logged and not yet cleared
        self._tasks: set[asyncio.Task[None]] = set()  # pending forget_server() calls
        self.last_code: str | None = None  # the most recent failure code, for the DNS module's health
        self.counters: dict[str, int] = {_FALLBACK: 0, _PIN_MISMATCH: 0, _NT6_FALLBACK: 0, _BUSY: 0}

    # ------------------------------------------------------------------ public API

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        """Resolve one query with the rules of the configured mode; SERVFAIL when nothing worked."""
        if self._mode == "opportunistic":
            reply = await self._opportunistic(ctx)
        elif ctx.verdict.reason == _NT6:
            reply = await self._strict_nt6(ctx)
        else:
            reply = await self._strict_dot(ctx)
        return reply if reply is not None else _servfail(ctx.req)

    def set_servers(self, servers: list[str]) -> None:
        """Replace the upstream list (called when the PC's resolvers change, e.g. after a roam).

        Synchronous because the adapter callback is. For every address that disappeared we forget what we know
        (cooldown, logged events) and schedule closing its DoT connection. An address that stays keeps its state.
        The scheduled close re-checks the list when it RUNS, so an address that came back in the meantime keeps its
        connection.
        """
        new = canonical_addresses(servers)
        vanished = [addr for addr in self._servers if addr not in new]
        self._servers = new
        for addr in vanished:
            self._until.pop(addr, None)
            self._seen = {entry for entry in self._seen if entry[0] != addr}
            self._schedule_forget(addr)

    async def aclose(self) -> None:
        """Wait for pending forget tasks, then close every DoT connection. Safe to repeat.

        If this call is cancelled (or fails) before the polite close finished, the `finally` block still drops
        every socket with the synchronous `abort_all()`, so a cancelled shutdown never leaves a connection open.
        """
        finished = False
        try:
            pending = list(self._tasks)
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            await self._dot.aclose()
            finished = True
        finally:
            if not finished:
                self.abort_all()

    def abort_all(self) -> None:
        """Synchronous emergency stop: cancel pending forget tasks, then abort every DoT socket. Safe to repeat."""
        for task in list(self._tasks):
            task.cancel()  # a forget that never started must not run later; abort_all below drops its socket
        self._dot.abort_all()

    # ------------------------------------------------------------------ opportunistic

    async def _opportunistic(self, ctx: Ctx) -> DNSRecord | None:
        """For each address in order: DoT (unless it is cooling down), then clear text to the SAME address."""
        for addr in list(self._servers):  # a copy: set_servers() may run while we wait on the network
            if addr not in self._servers:
                continue  # removed since this walk began: neither DoT nor clear text may go to it any more
            if not self._cooling(addr):
                try:
                    reply = await self._dot.query_server(addr, DOT_PORT, ctx.req)
                except DotBusyError:
                    # Queued too long, never sent: not a DoT failure. No clear text, no cooldown, connection kept.
                    self._note(addr, _BUSY)
                    return None
                except DotConnectError:
                    self._start_cooldown(addr)  # no connection could be made: remember it for a while
                except DotTransportError:
                    self._note(addr, _FALLBACK)  # a working connection failed: this one query only, no memory
                else:
                    if addr not in self._servers:
                        continue  # removed while we waited: a reply from it must not be used (strict mode agrees)
                    self._seen = {entry for entry in self._seen if entry[0] != addr}
                    self.last_code = None  # DoT works: the health detail must not show an old failure
                    return reply  # even a genuine SERVFAIL from the resolver: that is its real answer
            clear = await self._clear_text(addr, ctx)
            if clear is not None:
                return clear
        return None

    async def _clear_text(self, addr: str, ctx: Ctx) -> DNSRecord | None:
        """One clear-text attempt, but only to an address that is still an upstream (it may have been removed)."""
        if addr not in self._servers:
            return None
        # The callback reads the live list, so the UDP retry and the TCP fallback inside it also stop when the
        # address leaves the list during the call.
        return await self._udp.query_server(addr, UDP_PORT, ctx, still_listed=self._is_listed)

    def _is_listed(self, addr: str) -> bool:
        return addr in self._servers

    def _cooling(self, addr: str) -> bool:
        now: float = self._clock.monotonic()
        return now < self._until.get(addr, 0.0)

    def _start_cooldown(self, addr: str) -> None:
        """Remember "no DoT here" for a while. Counts and logs once, on the transition into the state."""
        if addr not in self._servers or self._cooling(addr):
            return  # the address vanished while we waited (set_servers), or a concurrent query already started it
        self._until[addr] = self._clock.monotonic() + self._cooldown
        self._emit(_FALLBACK, log_it=True)

    # ------------------------------------------------------------------ strict

    async def _strict_dot(self, ctx: Ctx) -> DNSRecord | None:
        """DoT to the pinned server only, and only while it is one of the current upstreams. None on any failure."""
        addr = self._strict
        if addr is None or addr not in self._servers:
            self.last_code = _SERVER_ABSENT  # e.g. the PC roamed to a network that does not offer this resolver
            return None
        try:
            reply = await self._dot.query_server(addr, DOT_PORT, ctx.req)
        except DotBusyError:
            self._note(addr, _BUSY)  # never sent: SERVFAIL for this query (an NT6 name still tries clear text)
            return None
        except DotPinMismatchError:
            self._note(addr, _PIN_MISMATCH)
            return None
        except DotTransportError as err:
            self.last_code = err.code
            self._seen.discard((addr, _PIN_MISMATCH))  # a different failure came in between: a new mismatch is news
            return None
        if addr not in self._servers:  # removed while we waited: a reply from it must not be used
            self.last_code = _SERVER_ABSENT
            return None
        self._seen = {entry for entry in self._seen if entry[0] != addr}
        self.last_code = None  # DoT works: the health detail must not show an old failure
        return reply

    async def _strict_nt6(self, ctx: Ctx) -> DNSRecord | None:
        """NT6 names: pinned DoT first; on ANY failure, clear text through the current list in order.

        This is safe for these names only: they are a short allowlist, and a forged clear answer cannot pass
        for the OGK server because the agent's own connection to it is authenticated separately.
        """
        reply = await self._strict_dot(ctx)
        if reply is not None:
            return reply
        pin_problem = self.last_code == _PIN_MISMATCH  # set by `_strict_dot` for THIS query
        self._note(self._strict or "", _NT6_FALLBACK)  # counts and logs the fallback
        if pin_problem:
            self.last_code = _PIN_MISMATCH  # the parent must still see the key problem behind the fallback
        for addr in list(self._servers):
            clear = await self._clear_text(addr, ctx)
            if clear is not None:
                return clear
        return None

    # ------------------------------------------------------------------ events, tasks

    def _note(self, addr: str, code: str) -> None:
        """Count every occurrence, but log only the first one until a success for this address clears it."""
        first = (addr, code) not in self._seen
        self._seen.add((addr, code))
        self._emit(code, log_it=first)

    def _emit(self, code: str, *, log_it: bool) -> None:
        self.counters[code] = self.counters.get(code, 0) + 1
        self.last_code = code
        if log_it:
            log.warning(code)  # the code is the whole message: no name, no address, no other key

    def _schedule_forget(self, addr: str) -> None:
        """Close the DoT connection of a vanished address in the background (skipped when no loop is running)."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # nothing is connected if nothing ever ran; there is no loop to schedule on
        task = loop.create_task(self._forget_if_absent(addr))
        self._tasks.add(task)
        task.add_done_callback(self._forget_done)

    async def _forget_if_absent(self, addr: str) -> None:
        """Close the address's DoT connection, unless it was added back before this task got its turn.

        The check happens when the task RUNS, not when it was scheduled: a quick remove-then-add (a flapping
        network) must not tear down a connection that is about to be used again.
        """
        if addr not in self._servers:
            await self._dot.forget_server(addr, DOT_PORT)

    def _forget_done(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if not task.cancelled():
            task.exception()  # read it so asyncio does not print "exception was never retrieved"
