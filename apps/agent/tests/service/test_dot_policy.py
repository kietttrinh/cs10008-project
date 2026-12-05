"""Owner: SV-Client · Task: T-064 — DotPolicyUpstream: which resolver to ask, over DoT or clear text, and when.

No sockets are used for the policy tests. The two transports are replaced by fakes that write every call into ONE
shared list, so a test can assert the exact order in which both transports were used (this is how we prove that
clear text is never sent to address B before B's DoT attempt). A fake clock lets the test age the cooldown.

Only reserved names (*.test) and documentation addresses (192.0.2.0/24, 2001:db8::/32) are used. This file must not
contain the TLS-skipping tokens that the project's forbidden-code guard looks for.
"""

from __future__ import annotations

import asyncio
import datetime
from collections.abc import Callable
from datetime import datetime as dt

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from ogk_agent.modules.dns_guard import pipeline
from ogk_agent.modules.dns_guard.dot_policy import DotPolicyUpstream, FailClosedUpstream
from ogk_agent.modules.dns_guard.dot_upstream import (
    DotBusyError,
    DotConnectError,
    DotPinMismatchError,
    DotTransportError,
    DotUpstream,
)
from ogk_agent.modules.dns_guard.pipeline import Ctx, UdpUpstream, Verdict
from structlog.testing import capture_logs

A_ADDR = "192.0.2.1"
B_ADDR = "192.0.2.2"
C_ADDR = "192.0.2.3"
Call = tuple[str, str, int]  # (transport, address, port)


# ---------------------------------------------------------------- fakes


class FakeClock:
    """A clock the test controls: time only moves when the test says so."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    def wall(self) -> dt:
        return dt(2026, 1, 1, tzinfo=datetime.UTC)


class FakeDot:
    """Stands in for DotUpstream. `outcomes[address]` is a reply, an exception, or missing (= a normal reply)."""

    def __init__(self, calls: list[Call]) -> None:
        self.calls = calls
        self.outcomes: dict[str, DNSRecord | Exception] = {}
        self.close_count = 0
        self.abort_count = 0
        self.forget_gate: asyncio.Event | None = None
        self.query_gate: asyncio.Event | None = None  # when set, a query waits here (a slow network)
        self.close_gate: asyncio.Event | None = None  # when set, aclose() waits here
        self.forgotten: list[str] = []
        self.has_pins = True  # like a DotUpstream built for strict mode; a test can switch it off

    async def query_server(self, host: str, port: int, query: DNSRecord) -> DNSRecord:
        self.calls.append(("dot", host, port))
        if self.query_gate is not None:
            await self.query_gate.wait()
        outcome = self.outcomes.get(host)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome if outcome is not None else answer(query, "198.51.100.1")

    async def forget_server(self, host: str, port: int) -> None:
        self.calls.append(("forget", host, port))
        if self.forget_gate is not None:
            await self.forget_gate.wait()
        self.forgotten.append(host)

    async def aclose(self) -> None:
        if self.close_gate is not None:
            await self.close_gate.wait()
        self.close_count += 1

    def abort_all(self) -> None:
        self.abort_count += 1


class FakeUdp:
    """Stands in for UdpUpstream. `outcomes[address]` is a reply, None (every attempt failed) or missing (= a reply)."""

    def __init__(self, calls: list[Call]) -> None:
        self.calls = calls
        self.outcomes: dict[str, DNSRecord | None] = {}
        self.on_call: Callable[[str], None] | None = None  # runs while a clear-text query is "on the wire"
        self.checks: list[Callable[[str], bool] | None] = []  # the `still_listed` callback of every call

    async def query_server(
        self, host: str, port: int, ctx: Ctx, still_listed: Callable[[str], bool] | None = None
    ) -> DNSRecord | None:
        self.calls.append(("udp", host, port))
        self.checks.append(still_listed)
        if self.on_call is not None:
            self.on_call(host)
        if host in self.outcomes:
            return self.outcomes[host]
        return answer(ctx.req, "198.51.100.2")


def answer(query: DNSRecord, ip: str, rcode: int = RCODE.NOERROR) -> DNSRecord:
    reply = query.reply()
    reply.header.rcode = rcode
    if rcode == RCODE.NOERROR:
        reply.add_answer(RR(str(query.q.qname), QTYPE.A, rdata=A(ip), ttl=60))
    return reply


def make_ctx(name: str = "www.example.test", reason: str = "") -> Ctx:
    return Ctx(DNSRecord.question(name), name + ".", "A", Verdict(False, reason))


def ips(reply: DNSRecord) -> list[str]:
    return [str(rr.rdata) for rr in reply.rr]


class Rig:
    """Everything one test needs: both fakes, the clock, the shared call log and the policy under test."""

    def __init__(
        self,
        servers: list[str],
        mode: str = "opportunistic",
        strict_server: str | None = None,
        cooldown: float = 600.0,
    ) -> None:
        self.calls: list[Call] = []
        self.dot = FakeDot(self.calls)
        self.udp = FakeUdp(self.calls)
        self.clock = FakeClock()
        self.policy = DotPolicyUpstream(
            dot=self.dot,  # type: ignore[arg-type]
            udp=self.udp,  # type: ignore[arg-type]
            servers=servers,
            mode=mode,  # type: ignore[arg-type]
            strict_server=strict_server,
            clock=self.clock,
            cooldown_seconds=cooldown,
        )

    async def ask(self, name: str = "www.example.test", reason: str = "") -> DNSRecord:
        return await self.policy(make_ctx(name, reason))


async def settle() -> None:
    """Let tasks that were just scheduled run (a few loop turns are enough for the fakes)."""
    for _ in range(5):
        await asyncio.sleep(0)


# ---------------------------------------------------------------- FailClosedUpstream


async def test_t064_fail_closed_upstream_answers_servfail_and_keeps_code() -> None:
    upstream = FailClosedUpstream("config_bad_value")
    ctx = make_ctx()
    reply = await upstream(ctx)
    assert reply.header.rcode == RCODE.SERVFAIL
    assert reply.header.id == ctx.req.header.id
    assert upstream.code == "config_bad_value"


async def test_t064_fail_closed_upstream_uses_its_fallback_for_nt6_names_only() -> None:
    calls: list[str] = []

    async def fallback(ctx: Ctx) -> DNSRecord:
        calls.append(ctx.qname)
        return ctx.req.reply()

    upstream = FailClosedUpstream("config_bad_value", fallback)
    assert upstream.nt6_fallback is fallback
    assert (await upstream(make_ctx("server.test", "nt6"))).header.rcode == RCODE.NOERROR
    assert (await upstream(make_ctx("other.test", ""))).header.rcode == RCODE.SERVFAIL
    assert calls == ["server.test."]
    assert (await FailClosedUpstream("x")(make_ctx("server.test", "nt6"))).header.rcode == RCODE.SERVFAIL


# ---------------------------------------------------------------- opportunistic


async def test_t064_opportunistic_dot_success_makes_no_clear_text_call() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    reply = await rig.ask()
    assert ips(reply) == ["198.51.100.1"]
    assert rig.calls == [("dot", A_ADDR, 853)]


async def test_t064_upstream_servfail_over_dot_is_returned_without_fallback_or_cooldown() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.dot.outcomes[A_ADDR] = answer(make_ctx().req, "", rcode=RCODE.SERVFAIL)
    first = await rig.ask()
    second = await rig.ask()
    assert first.header.rcode == second.header.rcode == RCODE.SERVFAIL
    # DoT was asked again the second time (no cooldown), and clear text was never used.
    assert rig.calls == [("dot", A_ADDR, 853), ("dot", A_ADDR, 853)]
    assert rig.policy.counters["dot_fallback"] == 0


async def test_t064_opportunistic_order_never_sends_clear_text_to_b_before_bs_dot_attempt() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    rig.dot.outcomes[B_ADDR] = DotTransportError("dot_timeout")
    rig.udp.outcomes[A_ADDR] = None  # A's clear text fails too, so the loop must go on to B
    reply = await rig.ask()
    assert ips(reply) == ["198.51.100.2"]  # B's clear-text answer
    assert rig.calls == [
        ("dot", A_ADDR, 853),
        ("udp", A_ADDR, 53),
        ("dot", B_ADDR, 853),
        ("udp", B_ADDR, 53),
    ]


async def test_t064_opportunistic_fallback_goes_to_the_same_address_and_stops_at_first_reply() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_handshake_failed")
    reply = await rig.ask()
    assert ips(reply) == ["198.51.100.2"]
    assert rig.calls == [("dot", A_ADDR, 853), ("udp", A_ADDR, 53)]  # B is never touched


async def test_t064_opportunistic_all_addresses_exhausted_is_servfail() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    for addr in (A_ADDR, B_ADDR):
        rig.dot.outcomes[addr] = DotConnectError("dot_connect_failed")
        rig.udp.outcomes[addr] = None
    ctx = make_ctx()
    reply = await rig.policy(ctx)
    assert reply.header.rcode == RCODE.SERVFAIL
    assert reply.header.id == ctx.req.header.id  # the client can match the answer to its question


async def test_t064_opportunistic_empty_server_list_is_servfail_without_any_call() -> None:
    rig = Rig([])
    reply = await rig.ask()
    assert reply.header.rcode == RCODE.SERVFAIL
    assert rig.calls == []


async def test_t064_unsupported_memory_expires_after_10_minutes() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask()  # DoT fails -> cooldown starts, clear text answers
    rig.calls.clear()

    rig.clock.now += 599.0
    await rig.ask()  # still cooling down: straight to clear text, DoT is not called
    assert rig.calls == [("udp", A_ADDR, 53)]
    rig.calls.clear()

    rig.clock.now += 1.0  # exactly 600 s after the failure: the memory has expired
    await rig.ask()
    assert rig.calls == [("dot", A_ADDR, 853), ("udp", A_ADDR, 53)]


async def test_t064_cooldown_is_per_address_and_custom_length_is_used() -> None:
    rig = Rig([A_ADDR, B_ADDR], cooldown=30.0)
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask()  # A fails (cooldown), clear text to A answers
    rig.calls.clear()
    rig.clock.now += 29.0
    await rig.ask()
    assert rig.calls == [("udp", A_ADDR, 53)]
    rig.calls.clear()
    rig.clock.now += 1.0
    await rig.ask()
    assert rig.calls[0] == ("dot", A_ADDR, 853)


async def test_t064_cooled_down_address_failing_in_udp_moves_on_to_next_dot() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask()
    rig.calls.clear()
    rig.udp.outcomes[A_ADDR] = None
    await rig.ask()
    assert rig.calls == [("udp", A_ADDR, 53), ("dot", B_ADDR, 853)]


async def test_t064_opportunistic_dot_fallback_is_logged_once_per_transition_and_counted() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    with capture_logs() as logs:
        await rig.ask()
        await rig.ask()  # inside the cooldown: no new transition
        rig.clock.now += 600.0
        await rig.ask()  # the memory expired, DoT failed again: a new transition
    assert [entry["event"] for entry in logs] == ["dot_fallback", "dot_fallback"]
    assert rig.policy.counters["dot_fallback"] == 2
    assert rig.policy.last_code == "dot_fallback"


async def test_t064_opportunistic_success_after_expiry_clears_the_state() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask()
    del rig.dot.outcomes[A_ADDR]  # the resolver started to support DoT
    rig.clock.now += 600.0
    rig.calls.clear()
    reply = await rig.ask()
    assert ips(reply) == ["198.51.100.1"]
    assert rig.calls == [("dot", A_ADDR, 853)]


async def test_t064_opportunistic_does_not_treat_nt6_names_specially() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask(reason="nt6")
    assert rig.calls == [("dot", A_ADDR, 853), ("udp", A_ADDR, 53)]
    assert rig.policy.counters["dot_nt6_fallback"] == 0


# ---------------------------------------------------------------- strict: ordinary names


async def test_t064_strict_uses_only_the_strict_server() -> None:
    rig = Rig([A_ADDR, B_ADDR], mode="strict", strict_server=B_ADDR)
    reply = await rig.ask()
    assert ips(reply) == ["198.51.100.1"]
    assert rig.calls == [("dot", B_ADDR, 853)]


async def test_t064_strict_never_uses_port_53_for_ordinary_names() -> None:
    rig = Rig([A_ADDR, B_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    reply = await rig.ask()
    assert reply.header.rcode == RCODE.SERVFAIL
    assert rig.calls == [("dot", A_ADDR, 853)]  # no UDP, and no DoT to B either


async def test_t064_strict_without_dot_server_in_upstream_list_is_servfail() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=B_ADDR)  # roamed: B is not an upstream any more
    reply = await rig.ask()
    assert reply.header.rcode == RCODE.SERVFAIL
    assert rig.calls == []  # nothing is sent anywhere, not even DoT to a non-upstream address


async def test_t064_strict_with_no_strict_server_configured_is_servfail() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=None)
    reply = await rig.ask()
    assert reply.header.rcode == RCODE.SERVFAIL
    assert rig.calls == []


async def test_t064_strict_compares_addresses_in_canonical_form() -> None:
    rig = Rig(["2001:db8:0:0:0:0:0:1"], mode="strict", strict_server="2001:DB8::1")
    await rig.ask()
    assert rig.calls == [("dot", "2001:db8::1", 853)]


async def test_t064_strict_keeps_an_ipv6_zone_as_canonical_address_plus_zone() -> None:
    rig = Rig(["FE80::0053%12"], mode="strict", strict_server="fe80::53%12")
    await rig.ask()
    assert rig.calls == [("dot", "fe80::53%12", 853)]
    # The same address with another zone is another interface, so it must not match.
    other = Rig(["fe80::53%13"], mode="strict", strict_server="fe80::53%12")
    reply = await other.ask()
    assert reply.header.rcode == RCODE.SERVFAIL
    assert other.calls == []


async def test_t064_pin_mismatch_in_strict_is_servfail_logged_once_and_has_no_cooldown() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotPinMismatchError()
    with capture_logs() as logs:
        first = await rig.ask()
        second = await rig.ask()
    assert first.header.rcode == second.header.rcode == RCODE.SERVFAIL
    assert rig.calls == [("dot", A_ADDR, 853), ("dot", A_ADDR, 853)]  # tried again: strict has no cooldown
    assert [entry["event"] for entry in logs] == ["dot_pin_mismatch"]  # the second identical event is not logged
    assert rig.policy.counters["dot_pin_mismatch"] == 2
    assert rig.policy.last_code == "dot_pin_mismatch"


async def test_t064_pin_mismatch_is_logged_again_after_a_success() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    with capture_logs() as logs:
        rig.dot.outcomes[A_ADDR] = DotPinMismatchError()
        await rig.ask()
        del rig.dot.outcomes[A_ADDR]
        await rig.ask()  # the key matches again
        rig.dot.outcomes[A_ADDR] = DotPinMismatchError()
        await rig.ask()  # a new transition
    assert [entry["event"] for entry in logs] == ["dot_pin_mismatch", "dot_pin_mismatch"]


async def test_t064_pin_mismatch_is_logged_again_after_a_different_failure_in_between() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    with capture_logs() as logs:
        rig.dot.outcomes[A_ADDR] = DotPinMismatchError()
        await rig.ask()
        rig.dot.outcomes[A_ADDR] = DotTransportError("dot_timeout")
        await rig.ask()
        rig.dot.outcomes[A_ADDR] = DotPinMismatchError()
        await rig.ask()
    assert [entry["event"] for entry in logs] == ["dot_pin_mismatch", "dot_pin_mismatch"]


async def test_t064_strict_other_dot_failures_set_last_code_without_logging() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_timeout")
    with capture_logs() as logs:
        await rig.ask()
    assert logs == []
    assert rig.policy.last_code == "dot_timeout"
    assert rig.policy.counters["dot_pin_mismatch"] == 0


async def test_t064_strict_servfail_from_the_resolver_is_returned_as_is() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = answer(make_ctx().req, "", rcode=RCODE.NXDOMAIN)
    reply = await rig.ask()
    assert reply.header.rcode == RCODE.NXDOMAIN
    assert rig.calls == [("dot", A_ADDR, 853)]


# ---------------------------------------------------------------- strict: NT6 names


async def test_t064_nt6_name_falls_back_in_strict_on_pin_mismatch_through_the_current_list() -> None:
    rig = Rig([A_ADDR, B_ADDR], mode="strict", strict_server=B_ADDR)
    rig.dot.outcomes[B_ADDR] = DotPinMismatchError()
    rig.udp.outcomes[A_ADDR] = None  # first clear-text address fails, the next one answers
    with capture_logs() as logs:
        reply = await rig.ask("api.example.test", reason="nt6")
    assert ips(reply) == ["198.51.100.2"]
    # DoT only to the strict server; clear text through the CURRENT list in list order; no DoT to A.
    assert rig.calls == [("dot", B_ADDR, 853), ("udp", A_ADDR, 53), ("udp", B_ADDR, 53)]
    assert [entry["event"] for entry in logs] == ["dot_pin_mismatch", "dot_nt6_fallback"]
    assert rig.policy.counters["dot_nt6_fallback"] == 1


async def test_t064_nt6_name_falls_back_in_strict_on_unreachable_server() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    reply = await rig.ask(reason="nt6")
    assert ips(reply) == ["198.51.100.2"]
    assert rig.calls == [("dot", A_ADDR, 853), ("udp", A_ADDR, 53)]


async def test_t064_nt6_name_falls_back_when_strict_server_is_absent_from_the_list() -> None:
    rig = Rig([A_ADDR, C_ADDR], mode="strict", strict_server=B_ADDR)  # roamed network
    reply = await rig.ask(reason="nt6")
    assert ips(reply) == ["198.51.100.2"]
    assert rig.calls == [("udp", A_ADDR, 53)]  # no DoT attempt at all, the strict server is not an upstream now
    assert rig.policy.counters["dot_nt6_fallback"] == 1


async def test_t064_nt6_name_uses_dot_when_it_works_and_does_not_fall_back() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    reply = await rig.ask(reason="nt6")
    assert ips(reply) == ["198.51.100.1"]
    assert rig.calls == [("dot", A_ADDR, 853)]
    assert rig.policy.counters["dot_nt6_fallback"] == 0


async def test_t064_nt6_fallback_is_logged_once_per_transition() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    with capture_logs() as logs:
        await rig.ask(reason="nt6")
        await rig.ask(reason="nt6")
    assert [entry["event"] for entry in logs] == ["dot_nt6_fallback"]
    assert rig.policy.counters["dot_nt6_fallback"] == 2


async def test_t064_nt6_fallback_with_every_address_failing_is_servfail() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    rig.udp.outcomes[A_ADDR] = None
    reply = await rig.ask(reason="nt6")
    assert reply.header.rcode == RCODE.SERVFAIL


async def test_t064_ordinary_name_never_falls_back_in_strict() -> None:
    rig = Rig([A_ADDR, B_ADDR], mode="strict", strict_server=B_ADDR)
    rig.dot.outcomes[B_ADDR] = DotPinMismatchError()
    reply = await rig.ask("www.example.test", reason="")
    assert reply.header.rcode == RCODE.SERVFAIL
    assert all(kind != "udp" for kind, _, _ in rig.calls)
    assert rig.policy.counters["dot_nt6_fallback"] == 0
    # A different reason (a parent block, say) is not NT6 either.
    reply = await rig.ask("www.example.test", reason="domain_blocked")
    assert reply.header.rcode == RCODE.SERVFAIL
    assert all(kind != "udp" for kind, _, _ in rig.calls)


# ---------------------------------------------------------------- set_servers


async def test_t064_set_servers_empty_to_populated_uses_the_new_list() -> None:
    rig = Rig([])
    assert (await rig.ask()).header.rcode == RCODE.SERVFAIL
    rig.policy.set_servers([A_ADDR])
    reply = await rig.ask()
    assert ips(reply) == ["198.51.100.1"]
    assert rig.calls == [("dot", A_ADDR, 853)]


async def test_t064_set_servers_a_to_b_forgets_a_and_drops_its_cooldown() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask()  # A is now cooling down
    rig.calls.clear()

    rig.policy.set_servers([B_ADDR])
    await settle()
    assert rig.calls == [("forget", A_ADDR, 853)]
    rig.calls.clear()

    await rig.ask()  # the query goes to B
    assert rig.calls == [("dot", B_ADDR, 853)]
    rig.calls.clear()

    rig.policy.set_servers([A_ADDR])  # A comes back: its old cooldown must be gone
    await settle()
    rig.calls.clear()
    await rig.ask()
    assert rig.calls[0] == ("dot", A_ADDR, 853)


async def test_t064_set_servers_unchanged_address_keeps_its_cooldown_and_is_not_forgotten() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask()  # A cooling down
    rig.calls.clear()

    rig.policy.set_servers(["192.0.2.1", C_ADDR])  # B vanished, A stays (and C is new)
    await settle()
    assert rig.calls == [("forget", B_ADDR, 853)]
    rig.calls.clear()

    await rig.ask()
    assert rig.calls == [("udp", A_ADDR, 53)]  # A is still cooling down


async def test_t064_failure_of_an_address_removed_meanwhile_leaves_no_stale_cooldown() -> None:
    rig = Rig([A_ADDR])

    async def vanishing(host: str, port: int, query: DNSRecord) -> DNSRecord:
        rig.calls.append(("dot", host, port))
        rig.policy.set_servers([B_ADDR])  # the PC roamed while this query was waiting on the network
        raise DotConnectError("dot_timeout")

    rig.dot.query_server = vanishing  # type: ignore[method-assign]
    await rig.ask()
    await settle()
    rig.policy.set_servers([A_ADDR])  # A is back: it must be tried over DoT at once
    rig.calls.clear()
    del rig.dot.query_server  # type: ignore[attr-defined]  # back to the normal fake
    await rig.ask()
    assert rig.calls == [("dot", A_ADDR, 853)]


async def test_t064_set_servers_accepts_a_zone_and_compares_canonically() -> None:
    rig = Rig(["fe80::53%12"])
    rig.policy.set_servers(["FE80::0053%12"])  # the same address spelled differently
    await settle()
    assert rig.calls == []  # nothing vanished


def test_t064_set_servers_without_a_running_loop_does_not_raise() -> None:
    rig = Rig([A_ADDR])
    rig.policy.set_servers([B_ADDR])  # synchronous test: there is no running loop to schedule on
    assert rig.calls == []


async def test_t064_set_servers_forget_failure_does_not_break_anything() -> None:
    rig = Rig([A_ADDR])

    async def broken_forget(host: str, port: int) -> None:
        raise RuntimeError("boom")

    rig.dot.forget_server = broken_forget  # type: ignore[method-assign]
    rig.policy.set_servers([B_ADDR])
    await settle()
    reply = await rig.ask()
    assert ips(reply) == ["198.51.100.1"]


# ---------------------------------------------------------------- aclose


async def test_t064_aclose_awaits_pending_forget_tasks_then_closes_dot() -> None:
    rig = Rig([A_ADDR])
    rig.dot.forget_gate = asyncio.Event()
    rig.policy.set_servers([B_ADDR])
    closing = asyncio.create_task(rig.policy.aclose())
    await settle()
    assert not closing.done()  # still waiting for the forget task
    assert rig.dot.close_count == 0
    rig.dot.forget_gate.set()
    await closing
    assert rig.dot.forgotten == [A_ADDR]
    assert rig.dot.close_count == 1


async def test_t064_aclose_is_repeatable() -> None:
    rig = Rig([A_ADDR])
    await rig.policy.aclose()
    await rig.policy.aclose()
    assert rig.dot.close_count == 2  # the DoT object is told every time (its own aclose is safe to repeat)


# ---------------------------------------------------------------- constructor guard


def test_t064_unknown_mode_is_rejected() -> None:
    with pytest.raises(ValueError, match="dot_mode_invalid"):
        Rig([A_ADDR], mode="off")


# ---------------------------------------------------------------- logging and privacy


async def test_t064_logs_contain_no_names_addresses_or_pins() -> None:
    name = "very-private-name.example.test"
    with capture_logs() as logs:
        opp = Rig([A_ADDR])
        opp.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
        await opp.ask(name)

        strict = Rig([B_ADDR], mode="strict", strict_server=B_ADDR)
        strict.dot.outcomes[B_ADDR] = DotPinMismatchError()
        await strict.ask(name)
        await strict.ask(name, reason="nt6")
    events = {entry["event"] for entry in logs}
    assert events == {"dot_fallback", "dot_pin_mismatch", "dot_nt6_fallback"}
    for entry in logs:
        assert set(entry) == {"event", "log_level"}
    dumped = repr(logs) + repr(opp.policy.counters) + str(opp.policy.last_code)
    dumped += repr(strict.policy.counters) + str(strict.policy.last_code)
    assert "private" not in dumped
    assert "192.0.2" not in dumped


# ---------------------------------------------------------------- UdpUpstream.query_server (the refactor)


class _EchoServer(asyncio.DatagramProtocol):
    """A loopback UDP resolver that answers every query with one A record (or stays silent)."""

    def __init__(self, silent: bool = False) -> None:
        self.silent = silent
        self.received: list[DNSRecord] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        query = DNSRecord.parse(data)
        self.received.append(query)
        if not self.silent and self.transport is not None:
            self.transport.sendto(answer(query, "198.51.100.9").pack(), addr)


async def _start_echo(silent: bool = False) -> tuple[_EchoServer, int, asyncio.DatagramTransport]:
    loop = asyncio.get_running_loop()
    proto = _EchoServer(silent)
    transport, _ = await loop.create_datagram_endpoint(lambda: proto, local_addr=("127.0.0.1", 0))
    return proto, transport.get_extra_info("sockname")[1], transport  # type: ignore[no-any-return]


async def test_t064_udp_query_server_returns_reply_with_the_clients_id_and_a_fresh_wire_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pipeline.secrets, "randbits", lambda _bits: 1234)  # a known "random" wire ID
    proto, port, transport = await _start_echo()
    try:
        ctx = make_ctx()
        ctx.req.header.id = 4242
        reply = await UdpUpstream([]).query_server("127.0.0.1", port, ctx)
    finally:
        transport.close()
    assert reply is not None
    assert ips(reply) == ["198.51.100.9"]
    assert reply.header.id == 4242  # the client's own ID is back
    assert ctx.req.header.id == 4242  # the caller's request was not changed
    assert len(proto.received) == 1
    assert proto.received[0].header.id == 1234  # the resolver saw the fresh ID, not the client's


async def test_t064_udp_query_server_returns_none_after_two_attempts_when_nobody_answers() -> None:
    proto, port, transport = await _start_echo(silent=True)
    try:
        reply = await UdpUpstream([], timeout=0.05).query_server("127.0.0.1", port, make_ctx())
    finally:
        transport.close()
    assert reply is None
    assert len(proto.received) == 2  # the existing retry rule: two attempts per server
    assert proto.received[0].header.id == proto.received[1].header.id  # same query, same wire ID


# ---------------------------------------------------------------- fix round 2: cooldown only for a failed connect


@pytest.mark.parametrize("code", ["dot_framing_failed", "dot_reply_invalid", "dot_timeout"])
async def test_t064_exchange_failure_falls_back_for_that_query_only_and_starts_no_cooldown(code: str) -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotTransportError(code)  # a plain error: the connection WAS made
    first = await rig.ask()
    assert ips(first) == ["198.51.100.2"]  # clear text to the same address answered this query
    del rig.dot.outcomes[A_ADDR]
    second = await rig.ask()
    assert ips(second) == ["198.51.100.1"]  # DoT was tried again at once: no 10 minute memory
    assert rig.calls == [("dot", A_ADDR, 853), ("udp", A_ADDR, 53), ("dot", A_ADDR, 853)]
    assert rig.policy._until == {}


async def test_t064_failed_connect_starts_the_cooldown() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_handshake_failed")
    await rig.ask()
    del rig.dot.outcomes[A_ADDR]
    await rig.ask()  # inside the cooldown: DoT is skipped even though it would work now
    assert rig.calls == [("dot", A_ADDR, 853), ("udp", A_ADDR, 53), ("udp", A_ADDR, 53)]
    assert A_ADDR in rig.policy._until


async def test_t064_strict_exchange_failure_is_servfail_for_that_query_and_the_next_one_tries_dot() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_framing_failed")
    assert (await rig.ask()).header.rcode == RCODE.SERVFAIL
    del rig.dot.outcomes[A_ADDR]
    assert ips(await rig.ask()) == ["198.51.100.1"]
    assert all(kind == "dot" for kind, _, _ in rig.calls)  # strict never uses clear text for ordinary names


# ---------------------------------------------------------------- fix round 2: membership is rechecked


async def test_t064_address_removed_while_its_dot_call_is_pending_gets_no_clear_text() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_timeout")
    rig.dot.query_gate = asyncio.Event()
    task = asyncio.create_task(rig.ask())
    await settle()
    rig.policy.set_servers([B_ADDR])  # the PC roamed while A's DoT call was waiting on the network
    rig.dot.query_gate.set()
    reply = await task
    assert reply.header.rcode == RCODE.SERVFAIL  # nothing is left to ask in this query
    assert ("udp", A_ADDR, 53) not in rig.calls


async def test_t064_address_removed_during_the_clear_text_walk_is_skipped_in_opportunistic_mode() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    rig.dot.outcomes[B_ADDR] = DotConnectError("dot_connect_failed")
    rig.udp.outcomes[A_ADDR] = None
    rig.udp.on_call = lambda host: rig.policy.set_servers([A_ADDR]) if host == A_ADDR else None  # B vanishes
    await rig.ask()
    assert not any(addr == B_ADDR and kind == "udp" for kind, addr, _ in rig.calls)


async def test_t064_nt6_clear_text_walk_skips_an_address_removed_meanwhile() -> None:
    rig = Rig([A_ADDR, B_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    rig.udp.outcomes[A_ADDR] = None
    rig.udp.on_call = lambda host: rig.policy.set_servers([A_ADDR]) if host == A_ADDR else None  # B vanishes
    reply = await rig.ask(reason="nt6")
    assert reply.header.rcode == RCODE.SERVFAIL
    assert rig.calls == [("dot", A_ADDR, 853), ("udp", A_ADDR, 53)]


async def test_t064_strict_reply_from_an_address_removed_meanwhile_is_dropped() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.query_gate = asyncio.Event()
    task = asyncio.create_task(rig.ask())
    await settle()
    rig.policy.set_servers([B_ADDR])  # the pinned server is no longer an upstream
    rig.dot.query_gate.set()
    reply = await task
    assert reply.header.rcode == RCODE.SERVFAIL  # a good answer, but from a resolver we may not use any more
    assert rig.policy.last_code == "dot_server_absent"


# ---------------------------------------------------------------- fix round 2: forget runs only if still absent


async def test_t064_address_removed_and_added_back_before_the_forget_task_runs_is_not_forgotten() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.policy.set_servers([B_ADDR])  # A vanishes: a forget task is scheduled but has not run yet
    rig.policy.set_servers([A_ADDR, B_ADDR])  # A is back at once
    await settle()
    assert ("forget", A_ADDR, 853) not in rig.calls  # its live connection must survive the round trip


async def test_t064_address_removed_added_and_removed_again_is_forgotten() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.policy.set_servers([B_ADDR])
    rig.policy.set_servers([A_ADDR, B_ADDR])
    rig.policy.set_servers([B_ADDR])
    await settle()
    assert ("forget", A_ADDR, 853) in rig.calls


# ---------------------------------------------------------------- fix round 2: last_code


async def test_t064_opportunistic_dot_success_clears_last_code() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask()
    assert rig.policy.last_code == "dot_fallback"
    del rig.dot.outcomes[A_ADDR]
    rig.clock.now += 600.0  # the cooldown is over
    await rig.ask()
    assert rig.policy.last_code is None


async def test_t064_strict_dot_success_clears_last_code() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_timeout")
    await rig.ask()
    assert rig.policy.last_code == "dot_timeout"
    del rig.dot.outcomes[A_ADDR]
    await rig.ask()
    assert rig.policy.last_code is None


async def test_t064_nt6_fallback_keeps_a_pin_mismatch_visible_but_counts_both() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotPinMismatchError()
    reply = await rig.ask(reason="nt6")
    assert ips(reply) == ["198.51.100.2"]  # the clear-text fallback still answered
    assert rig.policy.last_code == "dot_pin_mismatch"  # the parent must still see the key problem
    assert rig.policy.counters["dot_pin_mismatch"] == 1
    assert rig.policy.counters["dot_nt6_fallback"] == 1


async def test_t064_nt6_fallback_after_another_failure_reports_the_fallback() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotPinMismatchError()
    await rig.ask(reason="nt6")
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask(reason="nt6")  # this query's failure is NOT a pin mismatch: the old one must not stick
    assert rig.policy.last_code == "dot_nt6_fallback"


# ---------------------------------------------------------------- fix round 2: closing and aborting


async def test_t064_cancelled_aclose_still_aborts_the_dot_connections() -> None:
    rig = Rig([A_ADDR])
    rig.dot.forget_gate = asyncio.Event()  # the forget task never finishes
    rig.policy.set_servers([B_ADDR])
    closing = asyncio.create_task(rig.policy.aclose())
    await settle()
    closing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await closing
    assert rig.dot.abort_count == 1  # the synchronous path ran: nothing is left open
    await settle()
    assert rig.policy._tasks == set()  # the pending forget task was cancelled too


async def test_t064_aclose_cancelled_inside_the_dot_close_aborts_too() -> None:
    rig = Rig([A_ADDR])
    rig.dot.close_gate = asyncio.Event()
    closing = asyncio.create_task(rig.policy.aclose())
    await settle()
    closing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await closing
    assert rig.dot.abort_count == 1


async def test_t064_a_finished_aclose_does_not_abort() -> None:
    rig = Rig([A_ADDR])
    await rig.policy.aclose()
    assert rig.dot.abort_count == 0
    assert rig.dot.close_count == 1


async def test_t064_abort_all_is_synchronous_and_cancels_pending_forget_tasks() -> None:
    rig = Rig([A_ADDR])
    rig.dot.forget_gate = asyncio.Event()
    rig.policy.set_servers([B_ADDR])
    await settle()
    pending = list(rig.policy._tasks)
    assert len(pending) == 1
    rig.policy.abort_all()  # a plain call, no await
    assert rig.dot.abort_count == 1
    await settle()
    assert pending[0].cancelled()
    assert rig.policy._tasks == set()
    rig.policy.abort_all()  # repeating is harmless
    assert rig.dot.abort_count == 2


# ---------------------------------------------------------------- T-064: port 53 stops when the address left the list


class _TruncatingServer(asyncio.DatagramProtocol):
    """A loopback resolver that answers every UDP query with TC=1 (so the client wants to continue over TCP)."""

    def __init__(self) -> None:
        self.received = 0
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.received += 1
        reply = DNSRecord.parse(data).reply()
        reply.header.tc = 1
        if self.transport is not None:
            self.transport.sendto(reply.pack(), addr)


async def test_t064_udp_address_not_listed_at_the_start_sends_nothing() -> None:
    proto, port, transport = await _start_echo()
    try:
        reply = await UdpUpstream([]).query_server("127.0.0.1", port, make_ctx(), still_listed=lambda _a: False)
    finally:
        transport.close()
    assert reply is None
    assert proto.received == []


async def test_t064_udp_address_removed_during_the_first_attempt_gets_no_retry() -> None:
    proto, port, transport = await _start_echo(silent=True)
    # The resolver leaves the list as soon as the first datagram has reached it: the retry must not be sent.
    try:
        reply = await UdpUpstream([], timeout=0.05).query_server(
            "127.0.0.1", port, make_ctx(), lambda _a: not proto.received
        )
    finally:
        transport.close()
    assert reply is None
    assert len(proto.received) == 1  # without the check the second attempt would have been sent


async def test_t064_udp_address_removed_before_the_tcp_fallback_opens_no_tcp(monkeypatch: pytest.MonkeyPatch) -> None:
    tcp_calls: list[str] = []

    async def spy_tcp(self: UdpUpstream, host: str, port: int, q: DNSRecord, listed: object = None) -> DNSRecord:
        tcp_calls.append(host)
        return q.reply()

    monkeypatch.setattr(UdpUpstream, "_tcp", spy_tcp)
    loop = asyncio.get_running_loop()
    proto = _TruncatingServer()
    transport, _ = await loop.create_datagram_endpoint(lambda: proto, local_addr=("127.0.0.1", 0))
    port = transport.get_extra_info("sockname")[1]
    try:  # the resolver leaves the list as soon as its "use TCP" reply has been sent
        reply = await UdpUpstream([], timeout=0.2).query_server(
            "127.0.0.1", port, make_ctx(), lambda _a: proto.received == 0
        )
    finally:
        transport.close()
    assert reply is None
    assert proto.received == 1  # no second UDP attempt either
    assert tcp_calls == []


async def test_t064_udp_listed_address_still_uses_tcp_on_truncation(monkeypatch: pytest.MonkeyPatch) -> None:
    tcp_calls: list[str] = []

    async def spy_tcp(self: UdpUpstream, host: str, port: int, q: DNSRecord, listed: object = None) -> DNSRecord:
        tcp_calls.append(host)
        return q.reply()

    monkeypatch.setattr(UdpUpstream, "_tcp", spy_tcp)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(_TruncatingServer, local_addr=("127.0.0.1", 0))
    port = transport.get_extra_info("sockname")[1]
    try:
        reply = await UdpUpstream([], timeout=0.2).query_server("127.0.0.1", port, make_ctx(), lambda _a: True)
    finally:
        transport.close()
    assert reply is not None
    assert tcp_calls == ["127.0.0.1"]


async def test_t064_policy_gives_its_clear_text_calls_a_live_membership_check_in_opportunistic_mode() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask()
    still_listed = rig.udp.checks[0]
    assert still_listed is not None
    assert still_listed(A_ADDR) is True
    rig.policy.set_servers([B_ADDR])
    assert still_listed(A_ADDR) is False  # the check reads the CURRENT list, not a copy taken at call time
    assert still_listed(B_ADDR) is True


async def test_t064_policy_gives_the_nt6_fallback_a_live_membership_check() -> None:
    rig = Rig([A_ADDR, B_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    await rig.ask(reason="nt6")
    assert rig.udp.checks and all(check is not None for check in rig.udp.checks)
    check = rig.udp.checks[0]
    assert check is not None
    assert check(B_ADDR) is True
    rig.policy.set_servers([A_ADDR])
    assert check(B_ADDR) is False


async def test_t064_fail_closed_nt6_fallback_does_not_walk_an_address_that_left_the_list() -> None:
    asked: list[str] = []
    upstream = UdpUpstream([(A_ADDR, 53), (B_ADDR, 53)], recheck_servers=True)

    async def fake_query_server(
        host: str, port: int, ctx: Ctx, still_listed: Callable[[str], bool] | None = None
    ) -> DNSRecord | None:
        asked.append(host)
        assert still_listed is not None
        assert still_listed(host) is (host == A_ADDR)  # the check follows the list the adapter pass just replaced
        upstream.servers = [(A_ADDR, 53)]  # B leaves while A is being asked
        return None

    upstream.query_server = fake_query_server  # type: ignore[method-assign]
    reply = await FailClosedUpstream("config_bad_value", upstream)(make_ctx("server.test", "nt6"))
    assert reply.header.rcode == RCODE.SERVFAIL
    assert asked == [A_ADDR]  # B was in the snapshot but is not asked after it left


async def test_t064_plain_udp_upstream_without_the_option_still_finishes_its_old_list() -> None:
    asked: list[str] = []
    upstream = UdpUpstream([(A_ADDR, 53), (B_ADDR, 53)])  # "off" mode: behaves exactly as before T-064

    async def fake_query_server(
        host: str, port: int, ctx: Ctx, still_listed: Callable[[str], bool] | None = None
    ) -> DNSRecord | None:
        asked.append(host)
        assert still_listed is None
        upstream.servers = []
        return None

    upstream.query_server = fake_query_server  # type: ignore[method-assign]
    await upstream(make_ctx())
    assert asked == [A_ADDR, B_ADDR]


# ---------------------------------------------------------------- T-064 round 4: a DoT reply from a removed address


async def test_t064_opportunistic_dot_reply_from_an_address_removed_meanwhile_is_dropped() -> None:
    rig = Rig([A_ADDR])
    rig.dot.query_gate = asyncio.Event()  # the DoT answer is "on the wire"
    task = asyncio.create_task(rig.ask())
    await settle()
    rig.policy.set_servers([B_ADDR])  # the PC roamed: A is no longer an upstream
    rig.dot.query_gate.set()
    reply = await task
    assert reply.header.rcode == RCODE.SERVFAIL  # a good DoT answer, but from a resolver we may not use any more
    assert ("udp", A_ADDR, 53) not in rig.calls
    assert rig.policy._until == {}  # a vanished address gets no cooldown entry


# ---------------------------------------------------------------- T-064 round 5: "busy" is not a transport failure


async def test_t064_busy_in_opportunistic_mode_gives_servfail_without_clear_text_or_cooldown() -> None:
    rig = Rig([A_ADDR, B_ADDR])
    rig.dot.outcomes[A_ADDR] = DotBusyError()
    with capture_logs() as logs:
        reply = await rig.ask()
        again = await rig.ask()
    assert reply.header.rcode == RCODE.SERVFAIL and again.header.rcode == RCODE.SERVFAIL
    assert not any(kind == "udp" for kind, _, _ in rig.calls)  # the query never touched the wire: no clear text
    assert ("dot", B_ADDR, 853) not in rig.calls  # and the walk stopped: this query is answered with SERVFAIL
    assert rig.policy._until == {}  # no "this resolver has no DoT" memory
    assert rig.dot.forgotten == [] and rig.dot.close_count == 0  # the connection is left alone
    assert rig.policy.counters["dot_busy"] == 2
    assert rig.policy.last_code == "dot_busy"
    assert [entry["event"] for entry in logs] == ["dot_busy"]  # logged once per transition, like the others


async def test_t064_busy_log_comes_again_after_a_success() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotBusyError()
    with capture_logs() as logs:
        await rig.ask()
        del rig.dot.outcomes[A_ADDR]
        assert ips(await rig.ask()) == ["198.51.100.1"]  # the resolver answered: the transition is over
        rig.dot.outcomes[A_ADDR] = DotBusyError()
        await rig.ask()
    assert [entry["event"] for entry in logs] == ["dot_busy", "dot_busy"]
    assert rig.policy.counters["dot_busy"] == 2


async def test_t064_a_real_connect_error_still_falls_back_next_to_a_busy_one() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotConnectError("dot_connect_failed")
    assert ips(await rig.ask()) == ["198.51.100.2"]  # clear text to the same address answered this query
    assert A_ADDR in rig.policy._until  # and the cooldown started: unchanged behaviour


async def test_t064_busy_in_strict_mode_is_servfail_for_an_ordinary_name() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotBusyError()
    reply = await rig.ask()
    assert reply.header.rcode == RCODE.SERVFAIL
    assert rig.calls == [("dot", A_ADDR, 853)]  # strict never uses port 53 for an ordinary name
    assert rig.policy.counters["dot_busy"] == 1
    assert rig.policy.counters["dot_nt6_fallback"] == 0


async def test_t064_busy_in_strict_mode_keeps_the_clear_text_path_for_nt6_names() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotBusyError()
    reply = await rig.ask(reason="nt6")
    assert ips(reply) == ["198.51.100.2"]  # exempt by design: the OGK server and emergency names stay reachable
    assert rig.calls == [("dot", A_ADDR, 853), ("udp", A_ADDR, 53)]
    assert rig.policy.counters["dot_busy"] == 1
    assert rig.policy.counters["dot_nt6_fallback"] == 1


class _SlowDot(DotUpstream):
    """A real `DotUpstream` (real queue, lock and budgets) whose resolver is only SLOW: it answers every query."""

    def __init__(self, delay: float, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.delay = delay
        self.sent = 0

    async def _locked_exchange(self, endpoint: object, job: object) -> DNSRecord:
        self.sent += 1
        await asyncio.sleep(self.delay)
        return job.wire.reply()  # type: ignore[attr-defined, no-any-return]


async def test_t064_a_slow_resolver_under_load_causes_no_clear_text_and_no_cooldown() -> None:
    calls: list[Call] = []
    udp = FakeUdp(calls)
    clock = FakeClock()
    slow = _SlowDot(0.04, clock=clock, queue_timeout=0.1, exchange_timeout=1.0)
    policy = DotPolicyUpstream(
        dot=slow, udp=udp, servers=[A_ADDR], mode="opportunistic", strict_server=None, clock=clock
    )
    replies = await asyncio.gather(*(policy(make_ctx(f"q{i}.example.test")) for i in range(12)))
    answered = [r for r in replies if r.header.rcode == RCODE.NOERROR]
    failed = [r for r in replies if r.header.rcode == RCODE.SERVFAIL]
    assert [kind for kind, _, _ in calls if kind == "udp"] == []  # ZERO clear text while DoT is merely slow
    assert answered and failed  # the first ones were served, the ones queued too long got SERVFAIL
    assert len(answered) == slow.sent  # nothing that was sent was lost
    assert policy._until == {}  # no cooldown: the resolver speaks DoT, it is just busy
    assert policy.counters["dot_busy"] == len(failed)


# ---------------------------------------------------------------- T-064 round 5: strict needs pins


def test_t064_strict_mode_is_refused_when_the_dot_upstream_has_no_pins() -> None:
    dot = FakeDot([])
    dot.has_pins = False
    with pytest.raises(ValueError, match="dot_pins_missing"):
        DotPolicyUpstream(
            dot=dot, udp=FakeUdp([]), servers=[A_ADDR], mode="strict", strict_server=A_ADDR, clock=FakeClock()
        )


@pytest.mark.parametrize(("mode", "has_pins"), [("opportunistic", False), ("opportunistic", True), ("strict", True)])
def test_t064_the_pin_rule_does_not_block_valid_combinations(mode: str, has_pins: bool) -> None:
    dot = FakeDot([])
    dot.has_pins = has_pins
    DotPolicyUpstream(
        dot=dot,
        udp=FakeUdp([]),
        servers=[A_ADDR],
        mode=mode,  # type: ignore[arg-type]
        strict_server=A_ADDR if mode == "strict" else None,
        clock=FakeClock(),
    )
