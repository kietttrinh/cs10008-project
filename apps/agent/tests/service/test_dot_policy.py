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
from datetime import datetime as dt

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from ogk_agent.modules.dns_guard import pipeline
from ogk_agent.modules.dns_guard.dot_policy import DotPolicyUpstream, FailClosedUpstream
from ogk_agent.modules.dns_guard.dot_upstream import DotPinMismatchError, DotTransportError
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
        self.forget_gate: asyncio.Event | None = None
        self.forgotten: list[str] = []

    async def query_server(self, host: str, port: int, query: DNSRecord) -> DNSRecord:
        self.calls.append(("dot", host, port))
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
        self.close_count += 1


class FakeUdp:
    """Stands in for UdpUpstream. `outcomes[address]` is a reply, None (every attempt failed) or missing (= a reply)."""

    def __init__(self, calls: list[Call]) -> None:
        self.calls = calls
        self.outcomes: dict[str, DNSRecord | None] = {}

    async def query_server(self, host: str, port: int, ctx: Ctx) -> DNSRecord | None:
        self.calls.append(("udp", host, port))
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
        rig.dot.outcomes[addr] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
    await rig.ask()
    rig.calls.clear()
    rig.udp.outcomes[A_ADDR] = None
    await rig.ask()
    assert rig.calls == [("udp", A_ADDR, 53), ("dot", B_ADDR, 853)]


async def test_t064_opportunistic_dot_fallback_is_logged_once_per_transition_and_counted() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
    await rig.ask()
    del rig.dot.outcomes[A_ADDR]  # the resolver started to support DoT
    rig.clock.now += 600.0
    rig.calls.clear()
    reply = await rig.ask()
    assert ips(reply) == ["198.51.100.1"]
    assert rig.calls == [("dot", A_ADDR, 853)]


async def test_t064_opportunistic_does_not_treat_nt6_names_specially() -> None:
    rig = Rig([A_ADDR])
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
    with capture_logs() as logs:
        await rig.ask(reason="nt6")
        await rig.ask(reason="nt6")
    assert [entry["event"] for entry in logs] == ["dot_nt6_fallback"]
    assert rig.policy.counters["dot_nt6_fallback"] == 2


async def test_t064_nt6_fallback_with_every_address_failing_is_servfail() -> None:
    rig = Rig([A_ADDR], mode="strict", strict_server=A_ADDR)
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
    rig.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
        raise DotTransportError("dot_timeout")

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
        opp.dot.outcomes[A_ADDR] = DotTransportError("dot_connect_failed")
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
