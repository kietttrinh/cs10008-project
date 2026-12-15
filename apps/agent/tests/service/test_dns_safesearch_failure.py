"""Owner: SV-Client · Task: T-064 — SafeSearch must pass an upstream failure on instead of hiding it.

Before the fix, a failed lookup of the SafeSearch target (for example SERVFAIL because DNS-over-TLS strict mode
could not reach its resolver) became a NOERROR answer with only a CNAME and no address. The client could not tell
that something had failed. These tests use a synthetic mapping under `.test`, never a real search engine name.
"""

from __future__ import annotations

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from ogk_agent.modules.dns_guard.pipeline import Ctx, Pipeline, SafeSearchFilter

SOURCE = "safe-search.example.test"
TARGET = "restricted.example.test"


@pytest.fixture(autouse=True)
def synthetic_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the real map for the test, so no real search engine name is involved."""
    monkeypatch.setattr(SafeSearchFilter, "MAP", {SOURCE: TARGET})


async def run_pipeline(rcode: int) -> DNSRecord:
    """Run a real Pipeline whose terminal answers the TARGET with `rcode` (the filter resolves it via the terminal)."""

    async def terminal(ctx: Ctx) -> DNSRecord:
        # Only the SafeSearch filter's own lookup of the TARGET reaches the terminal: the filter answers the
        # original name itself. This proves the failure really came from that lookup.
        assert ctx.qname == TARGET + "."
        reply = ctx.req.reply()
        reply.header.rcode = rcode
        if rcode == RCODE.NOERROR:
            reply.add_answer(RR(ctx.qname, QTYPE.A, rdata=A("192.0.2.10"), ttl=60))
        return reply

    pipeline = Pipeline([SafeSearchFilter(terminal)], terminal)
    return await pipeline.run(DNSRecord.question(SOURCE))


async def test_t064_safesearch_servfail_through_full_pipeline() -> None:
    reply = await run_pipeline(RCODE.SERVFAIL)
    assert reply.header.rcode == RCODE.SERVFAIL
    assert not reply.rr, "a failed lookup must not carry a CNAME or any other answer"


async def test_t064_safesearch_nxdomain_stays_nxdomain() -> None:
    reply = await run_pipeline(RCODE.NXDOMAIN)
    assert reply.header.rcode == RCODE.NXDOMAIN
    assert not reply.rr


async def test_t064_safesearch_success_is_unchanged() -> None:
    reply = await run_pipeline(RCODE.NOERROR)
    assert reply.header.rcode == RCODE.NOERROR
    assert [QTYPE[rr.rtype] for rr in reply.rr] == ["CNAME", "A"]
    assert str(reply.rr[0].rdata).rstrip(".") == TARGET
    assert str(reply.rr[1].rdata) == "192.0.2.10"


async def test_t064_safesearch_failure_keeps_the_clients_question_and_id() -> None:
    request = DNSRecord.question(SOURCE)
    request.header.id = 777

    async def terminal(ctx: Ctx) -> DNSRecord:
        assert ctx.qname == TARGET + "."
        reply = ctx.req.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply

    reply = await Pipeline([SafeSearchFilter(terminal)], terminal).run(request)
    assert reply.header.id == 777
    assert str(reply.q.qname).rstrip(".") == SOURCE
