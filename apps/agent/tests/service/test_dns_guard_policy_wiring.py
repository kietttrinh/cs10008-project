"""Send DNS queries to the real guard after policy and budget events.

Owner: SV-Client · Task: T-010
"""

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from dnslib import DNSRecord
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Verdict
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import BudgetsChanged, PolicyActivated
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.policy import DomainRule, Policy, safe_default_policy
from ogk_core.domain.policy import Verdict as RuleVerdict
from ogk_core.domain.policy_parser import parse_policy_body

from apps.agent.tests.modules.test_policy_engine import policy_body
from apps.agent.tests.service.test_dns_guard_module import (
    ALLOW,
    BLOCK,
    HOST,
    Upstream,
    answer_of,
    ask,
    block_rules,
    make_ctx,
    running,
)


def make_policy(*rules: DomainRule) -> Policy:
    """Use the policy fixture's body so the DNS tests share its valid settings."""
    body = policy_body(FakeClock().wall()) | {"budgets": [{"category": "games", "minutes": 45}]}
    return replace(parse_policy_body(body), domain_rules=rules)


def make_guard(tmp_path: Path, bus: EventBus, on_block: Callable[[str, Verdict], None]) -> DnsGuard:
    return DnsGuard(
        bus,
        make_ctx(tmp_path),
        upstream=Upstream(),
        listen=((HOST, 0),),
        allowlist=("school.example",),
        on_block=on_block,
    )


async def pipeline_answer(guard: DnsGuard, name: str) -> str:
    """Send a DNS query through the whole filter chain without binding a socket."""
    reply = await guard._pipeline.run(DNSRecord.question(name))
    assert len(reply.rr) == 1
    return str(reply.rr[0].rdata)


async def test_f2_3_new_policy_blocks_domain_on_next_query(tmp_path: Path) -> None:
    bus = EventBus()
    blocks: list[Verdict] = []

    def record(name: str, verdict: Verdict) -> None:
        blocks.append(verdict)

    guard = make_guard(tmp_path, bus, record)
    policy = make_policy(
        DomainRule("blocked", "games", RuleVerdict.BLOCK, "Parent", suffix="blocked-1.example"),
        DomainRule("school", "games", RuleVerdict.BLOCK, "Parent", suffix="school.example"),
    )
    async with running(guard) as port:
        assert answer_of(await ask(port, "blocked-1.example")) == ALLOW
        await bus.publish(PolicyActivated(policy))
        assert answer_of(await ask(port, "blocked-1.example")) == BLOCK
        assert answer_of(await ask(port, "www.blocked-1.example")) == BLOCK
        assert answer_of(await ask(port, "school.example")) == ALLOW
    assert blocks == [Verdict(True, "domain_blocked", "Parent")] * 2


async def test_f1_6_budget_exhausted_blocks_games_domain_via_bus(tmp_path: Path) -> None:
    bus = EventBus()
    blocks: list[Verdict] = []

    def record(name: str, verdict: Verdict) -> None:
        blocks.append(verdict)

    guard = make_guard(tmp_path, bus, record)
    policy = make_policy(
        DomainRule("game", "games", RuleVerdict.LIMIT, "Parent", suffix="games.example"),
    )
    async with running(guard) as port:
        await bus.publish(PolicyActivated(policy))
        assert answer_of(await ask(port, "games.example")) == ALLOW
        await bus.publish(BudgetsChanged(frozenset({"games"})))
        assert answer_of(await ask(port, "games.example")) == BLOCK
        await bus.publish(BudgetsChanged(frozenset()))
        assert answer_of(await ask(port, "games.example")) == ALLOW
    assert blocks == [Verdict(True, "budget_exhausted", "Parent")]


async def test_f2_3_policy_survives_dnsguard_restart(tmp_path: Path) -> None:
    bus = EventBus()
    guard = make_guard(tmp_path, bus, lambda name, verdict: None)
    policy = make_policy(
        DomainRule("game", "games", RuleVerdict.LIMIT, "Parent", suffix="games.example"),
    )
    await bus.publish(BudgetsChanged(frozenset({"games"})))
    await bus.publish(PolicyActivated(policy))
    async with running(guard) as port:
        assert answer_of(await ask(port, "games.example")) == BLOCK
    async with running(guard) as port:
        assert answer_of(await ask(port, "games.example")) == BLOCK


async def test_f1_6_budget_events_update_dns_answers_and_reason_without_socket(tmp_path: Path) -> None:
    bus = EventBus()
    blocks: list[Verdict] = []

    def record(name: str, verdict: Verdict) -> None:
        blocks.append(verdict)

    guard = make_guard(tmp_path, bus, record)
    policy = make_policy(DomainRule("game", "games", RuleVerdict.LIMIT, "Parent", suffix="games.example"))

    await bus.publish(BudgetsChanged(frozenset({"games"})))
    await bus.publish(PolicyActivated(policy))
    assert await pipeline_answer(guard, "www.games.example") == BLOCK[0]
    assert blocks == [Verdict(True, "budget_exhausted", "Parent")]
    await bus.publish(BudgetsChanged(frozenset()))
    assert await pipeline_answer(guard, "www.games.example") == ALLOW[0]


async def test_f2_3_legacy_dns_trie_still_reports_its_category(tmp_path: Path) -> None:
    blocks: list[Verdict] = []

    def record(name: str, verdict: Verdict) -> None:
        blocks.append(verdict)

    guard = make_guard(tmp_path, EventBus(), record)
    guard.apply_rules(block_rules("legacy.example"))
    reply = await guard._pipeline.run(DNSRecord.question("legacy.example"))
    assert [str(record.rdata) for record in reply.rr] == [BLOCK[0]]
    assert blocks == [Verdict(True, "games", "parent")]


@pytest.mark.parametrize("unlimited", [{}, {"games": None}], ids=["removed-budget", "unlimited-budget"])
async def test_f1_6_new_policy_ignores_old_exhaustion(tmp_path: Path, unlimited: dict[str, int | None]) -> None:
    """Removing the daily limit must reopen the site even if an old event arrives again."""
    bus = EventBus()
    guard = make_guard(tmp_path, bus, lambda name, verdict: None)
    limited = replace(
        make_policy(DomainRule("game", "games", RuleVerdict.LIMIT, "Parent", suffix="games.example")),
        version=41,
    )
    unrestricted = replace(limited, version=42, budgets=unlimited)
    exhausted = BudgetsChanged(frozenset({"games"}))

    await bus.publish(PolicyActivated(limited))
    await bus.publish(exhausted)
    assert await pipeline_answer(guard, "games.example") == BLOCK[0]

    await bus.publish(PolicyActivated(unrestricted))
    assert await pipeline_answer(guard, "games.example") == ALLOW[0]
    await bus.publish(exhausted)
    assert await pipeline_answer(guard, "games.example") == ALLOW[0]


async def test_f2_3_out_of_order_activation_keeps_new_policy(tmp_path: Path) -> None:
    """A late activation must leave the newest rules in place for future budget updates."""
    bus = EventBus()
    guard = make_guard(tmp_path, bus, lambda name, verdict: None)
    rule = DomainRule("game", "games", RuleVerdict.LIMIT, "Parent", suffix="games.example")
    newer = replace(make_policy(rule), version=43)
    older = replace(newer, version=42, domain_rules=(replace(rule, verdict=RuleVerdict.BLOCK),))

    await bus.publish(PolicyActivated(newer))
    assert await pipeline_answer(guard, "games.example") == ALLOW[0]
    await bus.publish(PolicyActivated(older))
    assert await pipeline_answer(guard, "games.example") == ALLOW[0]
    await bus.publish(BudgetsChanged(frozenset({"games"})))
    assert await pipeline_answer(guard, "games.example") == BLOCK[0]
    await bus.publish(BudgetsChanged(frozenset()))
    assert await pipeline_answer(guard, "games.example") == ALLOW[0]

    await bus.publish(PolicyActivated(replace(older, version=43)))
    assert await pipeline_answer(guard, "games.example") == BLOCK[0]


async def test_f2_3_late_safe_default_keeps_real_policy(tmp_path: Path) -> None:
    """The start-up fallback must never replace a real policy that already reached DNS."""
    bus = EventBus()
    guard = make_guard(tmp_path, bus, lambda name, verdict: None)
    real = make_policy(DomainRule("game", "games", RuleVerdict.BLOCK, "Parent", suffix="games.example"))
    default = safe_default_policy(child_id=real.child_id, now=real.issued_at)

    await bus.publish(PolicyActivated(real))
    assert await pipeline_answer(guard, "games.example") == BLOCK[0]
    await bus.publish(PolicyActivated(default))
    assert await pipeline_answer(guard, "games.example") == BLOCK[0]
