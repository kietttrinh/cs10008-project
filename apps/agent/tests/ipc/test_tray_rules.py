"""The "My parents' rules" reply: what it says, whom it answers, and when it stays silent.

Owner: SV-Client · Task: T-115
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from ogk_agent.ipc.tray_rules import MAX_APPS, MAX_SITES, rules_summary
from ogk_agent.service import agent as agent_module
from ogk_agent.service.bus_messages import QuotaWarning
from ogk_core.domain.policy import AppRule, DomainRule, Policy, Verdict, safe_default_policy
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol import ipc
from structlog.testing import capture_logs

from apps.agent.tests.modules.test_tray_bridge import CHILD, Harness

NOW = datetime(2026, 12, 27, 9, 0, tzinfo=UTC)


def app(name: str, category: str, verdict: Verdict) -> AppRule:
    return AppRule(f"app:{name}", category, verdict, "Mẹ", None, name)


def site(name: str, category: str, verdict: Verdict) -> DomainRule:
    return DomainRule(f"domain:{name}", category, verdict, "Mẹ", name)


def policy(**changes: object) -> Policy:
    base = replace(
        safe_default_policy(child_id="child", now=NOW),
        version=4,
        quota_min_weekday=90,
        quota_min_weekend=150,
        schedule_weekday=Schedule.night_lock(),
        budgets={"games": 45, "education": None},
        category_verdicts={"social": Verdict.BLOCK, "games": Verdict.LIMIT},
        safesearch="moderate",
        set_by_display="Mẹ",
        domain_rules=(),
        app_rules=(),
    )
    return replace(base, **changes)  # type: ignore[arg-type]


def rows(items: list[ipc.RuleItemView]) -> list[tuple[str, str, str]]:
    return [(item.subject, item.category, item.verdict) for item in items]


# ------------------------------------------------------------------ the message


def test_nt5_every_field_comes_from_the_signed_policy() -> None:
    report = rules_summary(policy())
    assert report == ipc.RulesSummary(
        quota_weekday_min=90,
        quota_weekend_min=150,
        weekday_b64=Schedule.night_lock().to_b64(),
        weekend_b64=Schedule.all_open().to_b64(),
        category_budgets={"games": 45, "education": None},
        category_verdicts={"social": "block", "games": "limit"},
        safesearch="moderate",
        set_by="Mẹ",
        updated_at=NOW,
    )
    assert ipc.parse_from_service(ipc.frame(report)[4:]) == report


def test_nt5_lists_blocked_first_and_each_rule_once() -> None:
    report = rules_summary(
        policy(
            app_rules=(
                app("word.exe", "education", Verdict.ALLOW),
                app("Game.exe", "games", Verdict.BLOCK),
                app("game.exe", "games", Verdict.BLOCK),  # the same program by another hash
            ),
            domain_rules=(
                site("school.example", "education", Verdict.ALLOW),
                site("play.example", "games", Verdict.LIMIT),
                site("blocked-1.example", "games", Verdict.BLOCK),
            ),
        )
    )
    assert rows(report.apps) == [("game.exe", "games", "block"), ("word.exe", "education", "allow")]
    assert rows(report.sites) == [
        ("blocked-1.example", "games", "block"),
        ("play.example", "games", "limit"),
        ("school.example", "education", "allow"),
    ]
    assert (report.apps_hidden, report.sites_hidden) == (0, 0)


def test_nt4_a_limited_site_of_a_blocked_category_is_shown_as_blocked() -> None:
    rules = policy(domain_rules=(site("chat.example", "social", Verdict.LIMIT),))
    assert rules.evaluate_domain("chat.example").verdict == Verdict.BLOCK
    assert rows(rules_summary(rules).sites) == [("chat.example", "social", "block")]


def test_nt5_adult_names_are_counted_but_never_sent() -> None:
    report = rules_summary(
        policy(
            category_verdicts={"adult": Verdict.BLOCK},
            app_rules=(app("adult-app.exe", "adult", Verdict.BLOCK),),
            domain_rules=(site("adult-1.example", "adult", Verdict.BLOCK), site("a.example", "games", Verdict.BLOCK)),
        )
    )
    assert "adult-" not in ipc.frame(report)[4:].decode("utf-8")
    assert report.category_verdicts["adult"] == "block"  # the child still learns that the group is blocked
    assert rows(report.sites) == [("a.example", "games", "block")]
    assert (report.apps_hidden, report.sites_hidden) == (1, 1)


@pytest.mark.parametrize("adult_first", [True, False])
def test_nt5_one_adult_rule_hides_the_name_everywhere(adult_first: bool) -> None:
    apps = [app("secret.exe", "adult", Verdict.BLOCK), app("Secret.exe", "games", Verdict.ALLOW)]
    sites = [site("secret.example", "adult", Verdict.BLOCK), site("secret.example", "games", Verdict.ALLOW)]
    if not adult_first:
        apps.reverse()
        sites.reverse()
    report = rules_summary(policy(app_rules=tuple(apps), domain_rules=tuple(sites)))
    assert "secret" not in ipc.frame(report)[4:].decode("utf-8").lower()
    assert (report.apps_hidden, report.sites_hidden) == (1, 1)


def test_nt5_a_subdomain_does_not_reveal_a_hidden_site() -> None:
    names = ("help.secret.example", "notsecret.example")  # only the first one lies under the hidden site
    allowed = tuple(site(name, "education", Verdict.ALLOW) for name in names)
    report = rules_summary(policy(domain_rules=(*allowed, site("secret.example", "adult", Verdict.BLOCK))))
    assert rows(report.sites) == [("notsecret.example", "education", "allow")]
    assert report.sites_hidden == 2


def test_nt4_conflicting_rules_of_one_name_become_one_row() -> None:
    """A by-hash block stays when a parent allows the name; for a site the last rule decides."""
    rules = policy(
        app_rules=(app("game.exe", "games", Verdict.BLOCK), app("game.exe", "uncategorized", Verdict.ALLOW)),
        domain_rules=(site("play.example", "games", Verdict.BLOCK), site("play.example", "games", Verdict.ALLOW)),
    )
    report = rules_summary(rules)
    assert rows(report.apps) == [("game.exe", "games", "block")]
    assert rows(report.sites) == [("play.example", "games", "allow")]
    assert rules.evaluate_domain("play.example").verdict == Verdict.ALLOW


def test_nt5_a_name_that_grows_when_compared_is_sent_as_written() -> None:
    name = "ß" * 251 + ".exe"  # 255 characters; its case-folded form has 506
    assert rules_summary(policy(app_rules=(app(name, "games", Verdict.BLOCK),))).apps[0].subject == name


def test_nt1_allowed_rows_are_given_up_before_blocked_ones() -> None:
    apps = tuple(app(f"{index:03}" + "界" * 252, "games", Verdict.ALLOW) for index in range(MAX_APPS))
    sites = tuple(site(f"{index:03}" + "x" * 240, "games", Verdict.BLOCK) for index in range(MAX_SITES))
    report = rules_summary(policy(app_rules=apps, domain_rules=sites))
    assert len(report.sites) == MAX_SITES and report.sites_hidden == 0
    assert 0 < len(report.apps) < MAX_APPS
    assert len(ipc.frame(report)) - 4 <= ipc.MAX_FRAME


def test_nt5_more_rules_than_the_message_holds_are_counted() -> None:
    allowed = tuple(site(f"a{index:03}.example", "games", Verdict.ALLOW) for index in range(MAX_SITES))
    blocked = site("z.example", "games", Verdict.BLOCK)
    apps = tuple(app(f"p{index:03}.exe", "games", Verdict.BLOCK) for index in range(MAX_APPS + 5))
    report = rules_summary(policy(domain_rules=(*allowed, blocked), app_rules=apps))
    assert len(report.sites) == MAX_SITES and report.sites_hidden == 1
    assert report.sites[0].subject == "z.example"
    assert len(report.apps) == MAX_APPS and report.apps_hidden == 5


def test_nt1_very_long_names_still_fit_one_frame() -> None:
    apps = tuple(app(f"{index:03}" + "界" * 252, "games", Verdict.BLOCK) for index in range(MAX_APPS))
    sites = tuple(site(f"{index:03}" + "x" * 250, "games", Verdict.BLOCK) for index in range(MAX_SITES))
    report = rules_summary(policy(app_rules=apps, domain_rules=sites))
    assert len(ipc.frame(report)) - 4 <= ipc.MAX_FRAME
    assert len(report.apps) + report.apps_hidden == MAX_APPS
    assert len(report.sites) + report.sites_hidden == MAX_SITES
    assert report.apps and report.sites


# ------------------------------------------------------------------ the conversation


async def ask(tmp_path: Path, rules: Callable[[int], Policy | None], *queries: str, wait: float = 0.0) -> list[object]:
    """Send the queries from one tray and return the answers; the last one is always the marker."""
    h = Harness(tmp_path, rules=rules)
    await h.bridge.start()
    try:
        client = await h.tray()
        for view in queries:
            client.client_send_message(ipc.QueryView(view=view))  # type: ignore[arg-type]
            for _ in range(20):
                await asyncio.sleep(0)
            h.clock.advance(wait)
        await h.bus.publish(QuotaWarning(1))
        got: list[object] = []
        while not got or got[-1] != ipc.Warn(minutes_left=1):
            got.append(await client.next_message())
        assert not client.closed.is_set()
        return got[:-1]
    finally:
        await h.bridge.stop()


async def test_nt5_a_rules_query_is_answered_for_the_session_that_asks(tmp_path: Path) -> None:
    asked: list[int] = []

    def rules(session_id: int) -> Policy:
        asked.append(session_id)
        return policy()

    assert await ask(tmp_path, rules, "rules") == [rules_summary(policy())]
    assert asked == [CHILD]


async def test_nt5_nothing_is_said_when_there_are_no_parent_rules(tmp_path: Path) -> None:
    assert await ask(tmp_path, lambda _session: None, "rules") == []


async def test_nt1_a_tray_that_keeps_asking_is_answered_once_per_interval(tmp_path: Path) -> None:
    def rules(_session: int) -> Policy:
        return policy()

    assert len(await ask(tmp_path, rules, "rules", "rules", "rules")) == 1
    assert len(await ask(tmp_path, rules, "rules", "rules", wait=5.0)) == 2


async def test_nt5_rules_and_today_have_separate_intervals(tmp_path: Path) -> None:
    got = await ask(tmp_path, lambda _session: policy(), "today", "rules")
    assert [type(message) for message in got] == [ipc.TodayReport, ipc.RulesSummary]


async def test_nt1_a_policy_that_cannot_be_sent_keeps_the_connection(tmp_path: Path) -> None:
    broken = policy(budgets={"Not a key": 5})
    with capture_logs() as logs:
        assert await ask(tmp_path, lambda _session: broken, "rules") == []
    entry = next(entry for entry in logs if entry["event"] == "pipe_rules_unavailable")
    assert set(entry) == {"event", "log_level", "error_type"}  # a code only, never the rule


# ------------------------------------------------------------------ the production source


@pytest.mark.parametrize(("version", "shown"), [(0, False), (1, True)])
def test_nt5_the_built_in_default_is_not_a_parents_rule(version: int, shown: bool) -> None:
    current = replace(policy(), version=version)
    assert (agent_module._parent_rules(lambda _session: current)(CHILD) is current) is shown
    assert agent_module._parent_rules(lambda _session: None)(CHILD) is None
