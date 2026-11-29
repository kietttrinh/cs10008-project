from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest
from ogk_core.domain import policy
from ogk_core.domain.policy import Decision, Rule, Verdict
from ogk_core.domain.schedule import Schedule


@pytest.mark.parametrize("reason", ["", " \t"])
def test_nt4_block_decision_requires_reason(reason):
    with pytest.raises(ValueError, match="reason_code"):
        Decision(Verdict.BLOCK, reason, "Parent", "policy-1")


@pytest.mark.parametrize("set_by", ["", " \t"])
def test_nt4_limit_decision_requires_set_by(set_by):
    with pytest.raises(ValueError, match="set_by"):
        Decision(Verdict.LIMIT, "budget_limited", set_by, "policy-1")


def test_allow_decision_can_omit_parent_and_is_frozen():
    decision = Decision(Verdict.ALLOW, "no_rule", "", "policy-1")
    assert decision.set_by == ""
    with pytest.raises(FrozenInstanceError):
        decision.verdict = Verdict.BLOCK


def app_rule(*, sha256=None, exe_name="notes.exe", verdict=Verdict.BLOCK, category="tools", rule_id="app-1"):
    return policy.AppRule(rule_id, category, verdict, "Rule parent", sha256=sha256, exe_name=exe_name)


def domain_rule(suffix, *, verdict=Verdict.BLOCK, category="games"):
    return policy.DomainRule(suffix, category, verdict, "Rule parent", suffix=suffix)


def test_f2_1_renamed_exe_matched_by_hash():
    process = policy.ProcessInfo("renamed.exe", "A" * 64)
    assert process.sha256 == "a" * 64
    assert app_rule(sha256="A" * 64).matches(process)


def test_f2_1_name_rule_used_when_hash_unknown():
    process = policy.ProcessInfo("NOTES.EXE", None)
    assert app_rule().matches(process)
    assert not app_rule(sha256="a" * 64).matches(process)


def test_f2_1_rule_with_hash_ignores_name_when_hash_differs():
    process = policy.ProcessInfo("notes.exe", "b" * 64)
    assert not app_rule(sha256="a" * 64).matches(process)


def test_f2_3_domain_rule_matches_subdomain_not_lookalike():
    rule = domain_rule("Game.Example.")
    assert rule.matches("game.example")
    assert rule.matches("WWW.GAME.EXAMPLE.")
    assert not rule.matches("evilgame.example")


def test_registry_new_kind_without_editing_parser():
    class ExtensionRule(Rule):
        def matches(self, subject):
            return subject == self.rule_id

    def factory(data, *, set_by):
        return ExtensionRule(data["name"], data["category"], Verdict.BLOCK, set_by)

    registry = policy.RuleRegistry()
    registry.register("extension", factory)
    rule = registry.create("extension", {"name": "chosen", "category": "tools"}, set_by="Parent")
    assert isinstance(rule, ExtensionRule)
    assert rule.matches("chosen")
    assert rule.set_by == "Parent"
    with pytest.raises(KeyError) as error:
        registry.create("missing", {}, set_by="Parent")
    assert isinstance(error.value, policy.UnknownRuleKind)


def test_registry_default_factories_build_rules_from_wire_fields():
    registry = policy.DEFAULT_RULE_REGISTRY
    app = registry.create("app", {"name": "notes.exe", "category": "tools", "verdict": "block"}, set_by="Parent")
    domain = registry.create(
        "domain", {"suffix": "game.example", "category": "games", "verdict": "limit"}, set_by="Parent"
    )
    assert isinstance(app, policy.AppRule)
    assert app.matches(policy.ProcessInfo("notes.exe", None))
    assert app.verdict is Verdict.BLOCK
    assert isinstance(domain, policy.DomainRule)
    assert domain.matches("www.game.example")
    assert domain.verdict is Verdict.LIMIT


@pytest.mark.parametrize("exe_name", ["", "bin/notes.exe", r"C:\bin\notes.exe"])
def test_process_info_requires_a_file_name(exe_name):
    with pytest.raises(ValueError, match="exe_name"):
        policy.ProcessInfo(exe_name, None)


@pytest.fixture
def make_policy():
    def build(**changes):
        fields = {
            "policy_id": "policy-1",
            "child_id": "child-1",
            "version": 1,
            "issued_at": datetime(2026, 11, 27, tzinfo=UTC),
            "expires_at": datetime(2026, 12, 1, tzinfo=UTC),
            "tz": ZoneInfo("UTC"),
            "quota_min_weekday": 90,
            "quota_min_weekend": 150,
            "schedule_weekday": Schedule.all_closed().with_slot(4, 40, True),
            "schedule_weekend": Schedule.all_closed(),
            "budgets": {"games": 45, "education": None},
            "app_rules": (),
            "domain_rules": (),
            "category_verdicts": {},
            "safesearch": "strict",
            "set_by_display": "Policy parent",
            "set_by_at": datetime(2026, 11, 26, tzinfo=UTC),
        }
        return policy.Policy(**(fields | changes))

    return build


class Budgets:
    def __init__(self, **minutes):
        self.minutes = minutes

    def is_exhausted(self, category):
        return self.minutes_left(category) == 0

    def minutes_left(self, category):
        return self.minutes.get(category)


def test_f2_1_hash_rule_beats_name_rule(make_policy):
    rules = (
        app_rule(category="name", verdict=Verdict.ALLOW),
        app_rule(sha256="a" * 64, category="first_hash"),
        app_rule(sha256="A" * 64, category="second_hash", verdict=Verdict.ALLOW),
    )
    configured = make_policy(app_rules=rules)
    assert configured.evaluate_app(policy.ProcessInfo("notes.exe", "a" * 64)) == Decision(
        Verdict.BLOCK, "app_blocked", "Rule parent", "policy-1", "first_hash"
    )
    fallback = configured.evaluate_app(policy.ProcessInfo("NOTES.EXE", None))
    assert (fallback.verdict, fallback.category) == (Verdict.ALLOW, "name")


def test_app_category_fallback_and_explicit_allow(make_policy):
    configured = make_policy(
        app_rules=(
            app_rule(category="uncategorized", verdict=Verdict.ALLOW),
            app_rule(category="uncategorized", verdict=Verdict.BLOCK),
        ),
        category_verdicts={"uncategorized": Verdict.BLOCK},
    )
    assert configured.evaluate_app(policy.ProcessInfo("other.exe", None)) == Decision(
        Verdict.BLOCK, "category_blocked", "Policy parent", "policy-1"
    )
    allowed = configured.evaluate_app(policy.ProcessInfo("notes.exe", None))
    assert (allowed.verdict, allowed.set_by) == (Verdict.ALLOW, "Rule parent")


def test_f2_3_explicit_allow_under_blocked_parent(make_policy):
    configured = make_policy(
        domain_rules=(
            domain_rule("safe.game.example", verdict=Verdict.ALLOW),
            domain_rule("game.example"),
            domain_rule("restricted.safe.game.example"),
        ),
        category_verdicts={"games": Verdict.BLOCK},
    )
    trie = configured.domain_trie()
    assert trie.longest_match("www.safe.game.example")["verdict"] == "allow"
    assert trie.longest_match("game.example")["verdict"] == "block"
    assert trie.longest_match("restricted.safe.game.example")["verdict"] == "block"
    assert configured.evaluate_domain("www.safe.game.example").verdict is Verdict.ALLOW
    assert configured.evaluate_domain("WWW.GAME.EXAMPLE.") == Decision(
        Verdict.BLOCK, "domain_blocked", "Rule parent", "policy-1", "games"
    )


def test_domain_without_rule_is_allowed(make_policy):
    configured = make_policy(
        domain_rules=(domain_rule("game.example"),),
        category_verdicts={"uncategorized": Verdict.BLOCK},
    )
    decision = configured.evaluate_domain("evilgame.example", Budgets(uncategorized=0))
    assert (decision.verdict, decision.reason_code, decision.category) == (Verdict.ALLOW, "no_rule", "uncategorized")


def test_f1_6_budget_exhausted_blocks_only_that_category(make_policy):
    configured = make_policy(
        app_rules=(
            app_rule(exe_name="game.exe", category="games", verdict=Verdict.ALLOW),
            app_rule(exe_name="learn.exe", category="education", verdict=Verdict.ALLOW),
        ),
        domain_rules=(domain_rule("game.example", verdict=Verdict.LIMIT),),
    )
    budgets = Budgets(games=0, education=None)
    expected = Decision(Verdict.BLOCK, "budget_exhausted", "Policy parent", "policy-1", "games")
    assert configured.evaluate_app(policy.ProcessInfo("game.exe", None), budgets) == expected
    assert configured.evaluate_domain("game.example", budgets) == expected
    assert configured.evaluate_app(policy.ProcessInfo("learn.exe", None), budgets).verdict is Verdict.ALLOW


def test_f1_6_rule_block_keeps_its_own_reason_when_budget_is_also_exhausted(make_policy):
    """A parent's explicit block must stay "app_blocked": the child sees WHO blocked it, not a budget message."""
    configured = make_policy(
        app_rules=(app_rule(exe_name="game.exe", category="games", verdict=Verdict.BLOCK),),
        domain_rules=(domain_rule("game.example", verdict=Verdict.BLOCK),),
    )
    budgets = Budgets(games=0)
    assert configured.evaluate_app(policy.ProcessInfo("game.exe", None), budgets).reason_code == "app_blocked"
    assert configured.evaluate_domain("game.example", budgets).reason_code == "domain_blocked"


def test_f1_6_limit_reports_minutes_left(make_policy):
    configured = make_policy(
        app_rules=(app_rule(verdict=Verdict.LIMIT),),
        domain_rules=(domain_rule("game.example", verdict=Verdict.LIMIT),),
    )
    budgets = Budgets(tools=12, games=24)
    assert configured.evaluate_app(policy.ProcessInfo("notes.exe", None), budgets) == Decision(
        Verdict.LIMIT, "budget_limited", "Rule parent", "policy-1", "tools", minutes=12
    )
    assert configured.evaluate_domain("game.example", budgets) == Decision(
        Verdict.LIMIT, "budget_limited", "Rule parent", "policy-1", "games", minutes=24
    )
    assert configured.evaluate_domain("game.example").minutes is None


def test_f1_2_policy_tz_not_system_tz(make_policy):
    utc_policy = make_policy()
    vietnam_policy = replace(utc_policy, tz=ZoneInfo("Asia/Ho_Chi_Minh"))
    instant = datetime(2026, 11, 27, 20, 15, tzinfo=UTC)
    utc_local = utc_policy.local(instant)
    vietnam_local = vietnam_policy.local(instant)
    assert (utc_local.weekday(), utc_local.hour) == (4, 20)
    assert (vietnam_local.weekday(), vietnam_local.hour) == (5, 3)
    assert utc_policy.schedule_for(utc_local).is_open_at(utc_local)
    assert not vietnam_policy.schedule_for(vietnam_local).is_open_at(vietnam_local)
    with pytest.raises(ValueError, match="timezone"):
        utc_policy.local(instant.replace(tzinfo=None))


@pytest.mark.parametrize(("day", "weekend"), [(27, False), (28, True), (29, True)])
def test_f1_2_weekend_uses_weekend_schedule_and_quota(make_policy, day, weekend):
    configured = make_policy()
    local_dt = configured.local(datetime(2026, 11, day, tzinfo=UTC))
    assert configured.is_weekend(local_dt) is weekend
    assert configured.schedule_for(local_dt) is (
        configured.schedule_weekend if weekend else configured.schedule_weekday
    )
    assert configured.quota_sec_for(local_dt) == (9000 if weekend else 5400)


def test_domain_trie_only_blocked_entries_and_exhausted_budget(make_policy):
    configured = make_policy(
        domain_rules=(
            domain_rule("blocked.example"),
            domain_rule("category.example", verdict=Verdict.LIMIT, category="social"),
            domain_rule("allowed.example", verdict=Verdict.ALLOW, category="education"),
            domain_rule("limited.example", verdict=Verdict.LIMIT),
        ),
        category_verdicts={"social": Verdict.BLOCK},
    )
    normal = configured.domain_trie()
    exhausted = configured.domain_trie(frozenset({"games"}))
    assert normal.longest_match("blocked.example") == {
        "verdict": "block",
        "category": "games",
        "set_by": "Rule parent",
        "reason_code": "domain_blocked",
    }
    assert normal.longest_match("category.example") == {
        "verdict": "block",
        "category": "social",
        "set_by": "Policy parent",
        "reason_code": "category_blocked",
    }
    assert normal.longest_match("allowed.example") is None
    assert normal.longest_match("limited.example") is None
    assert exhausted.longest_match("limited.example") == {
        "verdict": "block",
        "category": "games",
        "set_by": "Policy parent",
        "reason_code": "budget_exhausted",
    }
    assert exhausted.longest_match("blocked.example") == normal.longest_match("blocked.example")
    normal.add("injected.example", {})
    assert configured.domain_trie().longest_match("injected.example") is None


def test_policy_copies_collections_and_normalizes_timestamps(make_policy):
    rules = [app_rule()]
    budgets = {"games": 45}
    verdicts = {"uncategorized": Verdict.BLOCK}
    issued_at = datetime(2026, 11, 27, 1, tzinfo=timezone(timedelta(hours=1)))
    configured = make_policy(app_rules=rules, budgets=budgets, category_verdicts=verdicts, issued_at=issued_at)
    rules.clear()
    budgets.clear()
    verdicts.clear()
    assert configured.issued_at.isoformat() == "2026-11-27T00:00:00+00:00"
    assert configured.budgets == {"games": 45}
    assert configured.evaluate_app(policy.ProcessInfo("notes.exe", None)).reason_code == "app_blocked"
    assert configured.evaluate_app(policy.ProcessInfo("other.exe", None)).reason_code == "category_blocked"
    with pytest.raises(TypeError):
        configured.budgets["games"] = 99
    with pytest.raises(FrozenInstanceError):
        configured.version = 2


@pytest.mark.parametrize("tz", [None, ZoneInfo("Asia/Ho_Chi_Minh")])
def test_safe_default_policy_keeps_content_settings_without_time_locks(tz: ZoneInfo | None) -> None:
    now = datetime(2028, 2, 29, 18, tzinfo=UTC)
    default = policy.safe_default_policy(child_id="child-1", now=now, tz=tz)

    assert (default.policy_id, default.child_id, default.version) == ("safe-default", "child-1", 0)
    assert (default.issued_at, default.set_by_at, default.set_by_display) == (now, now, "OGK")
    assert default.expires_at == datetime(2128, 2, 29, 18, tzinfo=UTC)
    assert default.tz == (tz or ZoneInfo("UTC"))
    assert default.safesearch == "strict"
    assert default.category_verdicts == {"adult": Verdict.BLOCK}
    assert not default.budgets
    assert not default.app_rules
    assert not default.domain_rules
    assert not default.domain_trie().root
    for day in (26, 28):  # Saturday and Monday in the policy's time zone.
        local = default.local(datetime(2028, 2, day, 12, tzinfo=UTC))
        assert default.schedule_for(local) == Schedule.all_open()
        assert default.quota_sec_for(local) == 86400
