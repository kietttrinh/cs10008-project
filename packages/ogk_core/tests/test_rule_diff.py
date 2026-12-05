"""Exercise the rules compared for the child's offline log.

Owner: SV-Client · Task: T-075
"""

import ast
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from ogk_core.domain import rule_diff
from ogk_core.domain.policy import AppRule, DomainRule, Policy, Verdict, safe_default_policy
from ogk_core.domain.rule_diff import RulesSnapshot, RulesSnapshotDecodeError, diff_rules
from ogk_core.domain.schedule import Schedule

NOW = datetime(2026, 11, 30, tzinfo=UTC)
HASH = "a" * 64


@pytest.fixture
def policy() -> Policy:
    return replace(safe_default_policy(child_id="child", now=NOW), version=1, quota_min_weekday=90)


def domain(suffix: str, verdict: Verdict = Verdict.BLOCK) -> DomainRule:
    return DomainRule(f"domain:{suffix}", "games", verdict, "Parent", suffix)


def app(name: str, verdict: Verdict = Verdict.BLOCK, sha256: str | None = HASH) -> AppRule:
    return AppRule(f"app:{sha256 or name}", "games", verdict, "Parent", sha256, name)


def test_f4_4_snapshot_round_trips_policy_rules(policy: Policy) -> None:
    policy = replace(
        policy, budgets={"games": 30}, domain_rules=(domain("games.example"),), app_rules=(app("game.exe"),)
    )
    snapshot = RulesSnapshot.from_policy(policy)
    assert RulesSnapshot.from_json(snapshot.to_json()) == snapshot
    raw = json.loads(snapshot.to_json())
    assert raw["schedule"] == ["ffffffffffff"] * 7
    assert raw["apps"][0]["sha256"] == HASH
    assert set(raw) == {
        "quota_weekday",
        "quota_weekend",
        "schedule",
        "budgets",
        "domains",
        "apps",
        "category_verdicts",
        "safesearch",
    }
    assert raw["category_verdicts"] == {"adult": "block"}
    assert raw["safesearch"] == "strict"


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": 1},
        {"quota_weekday": True},
        {"quota_weekend": "100"},
        {"schedule": ["ffffffffffff"] * 6},
        {"schedule": ["ffffffffffff"] * 6 + ["x" * 12]},
        {"budgets": {"games": False}},
        {"domains": [{"suffix": "games.example", "verdict": "block", "extra": 0}]},
        {"apps": [{"name": "game.exe", "sha256": 1, "verdict": "block"}]},
        {"category_verdicts": {"Games": "block"}},
        {"category_verdicts": {"games": "deny"}},
        {"safesearch": "maximum"},
        {"apps": [{"name": "game.exe", "sha256": None, "verdict": "fake"}]},
    ],
)
def test_f4_4_snapshot_strictly_decodes_nested_fields(policy: Policy, changes: dict[str, object]) -> None:
    data = json.loads(RulesSnapshot.from_policy(policy).to_json())
    with pytest.raises(RulesSnapshotDecodeError):
        RulesSnapshot.from_json(json.dumps(data | changes))


def test_f4_4_snapshot_rejects_invalid_json() -> None:
    with pytest.raises(RulesSnapshotDecodeError):
        RulesSnapshot.from_json('{"quota_weekday":')


def test_f4_4_quota_and_budgets_report_minutes(policy: Policy) -> None:
    old = replace(policy, budgets={"games": 30, "video": 10, "study": None})
    new = replace(old, quota_min_weekday=60, quota_min_weekend=120, budgets={"games": 45, "social": 15})
    items = diff_rules(
        RulesSnapshot.from_policy(old), RulesSnapshot.from_policy(new), set_by="Parent", ts=NOW, version=2
    )
    assert [(item.action_code, item.params) for item in items] == [
        ("policy.quota_updated", {"day_type": "weekday", "from_min": 90, "to_min": 60}),
        ("policy.quota_updated", {"day_type": "weekend", "from_min": 1440, "to_min": 120}),
        ("policy.budget_updated", {"category": "games", "from_min": 30, "to_min": 45}),
        ("policy.budget_updated", {"category": "social", "from_min": None, "to_min": 15}),
        ("policy.budget_updated", {"category": "video", "from_min": 10, "to_min": None}),
    ]


def test_nt5_schedule_diff_counts_only_effective_weekday_and_weekend_rows(policy: Policy) -> None:
    weekday = Schedule.all_closed().with_slot(0, 0, True)
    weekend = Schedule.all_closed().with_slot(6, 47, True)
    old = replace(policy, schedule_weekday=weekday, schedule_weekend=weekend)
    weekday = weekday.with_slot(0, 0, False).with_slot(0, 47, True).with_slot(5, 2, True)
    weekend = weekend.with_slot(6, 47, False).with_slot(5, 3, True).with_slot(1, 1, True)
    new = replace(old, schedule_weekday=weekday, schedule_weekend=weekend)
    items = diff_rules(
        RulesSnapshot.from_policy(old), RulesSnapshot.from_policy(new), set_by="Parent", ts=NOW, version=2
    )
    assert [(item.action_code, item.params) for item in items] == [
        ("policy.schedule_updated", {"day": 0, "slots_opened": 1, "slots_closed": 1}),
        ("policy.schedule_updated", {"day": 5, "slots_opened": 1, "slots_closed": 0}),
        ("policy.schedule_updated", {"day": 6, "slots_opened": 0, "slots_closed": 1}),
    ]


def test_f4_4_block_transitions_log_suffixes_and_names_without_hashes(policy: Policy) -> None:
    old = replace(
        policy,
        domain_rules=(domain("gone.example"), domain("new.example", Verdict.ALLOW)),
        app_rules=(app("old.exe"), app("paint.exe", Verdict.ALLOW, None)),
    )
    new = replace(
        old,
        domain_rules=(domain("new.example"), domain("extra.example"), domain("gone.example", Verdict.ALLOW)),
        app_rules=(app("new.exe", sha256="b" * 64), app("paint.exe", sha256=None)),
    )
    items = diff_rules(
        RulesSnapshot.from_policy(old), RulesSnapshot.from_policy(new), set_by="Parent", ts=NOW, version=2
    )
    assert {(item.action_code, item.target) for item in items} == {
        ("policy.domain_blocked", "extra.example"),
        ("policy.domain_blocked", "new.example"),
        ("policy.domain_unblocked", "gone.example"),
        ("policy.app_blocked", "new.exe"),
        ("policy.app_blocked", "paint.exe"),
        ("policy.app_unblocked", "old.exe"),
    }
    assert all(item.params == {} and HASH not in item.model_dump_json() for item in items)


@pytest.mark.parametrize(("before_hash", "after_hash"), [(HASH, "b" * 64), (HASH, None), (None, HASH)])
@pytest.mark.parametrize("other_apps_changed", [False, True])
def test_f4_4_app_block_survives_rule_key_change(
    policy: Policy, before_hash: str | None, after_hash: str | None, other_apps_changed: bool
) -> None:
    before = (app("Game.exe", sha256=before_hash),)
    after = (app("game.EXE", sha256=after_hash),)
    expected = []
    if other_apps_changed:
        before += (app("Old.exe", sha256="c" * 64),)
        after += (app("New.exe", sha256="d" * 64),)
        expected = [("policy.app_blocked", "New.exe"), ("policy.app_unblocked", "Old.exe")]
    items = diff_rules(
        RulesSnapshot.from_policy(replace(policy, app_rules=before)),
        RulesSnapshot.from_policy(replace(policy, app_rules=after)),
        set_by="Parent",
        ts=NOW,
        version=2,
    )
    assert [(item.action_code, item.target) for item in items] == expected


def test_f4_4_allow_list_changes_and_policy_metadata_do_not_log_items(policy: Policy) -> None:
    old = replace(
        policy, domain_rules=(domain("old.example", Verdict.ALLOW),), app_rules=(app("old.exe", Verdict.ALLOW),)
    )
    new = replace(
        old,
        version=2,
        set_by_display="Other",
        domain_rules=(domain("new.example", Verdict.ALLOW),),
        app_rules=(app("new.exe", Verdict.ALLOW, None),),
    )
    assert (
        diff_rules(RulesSnapshot.from_policy(old), RulesSnapshot.from_policy(new), set_by="Other", ts=NOW, version=2)
        == ()
    )


def test_f4_4_collapse_applies_per_code_only_above_twenty(policy: Policy) -> None:
    old = replace(policy, domain_rules=tuple(domain(f"old-{i}.example") for i in range(20)))
    new = replace(old, domain_rules=tuple(domain(f"new-{i}.example") for i in range(21)))
    items = diff_rules(
        RulesSnapshot.from_policy(old), RulesSnapshot.from_policy(new), set_by="Parent", ts=NOW, version=2
    )
    assert len(items) == 21
    (summary,) = [item for item in items if item.action_code == "policy.domain_blocked"]
    assert (summary.target, summary.params) == ("", {"count": 21})
    assert all(item.actor_display == "Parent" and item.version == 2 for item in items)
    assert all(type(value) in (str, int, bool, type(None)) for item in items for value in item.params.values())


def _diff(old: Policy, new: Policy) -> list[tuple[str, str, dict[str, object]]]:
    items = diff_rules(RulesSnapshot.from_policy(old), RulesSnapshot.from_policy(new), set_by="Mom", ts=NOW, version=2)
    return [(item.action_code, item.target, dict(item.params)) for item in items]


def test_f4_4_category_block_is_logged(policy: Policy) -> None:
    """The parent blocks the whole 'games' category: LIMIT rules of that category become blocked."""
    old = replace(policy, domain_rules=(domain("games.example", Verdict.LIMIT),), category_verdicts={})
    new = replace(old, version=2, category_verdicts={"games": Verdict.BLOCK})
    assert new.evaluate_domain("games.example").verdict == Verdict.BLOCK  # the child is now blocked
    assert _diff(old, new) == [("policy.category_blocked", "games", {})]


def test_f4_4_category_unblock_is_logged(policy: Policy) -> None:
    old = replace(policy, category_verdicts={"games": Verdict.BLOCK, "adult": Verdict.BLOCK})
    new = replace(old, version=2, category_verdicts={"adult": Verdict.BLOCK, "games": Verdict.LIMIT})
    assert _diff(old, new) == [("policy.category_unblocked", "games", {})]


def test_f4_4_category_changes_that_do_not_block_leave_no_item(policy: Policy) -> None:
    old = replace(policy, category_verdicts={"games": Verdict.ALLOW, "adult": Verdict.BLOCK})
    new = replace(
        old, version=2, category_verdicts={"games": Verdict.LIMIT, "video": Verdict.ALLOW, "adult": Verdict.BLOCK}
    )
    assert _diff(old, new) == []
    assert _diff(old, replace(old, version=3)) == []


def test_f4_4_category_changes_are_sorted_and_collapsed_per_code(policy: Policy) -> None:
    names = [f"cat{i:02d}" for i in range(25)]
    old = replace(policy, category_verdicts={})
    few = replace(old, category_verdicts={"zeta": Verdict.BLOCK, "alpha": Verdict.BLOCK})
    assert _diff(old, few) == [("policy.category_blocked", "alpha", {}), ("policy.category_blocked", "zeta", {})]
    many = replace(old, category_verdicts={name: Verdict.BLOCK for name in names})
    assert _diff(old, many) == [("policy.category_blocked", "", {"count": 25})]
    assert _diff(many, old) == [("policy.category_unblocked", "", {"count": 25})]


def test_f4_4_safesearch_change_is_logged(policy: Policy) -> None:
    old = replace(policy, safesearch="off")
    new = replace(old, version=2, safesearch="strict")
    assert _diff(old, new) == [("policy.safesearch_updated", "", {"from_level": "off", "to_level": "strict"})]
    assert _diff(new, replace(new, version=3)) == []


def test_f4_4_mixed_changes_keep_a_stable_code_order(policy: Policy) -> None:
    old = replace(policy, safesearch="off", category_verdicts={})
    new = replace(
        old,
        quota_min_weekday=60,
        safesearch="moderate",
        category_verdicts={"games": Verdict.BLOCK},
        domain_rules=(domain("games.example"),),
    )
    assert [code for code, _, _ in _diff(old, new)] == [
        "policy.quota_updated",
        "policy.safesearch_updated",
        "policy.category_blocked",
        "policy.domain_blocked",
    ]


def test_f4_4_snapshot_without_category_fields_still_loads_and_logs_no_false_change(policy: Policy) -> None:
    """A file written before categories were stored must load; its baseline cannot invent a change."""
    current = RulesSnapshot.from_policy(policy)
    legacy_json = json.loads(current.to_json())
    del legacy_json["category_verdicts"], legacy_json["safesearch"]
    legacy = RulesSnapshot.from_json(json.dumps(legacy_json))
    assert legacy.category_verdicts is None and legacy.safesearch is None
    new = replace(policy, version=2, safesearch="off", category_verdicts={"games": Verdict.BLOCK})
    assert diff_rules(legacy, RulesSnapshot.from_policy(new), set_by="Mom", ts=NOW, version=2) == ()
    assert RulesSnapshot.from_json(legacy.to_json()) == legacy


def test_f4_4_rule_diff_preserves_core_import_boundary() -> None:
    source = Path(rule_diff.__file__).read_text(encoding="utf-8")
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
    forbidden = {
        "ogk_agent",
        "ogk_server",
        "fastapi",
        "sqlalchemy",
        "httpx",
        "websockets",
        "dnslib",
        "PySide6",
        "pywin32",
        "win32api",
        "win32service",
    }
    assert not imported & forbidden
