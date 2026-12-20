"""audit_changes for the rule groups of T-032: one row per changed rule, T-075 codes where they fit (NT5).

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import copy
import uuid
from typing import Any

from ogk_core.protocol.canonical import jcs
from ogk_server.application.policy_edit import audit_changes, default_policy_body

CHILD = uuid.UUID("0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a")
HASH = "a" * 64


def _body(version: int = 41, **fields: Any) -> dict[str, Any]:
    body = default_policy_body(CHILD)
    body["version"] = version
    body.update(copy.deepcopy(fields))
    return body


def _rows(old: dict[str, Any], new: dict[str, Any], **kwargs: Any) -> list[tuple[str, Any, Any]]:
    return [(a, o, n) for a, o, n in audit_changes(old, new, **kwargs)]


def test_f2_4_category_becoming_block_and_stopping_being_block() -> None:
    allow = _body(category_verdicts={"social": "allow", "uncategorized": "allow"})
    block = _body(42, category_verdicts={"social": "block", "uncategorized": "allow"})
    assert _rows(allow, block) == [
        (
            "policy.category_blocked",
            {"category": "social", "verdict": "allow"},
            {"category": "social", "verdict": "block", "policy_version": 42},
        )
    ]
    assert [
        a for a, _, _ in _rows(block, _body(43, category_verdicts={"social": "limit", "uncategorized": "allow"}))
    ] == ["policy.category_unblocked"]


def test_f2_4_category_allow_to_limit_is_category_updated_and_a_new_category_has_old_none() -> None:
    old = _body(category_verdicts={"games": "allow", "uncategorized": "allow"})
    new = _body(42, category_verdicts={"games": "limit", "uncategorized": "allow", "adult": "block"})
    assert _rows(old, new) == [
        (
            "policy.category_blocked",
            None,
            {"category": "adult", "verdict": "block", "policy_version": 42},
        ),
        (
            "policy.category_updated",
            {"category": "games", "verdict": "allow"},
            {"category": "games", "verdict": "limit", "policy_version": 42},
        ),
    ]


def test_f2_4_budget_set_changed_and_removed() -> None:
    none = _body()
    set_ = _body(42, budgets=[{"category": "games", "minutes": 45}])
    changed = _body(43, budgets=[{"category": "games", "minutes": 30}])
    assert _rows(none, set_) == [
        ("policy.budget_updated", None, {"category": "games", "budget_min": 45, "policy_version": 42})
    ]
    assert _rows(set_, changed) == [
        (
            "policy.budget_updated",
            {"category": "games", "budget_min": 45},
            {"category": "games", "budget_min": 30, "policy_version": 43},
        )
    ]
    assert _rows(changed, _body(44)) == [
        ("policy.budget_updated", {"category": "games", "budget_min": 30}, {"category": "games", "policy_version": 44})
    ]


def test_f2_3_domain_rule_codes_follow_the_block_transitions() -> None:
    rule = {"suffix": "x.example", "category": "games", "verdict": "limit"}
    blocked = {**rule, "verdict": "block"}
    base = _body()
    added = _body(42, domains=[rule])
    to_block = _body(43, domains=[blocked])
    removed = _body(44)
    assert [a for a, _, _ in _rows(base, added)] == ["policy.domain_rule_updated"]
    assert [a for a, _, _ in _rows(added, to_block)] == ["policy.domain_blocked"]
    assert [a for a, _, _ in _rows(base, _body(42, domains=[blocked]))] == ["policy.domain_blocked"]
    assert _rows(to_block, removed) == [("policy.domain_unblocked", blocked, {"policy_version": 44})]
    assert [a for a, _, _ in _rows(added, removed)] == ["policy.domain_rule_updated"]  # a non-block rule removed
    assert [a for a, _, _ in _rows(to_block, _body(44, domains=[rule]))] == ["policy.domain_unblocked"]


def test_f2_1_app_rules_are_keyed_by_hash_or_by_name_and_may_coexist() -> None:
    by_name = {"sha256": None, "name": "Game.exe", "category": "games", "verdict": "limit"}
    by_hash = {"sha256": HASH, "name": "game.exe", "category": "games", "verdict": "block"}
    old = _body(apps=[by_name])
    new = _body(42, apps=[by_name, by_hash])
    assert _rows(old, new) == [("policy.app_blocked", None, {**by_hash, "policy_version": 42})]
    # the same exe written in another case is the same name rule: one update row, never an add plus a removal
    renamed = _body(42, apps=[{**by_name, "name": "GAME.EXE"}])
    assert [a for a, _, _ in _rows(old, renamed)] == ["policy.app_rule_updated"]


def test_f2_5_safesearch_change() -> None:
    assert _rows(_body(safesearch="strict"), _body(42, safesearch="off")) == [
        ("policy.safesearch_updated", {"safesearch": "strict"}, {"safesearch": "off", "policy_version": 42})
    ]


def test_f2_4_preset_mode_skips_the_domain_and_app_rows_but_keeps_categories_and_budgets() -> None:
    old = _body(category_verdicts={"uncategorized": "allow"})
    new = _body(
        42,
        category_verdicts={"social": "block", "uncategorized": "allow"},
        budgets=[{"category": "games", "minutes": 45}],
        domains=[{"suffix": "x.example", "category": "social", "verdict": "limit"}],
        apps=[{"sha256": None, "name": "g.exe", "category": "games", "verdict": "limit"}],
    )
    assert [a for a, _, _ in _rows(old, new, list_rules=False)] == ["policy.category_blocked", "policy.budget_updated"]
    assert len(_rows(old, new)) == 4


def test_f2_4_first_policy_writes_no_rule_rows_and_unchanged_rules_write_none() -> None:
    new = _body(1, category_verdicts={"social": "block", "uncategorized": "allow"})
    assert all(not a.startswith(("policy.category", "policy.domain")) for a, _, _ in _rows(None, new))  # type: ignore[arg-type]
    assert _rows(new, _body(2, category_verdicts={"social": "block", "uncategorized": "allow"})) == []


def test_f2_4_rule_audit_values_have_no_floats() -> None:
    old = _body()
    new = _body(
        42,
        budgets=[{"category": "games", "minutes": 45}],
        domains=[{"suffix": "x.example", "category": "games", "verdict": "block"}],
        safesearch="off",
    )
    for _, old_value, new_value in audit_changes(old, new):
        jcs(old_value)
        jcs(new_value)
