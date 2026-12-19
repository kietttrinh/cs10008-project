"""Change objects of T-032: each sets or removes one rule, keeps every other field, never mutates its input.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import copy
import uuid
from typing import Any

import pytest
from ogk_core.protocol.messages import PolicyBody
from ogk_server.application.catalog import Nt6List
from ogk_server.application.policy_changes import RuleRejected, is_noop
from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.rule_changes import (
    RemoveAppRule,
    RemoveDomainRule,
    SetAppRule,
    SetCategoryRule,
    SetDomainRule,
    SetSafeSearch,
)

CHILD = uuid.UUID("0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a")


def _base(**fields: Any) -> dict[str, Any]:
    body = default_policy_body(CHILD)
    body.update(copy.deepcopy(fields))
    return PolicyBody.model_validate(body, strict=True).model_dump(mode="json")


def _only_changed(before: dict[str, Any], after: dict[str, Any]) -> set[str]:
    return {key for key in before if before[key] != after[key]}


def test_f2_4_set_category_rule_sets_the_verdict_and_nothing_else() -> None:
    base = _base()
    snapshot = copy.deepcopy(base)
    out = SetCategoryRule("social", "block", None).apply(base)
    assert base == snapshot  # the input is never mutated
    assert out["category_verdicts"] == {"social": "block", "uncategorized": "allow"}
    assert _only_changed(base, out) == {"category_verdicts"}


def test_f1_6_set_category_rule_sets_replaces_and_removes_the_budget() -> None:
    base = _base(budgets=[{"category": "games", "minutes": 45}, {"category": "social", "minutes": 10}])
    out = SetCategoryRule("games", "limit", 30).apply(base)
    assert out["budgets"] == [{"category": "games", "minutes": 30}, {"category": "social", "minutes": 10}]
    out = SetCategoryRule("games", "limit", None).apply(base)
    assert out["budgets"] == [{"category": "social", "minutes": 10}]
    out = SetCategoryRule("education", "allow", 0).apply(base)  # 0 is a real budget: no time at all
    assert {"category": "education", "minutes": 0} in out["budgets"]


def test_f2_4_set_category_rule_with_the_value_in_force_is_a_noop() -> None:
    base = _base(
        category_verdicts={"games": "limit", "uncategorized": "allow"}, budgets=[{"category": "games", "minutes": 45}]
    )
    assert is_noop(SetCategoryRule("games", "limit", 45), base)
    assert not is_noop(SetCategoryRule("games", "limit", 44), base)
    assert not is_noop(SetCategoryRule("games", "block", 45), base)


def test_f2_5_set_safesearch() -> None:
    base = _base(safesearch="strict")
    out = SetSafeSearch("moderate").apply(base)
    assert out["safesearch"] == "moderate"
    assert _only_changed(base, out) == {"safesearch"}
    assert is_noop(SetSafeSearch("strict"), base)


NT6 = Nt6List(frozenset({"moet.gov.vn"}))
HASH = "b" * 64


def test_f2_3_set_domain_rule_adds_and_replaces_one_rule_per_suffix() -> None:
    base = _base(domains=[{"suffix": "a.example", "category": "games", "verdict": "limit"}])
    out = SetDomainRule("B.Example.", "social", "block", NT6).apply(base)  # case and trailing dot are normalised
    assert out["domains"][-1] == {"suffix": "b.example", "category": "social", "verdict": "block"}
    again = SetDomainRule("a.example", "games", "block", NT6).apply(out)
    assert [r["verdict"] for r in again["domains"]] == ["block", "block"]  # replaced in place, no duplicate
    assert _only_changed(base, out) == {"domains"}


def test_f2_3_set_domain_rule_removes_duplicates_of_the_same_suffix() -> None:
    twin = {"suffix": "a.example", "category": "games", "verdict": "limit"}
    out = SetDomainRule("a.example", "games", "allow", NT6).apply(_base(domains=[twin, twin]))
    assert out["domains"] == [{"suffix": "a.example", "category": "games", "verdict": "allow"}]


def test_f2_3_nt6_refuses_block_and_limit_but_not_allow_and_not_a_parent_domain() -> None:
    for verdict in ("block", "limit"):
        for suffix in ("moet.gov.vn", "portal.moet.gov.vn"):
            with pytest.raises(RuleRejected) as raised:
                SetDomainRule(suffix, "education", verdict, NT6).apply(_base())  # type: ignore[arg-type]
            assert raised.value.code == "nt6_protected"
    assert SetDomainRule("moet.gov.vn", "education", "allow", NT6).apply(_base())["domains"]
    assert SetDomainRule("gov.vn", "adult", "block", NT6).apply(_base())["domains"]  # a parent of an NT6 entry


def test_f2_3_remove_domain_rule_and_removing_an_absent_one_is_a_noop() -> None:
    base = _base(domains=[{"suffix": "a.example", "category": "games", "verdict": "limit"}])
    assert RemoveDomainRule("A.example").apply(base)["domains"] == []
    assert is_noop(RemoveDomainRule("zzz.example"), base)
    assert is_noop(SetDomainRule("a.example", "games", "limit", NT6), base)


def test_f2_1_app_rules_by_hash_and_by_name_coexist() -> None:
    base = _base()
    by_name = SetAppRule(None, "Game.exe", "games", "limit").apply(base)
    both = SetAppRule(HASH, "game.exe", "games", "block").apply(by_name)
    assert [(r["sha256"], r["verdict"]) for r in both["apps"]] == [(None, "limit"), (HASH, "block")]
    replaced = SetAppRule(None, "GAME.EXE", "games", "block").apply(both)  # the name key is case-folded
    assert [(r["sha256"], r["verdict"]) for r in replaced["apps"]] == [(None, "block"), (HASH, "block")]


def test_f2_1_remove_app_rule_by_hash_or_by_name_touches_only_that_one() -> None:
    base = _base(
        apps=[
            {"sha256": None, "name": "game.exe", "category": "games", "verdict": "limit"},
            {"sha256": HASH, "name": "game.exe", "category": "games", "verdict": "block"},
        ]
    )
    assert [r["sha256"] for r in RemoveAppRule(HASH, "game.exe").apply(base)["apps"]] == [None]
    assert [r["sha256"] for r in RemoveAppRule(None, "GAME.exe").apply(base)["apps"]] == [HASH]
    assert is_noop(RemoveAppRule("c" * 64, "game.exe"), base)
