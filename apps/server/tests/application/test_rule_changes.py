"""Change objects of T-032: each sets or removes one rule, keeps every other field, never mutates its input.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import copy
import uuid
from typing import Any

import pytest
from ogk_core.protocol.messages import PolicyBody
from ogk_server.application.catalog import Catalog, CatalogEntry, Nt6List
from ogk_server.application.policy_changes import RuleLimitReached, RuleRejected, is_noop
from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.rule_changes import (
    MAX_CUSTOM_APPS,
    MAX_CUSTOM_DOMAINS,
    ApplyPreset,
    Chain,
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


CATALOG = Catalog(
    (
        CatalogEntry("wiki.example", "domain", "education", "allow"),
        CatalogEntry("chat.example", "domain", "social", "limit"),
        CatalogEntry("moet.gov.vn", "domain", "education", "limit"),  # NT6 + limit: skipped
        CatalogEntry("portal.moet.gov.vn", "domain", "education", "allow"),  # NT6 but allow: kept
        CatalogEntry("game.exe", "app", "games", "limit"),
    )
)
PRESET = PresetCatalog(CATALOG, NT6)


def test_f2_4_apply_preset_sets_categories_budgets_and_the_missing_catalog_rules() -> None:
    base = _base(
        budgets=[{"category": "adult", "minutes": 5}, {"category": "custom_cat", "minutes": 7}],
        category_verdicts={"custom_cat": "limit", "uncategorized": "allow"},
    )
    out = ApplyPreset("6-11", PRESET).apply(base)
    assert out["category_verdicts"] == {
        "custom_cat": "limit",  # outside the six: kept
        "education": "allow",
        "entertainment": "limit",
        "games": "limit",
        "social": "block",
        "adult": "block",
        "uncategorized": "allow",
    }
    budgets = {b["category"]: b["minutes"] for b in out["budgets"]}
    assert budgets == {"custom_cat": 7, "entertainment": 60, "games": 45}  # adult has no budget in the preset
    assert [r["suffix"] for r in out["domains"]] == ["wiki.example", "chat.example", "portal.moet.gov.vn"]
    assert out["apps"] == [{"sha256": None, "name": "game.exe", "category": "games", "verdict": "limit"}]
    assert out["quota_min"] == base["quota_min"] and out["safesearch"] == base["safesearch"]


def test_f2_4_apply_preset_never_overwrites_a_parent_rule_and_is_idempotent() -> None:
    mine = {"suffix": "chat.example", "category": "social", "verdict": "allow"}
    base = _base(
        domains=[mine],
        apps=[{"sha256": None, "name": "GAME.exe", "category": "games", "verdict": "block"}],
    )
    out = ApplyPreset("6-11", PRESET).apply(base)
    assert mine in out["domains"] and sum(r["suffix"] == "chat.example" for r in out["domains"]) == 1
    assert [r["verdict"] for r in out["apps"]] == ["block"]  # the parent's name rule stays
    assert is_noop(ApplyPreset("6-11", PRESET), out)  # applying again changes nothing


def test_f2_4_apply_preset_does_not_mutate_its_input_and_the_result_is_a_valid_policy() -> None:
    base = _base()
    snapshot = copy.deepcopy(base)
    out = ApplyPreset("6-11", PRESET).apply(base)
    assert base == snapshot
    PolicyBody.model_validate(out, strict=True)


def test_f2_4_preset_summary_counts_added_and_skipped_rules() -> None:
    assert ApplyPreset("6-11", PRESET).audit_summary(_base()) == {
        "preset": "6-11",
        "domains_added": 3,
        "apps_added": 1,
        "skipped_nt6": 1,
    }


def test_f4_1_chain_applies_in_order() -> None:
    out = Chain((SetSafeSearch("off"), SetCategoryRule("social", "block", None))).apply(_base())
    assert out["safesearch"] == "off" and out["category_verdicts"]["social"] == "block"


def _domains(count: int) -> list[dict[str, str]]:
    return [{"suffix": f"d{i}.example", "category": "games", "verdict": "limit"} for i in range(count)]


def test_f2_4_custom_domain_cap_counts_only_rules_outside_the_catalog() -> None:
    full = _base(domains=_domains(MAX_CUSTOM_DOMAINS))
    with pytest.raises(RuleLimitReached):
        SetDomainRule("one-more.example", "games", "limit", NT6).apply(full)
    assert SetDomainRule("d0.example", "games", "block", NT6).apply(full)  # replacing one of mine is fine
    known = frozenset({"wiki.example"})
    assert SetDomainRule("wiki.example", "education", "allow", NT6, known).apply(full)  # a catalog row is not counted
    catalog_rule = {"suffix": "wiki.example", "category": "education", "verdict": "allow"}
    assert SetDomainRule("one-more.example", "games", "limit", NT6, known).apply(
        _base(domains=[catalog_rule, *_domains(MAX_CUSTOM_DOMAINS - 1)])
    )  # the catalog rule does not use up a slot
    assert RemoveDomainRule("d0.example").apply(full)["domains"]  # removing is always allowed


def test_f2_4_custom_app_cap_is_separate_and_applies_to_hash_and_name_rules() -> None:
    apps = [
        {"sha256": None, "name": f"a{i}.exe", "category": "games", "verdict": "limit"} for i in range(MAX_CUSTOM_APPS)
    ]
    full = _base(apps=apps)
    with pytest.raises(RuleLimitReached):
        SetAppRule(None, "extra.exe", "games", "limit").apply(full)
    with pytest.raises(RuleLimitReached):
        SetAppRule(HASH, "extra.exe", "games", "block").apply(full)
    assert SetAppRule(None, "A0.exe", "games", "block").apply(full)  # the same name: a replacement
    assert SetDomainRule("x.example", "games", "limit", NT6).apply(full)  # domains have their own cap
