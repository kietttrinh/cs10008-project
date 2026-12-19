"""Change objects of T-032: each sets or removes one rule, keeps every other field, never mutates its input.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import copy
import uuid
from typing import Any

from ogk_core.protocol.messages import PolicyBody
from ogk_server.application.policy_changes import is_noop
from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.rule_changes import SetCategoryRule, SetSafeSearch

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
