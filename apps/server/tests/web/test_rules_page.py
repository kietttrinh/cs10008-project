"""GetRulesPage: the dashboard's read model of the rule lists (contract B, F2.1-F2.5).

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from ogk_core.domain.schedule import Schedule
from ogk_server.application.policy_edit import PolicyEdit, default_policy_body, next_body
from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web.rules_page import GetRulesPage
from ogk_server.web.viewmodels import AppRuleVM, CategoryRuleVM, DomainRuleVM, RulesPageVM, load_rules

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Seed

ORDER = ["education", "entertainment", "social", "games", "adult", "uncategorized"]  # F2.4


@pytest.fixture
def rules_of(db: Database, clock: FixedClock) -> GetRulesPage:
    return GetRulesPage(SqlUnitOfWork(db.read_sessions, clock, read_only=True))


async def _publish(family, add_policy: AddPolicy, version: int, **fields) -> None:  # type: ignore[no-untyped-def]
    body = next_body(
        default_policy_body(family.child_id) | fields,
        PolicyEdit(90, 150, Schedule.all_open(), Schedule.all_open()),
        policy_id=uuid.uuid4(),
        version=version,
        issued_at=datetime(2026, 12, 8, 9, 0, tzinfo=UTC),
        display="Mẹ",
    )
    await add_policy(family.child_id, version, body=body)


async def test_f2_4_the_six_categories_in_order_with_defaults_and_budgets(
    rules_of: GetRulesPage, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed()
    await _publish(
        family,
        add_policy,
        7,
        category_verdicts={"games": "limit", "social": "block", "custom_cat": "limit", "uncategorized": "allow"},
        budgets=[{"category": "games", "minutes": 45}, {"category": "adult", "minutes": None}],
        safesearch="moderate",
    )
    vm = await rules_of(Actor.parent(family.parent_id), family.child_id)
    assert [c.category for c in vm.categories] == ORDER  # a category outside the six is not shown
    assert vm.categories[0] == CategoryRuleVM("education", "allow", None)  # no verdict stored: allow
    assert CategoryRuleVM("games", "limit", 45) in vm.categories
    assert CategoryRuleVM("social", "block", None) in vm.categories
    assert CategoryRuleVM("adult", "allow", None) in vm.categories  # a budget entry with no minutes = no limit
    assert (vm.policy_version, vm.safesearch, vm.child_id) == (7, "moderate", str(family.child_id))


async def test_f2_3_rules_are_sorted_by_key_for_a_stable_page(
    rules_of: GetRulesPage, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed()
    h = "ab" * 32
    await _publish(
        family,
        add_policy,
        3,
        domains=[
            {"suffix": "z.example", "category": "games", "verdict": "limit"},
            {"suffix": "a.example", "category": "social", "verdict": "block"},
        ],
        apps=[
            {"sha256": None, "name": "b.exe", "category": "games", "verdict": "limit"},
            {"sha256": h, "name": "a.exe", "category": "games", "verdict": "block"},
        ],
    )
    vm = await rules_of(Actor.parent(family.parent_id), family.child_id)
    assert vm.domains == [DomainRuleVM("a.example", "social", "block"), DomainRuleVM("z.example", "games", "limit")]
    assert vm.apps == [AppRuleVM("a.exe", "games", "block", h), AppRuleVM("b.exe", "games", "limit", None)]


async def test_f2_4_a_child_without_a_policy_gets_the_defaults_at_version_0(rules_of: GetRulesPage, seed: Seed) -> None:
    family = await seed()
    vm = await rules_of(Actor.parent(family.parent_id), family.child_id)
    assert (vm.policy_version, vm.safesearch, vm.apps, vm.domains) == (0, "strict", [], [])
    assert [(c.category, c.verdict) for c in vm.categories] == [(c, "allow") for c in ORDER]


async def test_f2_4_another_parents_child_is_not_found(rules_of: GetRulesPage, seed: Seed) -> None:
    family, stranger = await seed(), await seed()
    with pytest.raises(NotFound):
        await rules_of(Actor.parent(stranger.parent_id), family.child_id)
    with pytest.raises(NotFound):
        await rules_of(Actor.parent(family.parent_id), uuid.uuid4())


def test_f2_4_the_fixture_loads_into_the_same_view_model() -> None:
    vm = load_rules()
    assert isinstance(vm, RulesPageVM) and len(vm.categories) == 6
