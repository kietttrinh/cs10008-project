"""The kinds of rule edit a parent can make (F2.1, F2.3, F2.4, F2.5, F1.6): one ``PolicyChange`` each.

Each class is a small immutable value. ``apply`` returns a **new** body with only its rule added,
replaced or removed; every other field is carried over, and the input is never mutated. Input is
already validated by the route (patterns, lengths), and ``next_body`` validates the result again
with the agent's strict ``PolicyBody``, so nothing the agent would reject is ever signed.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import dataclass

from ogk_server.application.catalog import Nt6List, Verdict, normalise_suffix
from ogk_server.application.policy_changes import JsonObject, RuleRejected
from ogk_server.application.rule_audit import app_key, domain_key


@dataclass(frozen=True)
class SetCategoryRule:
    """The verdict of a category and, optionally, its daily budget (``None`` = no budget)."""

    category: str
    verdict: Verdict
    budget_min: int | None

    def apply(self, body: JsonObject) -> JsonObject:
        out = copy.deepcopy(body)
        out["category_verdicts"][self.category] = self.verdict
        budgets = out["budgets"]
        index = next((i for i, budget in enumerate(budgets) if budget["category"] == self.category), None)
        if self.budget_min is None:
            if index is not None:
                del budgets[index]
        elif index is None:
            budgets.append({"category": self.category, "minutes": self.budget_min})
        else:
            budgets[index] = {"category": self.category, "minutes": self.budget_min}
        return out


@dataclass(frozen=True)
class SetSafeSearch:
    level: str  # "strict" | "moderate" | "off"

    def apply(self, body: JsonObject) -> JsonObject:
        out = copy.deepcopy(body)
        out["safesearch"] = self.level
        return out


@dataclass(frozen=True)
class SetDomainRule:
    """Add or replace the rule of one suffix; ``block`` and ``limit`` are refused on the NT6 allowlist."""

    suffix: str
    category: str
    verdict: Verdict
    nt6: Nt6List

    def apply(self, body: JsonObject) -> JsonObject:
        suffix = normalise_suffix(self.suffix)
        if self.verdict != "allow" and self.nt6.protects(suffix):
            raise RuleRejected("nt6_protected")
        out = copy.deepcopy(body)
        rule = {"suffix": suffix, "category": self.category, "verdict": self.verdict}
        out["domains"] = _put(out["domains"], rule, lambda r: domain_key(r) == suffix)
        return out


@dataclass(frozen=True)
class RemoveDomainRule:
    suffix: str

    def apply(self, body: JsonObject) -> JsonObject:
        out = copy.deepcopy(body)
        key = normalise_suffix(self.suffix)
        out["domains"] = [rule for rule in out["domains"] if domain_key(rule) != key]
        return out


@dataclass(frozen=True)
class SetAppRule:
    """Add or replace an app rule. ``sha256`` set: the rule of that hash; ``None``: the rule of that file name."""

    sha256: str | None
    name: str
    category: str
    verdict: Verdict

    def apply(self, body: JsonObject) -> JsonObject:
        out = copy.deepcopy(body)
        rule = {"sha256": self.sha256, "name": self.name, "category": self.category, "verdict": self.verdict}
        out["apps"] = _put(out["apps"], rule, lambda r: app_key(r) == app_key(rule))
        return out


@dataclass(frozen=True)
class RemoveAppRule:
    sha256: str | None
    name: str  # used only when ``sha256`` is None

    def apply(self, body: JsonObject) -> JsonObject:
        out = copy.deepcopy(body)
        key = app_key({"sha256": self.sha256, "name": self.name})
        out["apps"] = [rule for rule in out["apps"] if app_key(rule) != key]
        return out


def _put(rules: list[JsonObject], rule: JsonObject, same_key: Callable[[JsonObject], bool]) -> list[JsonObject]:
    """``rule`` replaces the first rule with its key in place and drops any other with that key; else it is appended."""
    out: list[JsonObject] = []
    placed = False
    for existing in rules:
        if not same_key(existing):
            out.append(existing)
        elif not placed:
            out.append(rule)
            placed = True
    if not placed:
        out.append(rule)
    return out
