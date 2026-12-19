"""The kinds of rule edit a parent can make (F2.1, F2.3, F2.4, F2.5, F1.6): one ``PolicyChange`` each.

Each class is a small immutable value. ``apply`` returns a **new** body with only its rule added,
replaced or removed; every other field is carried over, and the input is never mutated. Input is
already validated by the route (patterns, lengths), and ``next_body`` validates the result again
with the agent's strict ``PolicyBody``, so nothing the agent would reject is ever signed.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import copy
from dataclasses import dataclass

from ogk_server.application.catalog import Verdict
from ogk_server.application.policy_changes import JsonObject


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
