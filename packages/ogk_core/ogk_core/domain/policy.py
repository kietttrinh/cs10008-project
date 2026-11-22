"""Policy, rules and decisions (F2, NT4). Owner: SV-Client.

A Decision only carries CODES + parameters (no sentences) → the tray/dashboard translate VI/EN themselves (docs/08 §2).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Verdict(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    LIMIT = "limit"


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    reason_code: str  # vd "category_blocked", "budget_exhausted", "schedule_closed"
    set_by: str  # display name of whoever set the rule, e.g. "Mẹ"
    policy_id: str
    category: str = "uncategorized"
    minutes: int | None = None


class Rule(ABC):
    def __init__(self, rule_id: str, category: str, verdict: Verdict, set_by: str) -> None:
        self.rule_id, self.category, self.verdict, self.set_by = rule_id, category, verdict, set_by

    @abstractmethod
    def matches(self, subject: Any) -> bool: ...


# TODO(T-010): AppRule (sha256 + exe name), DomainRule (suffix), Policy.evaluate_app/evaluate_domain,
#              RuleRegistry, per-category budgets — see docs/02 §4.1
