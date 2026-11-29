"""Policy rules and decisions shared by the agent and server."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from string import hexdigits
from types import MappingProxyType
from typing import Any, Literal, Protocol
from zoneinfo import ZoneInfo

from ogk_core.domain.domain_matcher import SuffixTrie
from ogk_core.domain.schedule import Schedule

HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME_PATTERN = rf"^{HOST_LABEL}(?:\.{HOST_LABEL})*$"
HOSTNAME_MAX_LENGTH = 253


class Verdict(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    LIMIT = "limit"


@dataclass(frozen=True)
class Decision:
    """Carry codes and parameters so the interface can translate the explanation."""

    verdict: Verdict
    reason_code: str
    set_by: str
    policy_id: str
    category: str = "uncategorized"
    minutes: int | None = None

    def __post_init__(self) -> None:
        """Make sure every restriction can be explained and attributed."""
        if self.verdict in (Verdict.BLOCK, Verdict.LIMIT):
            if not self.reason_code.strip():
                raise ValueError("reason_code is required for a restriction")
            if not self.set_by.strip():
                raise ValueError("set_by is required for a restriction")


@dataclass(frozen=True)
class Rule(ABC):
    rule_id: str
    category: str
    verdict: Verdict
    set_by: str

    @abstractmethod
    def matches(self, subject: Any) -> bool: ...


@dataclass(frozen=True)
class ProcessInfo:
    """Keep only the executable name and hash needed to identify the process."""

    exe_name: str
    sha256: str | None

    def __post_init__(self) -> None:
        if not self.exe_name.strip() or any(char in self.exe_name for char in "/\\:\0"):
            raise ValueError("exe_name must be a file name")
        if self.sha256 is not None:
            if not self.sha256 or any(char not in hexdigits for char in self.sha256):
                raise ValueError("sha256 must be hexadecimal")
            object.__setattr__(self, "sha256", self.sha256.lower())


@dataclass(frozen=True)
class AppRule(Rule):
    sha256: str | None
    exe_name: str

    def matches(self, subject: ProcessInfo) -> bool:
        """Keep rules tied to the executable even when someone renames the file.

        A name can preserve a restriction while the agent waits for a hash. Granting
        an exception requires the hash because a different file can have the same name.
        """
        if self.sha256 is not None:
            if subject.sha256 is not None:
                return self.sha256.lower() == subject.sha256
            if self.verdict == Verdict.ALLOW:
                return False
        return self.exe_name.casefold() == subject.exe_name.casefold()


@dataclass(frozen=True)
class DomainRule(Rule):
    suffix: str

    def matches(self, subject: str) -> bool:
        """Match complete labels so a lookalike name cannot inherit the rule."""
        name = subject.lower().rstrip(".")
        suffix = self.suffix.lower().rstrip(".")
        return name == suffix or name.endswith("." + suffix)


class UnknownRuleKind(KeyError):
    """The registry has no factory for the requested rule kind."""


class RuleFactory(Protocol):
    def __call__(self, data: Mapping[str, Any], *, set_by: str) -> Rule: ...


class RuleRegistry:
    """Build rules by kind so extensions can provide their own factories."""

    def __init__(self) -> None:
        self._factories: dict[str, RuleFactory] = {}

    def register(self, kind: str, factory: RuleFactory) -> None:
        self._factories[kind] = factory

    def create(self, kind: str, data: Mapping[str, Any], *, set_by: str) -> Rule:
        try:
            factory = self._factories[kind]
        except KeyError as exc:
            raise UnknownRuleKind(kind) from exc
        return factory(data, set_by=set_by)


def _app_rule(data: Mapping[str, Any], *, set_by: str) -> AppRule:
    exe_name = data["name"]
    sha256 = data.get("sha256")
    return AppRule(
        f"app:{sha256 or exe_name.casefold()}", data["category"], Verdict(data["verdict"]), set_by, sha256, exe_name
    )


def _domain_rule(data: Mapping[str, Any], *, set_by: str) -> DomainRule:
    suffix = data["suffix"]
    return DomainRule(f"domain:{suffix}", data["category"], Verdict(data["verdict"]), set_by, suffix)


DEFAULT_RULE_REGISTRY = RuleRegistry()
DEFAULT_RULE_REGISTRY.register("app", _app_rule)
DEFAULT_RULE_REGISTRY.register("domain", _domain_rule)


class BudgetView(Protocol):
    """Read the budget without charging time during a policy decision."""

    def is_exhausted(self, category: str) -> bool: ...

    def minutes_left(self, category: str) -> int | None: ...


@dataclass(frozen=True)
class Policy:
    """Hold the rules and time settings for one published policy version."""

    policy_id: str
    child_id: str
    version: int
    issued_at: datetime
    expires_at: datetime
    tz: ZoneInfo
    quota_min_weekday: int
    quota_min_weekend: int
    schedule_weekday: Schedule
    schedule_weekend: Schedule
    budgets: Mapping[str, int | None]
    app_rules: tuple[AppRule, ...]
    domain_rules: tuple[DomainRule, ...]
    category_verdicts: Mapping[str, Verdict]
    safesearch: Literal["off", "moderate", "strict"]
    set_by_display: str
    set_by_at: datetime
    _domain_index: SuffixTrie = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # Take copies so edits to the input collections cannot affect an active policy.
        object.__setattr__(self, "budgets", MappingProxyType(dict(self.budgets)))
        object.__setattr__(self, "category_verdicts", MappingProxyType(dict(self.category_verdicts)))
        object.__setattr__(self, "app_rules", tuple(self.app_rules))
        object.__setattr__(self, "domain_rules", tuple(self.domain_rules))
        for name in ("issued_at", "expires_at", "set_by_at"):
            timestamp = getattr(self, name)
            if timestamp.utcoffset() is None:
                raise ValueError(f"{name} must include a timezone")
            object.__setattr__(self, name, timestamp.astimezone(UTC))

        index = SuffixTrie()
        for rule in self.domain_rules:
            index.add(rule.suffix, rule)
        object.__setattr__(self, "_domain_index", index)

    def local(self, dt: datetime) -> datetime:
        """Convert a trusted instant using the zone chosen in the policy."""
        if dt.utcoffset() is None:
            raise ValueError("the datetime must include a timezone")
        return dt.astimezone(self.tz)

    def is_weekend(self, local_dt: datetime) -> bool:
        """Use the local calendar day to tell Saturday and Sunday apart from weekdays."""
        return local_dt.weekday() >= 5

    def schedule_for(self, local_dt: datetime) -> Schedule:
        return self.schedule_weekend if self.is_weekend(local_dt) else self.schedule_weekday

    def quota_sec_for(self, local_dt: datetime) -> int:
        minutes = self.quota_min_weekend if self.is_weekend(local_dt) else self.quota_min_weekday
        return minutes * 60

    def evaluate_app(self, proc: ProcessInfo, budgets: BudgetView | None = None) -> Decision:
        """Keep the first name match as a fallback while looking for a hash match."""
        match = None
        for rule in self.app_rules:
            if not rule.matches(proc):
                continue
            if rule.sha256 is not None and proc.sha256 is not None:
                match = rule
                break
            if match is None:
                match = rule

        if match is None:
            verdict = self.category_verdicts.get("uncategorized", Verdict.ALLOW)
            decision = self._decision(verdict, "category_blocked", "no_rule", self.set_by_display, "uncategorized")
        else:
            decision = self._rule_decision(match, "app_blocked", "app_allowed")
        return self._with_budget(decision, budgets)

    def evaluate_domain(self, name: str, budgets: BudgetView | None = None) -> Decision:
        """Use the most specific matching suffix to decide what applies.

        Foreground apps spend budget time. A domain only follows the budget of its
        matching rule's category, so exhausting the uncategorized budget cannot
        block every website without a rule.
        """
        rule = self._domain_index.longest_match(name)
        if rule is None:
            return Decision(Verdict.ALLOW, "no_rule", self.set_by_display, self.policy_id)
        return self._with_budget(self._rule_decision(rule, "domain_blocked", "domain_allowed"), budgets)

    def domain_trie(self, exhausted: frozenset[str] = frozenset()) -> SuffixTrie:
        """Build a fresh DNS rule set, including exceptions to parent blocks."""
        trie = SuffixTrie()
        # The last rule for a suffix wins, just as it does in the evaluation index.
        rules = {rule.suffix.lower().rstrip("."): rule for rule in self.domain_rules}
        for suffix in sorted(rules, key=len):
            decision = self._rule_decision(rules[suffix], "domain_blocked", "domain_allowed")
            if (
                decision.verdict != Verdict.BLOCK
                and decision.category in exhausted
                and self.budgets.get(decision.category) is not None
            ):
                decision = self._budget_block(decision.category)
            blocking = decision.verdict == Verdict.BLOCK
            if not blocking:
                # Shorter parent suffixes are already in the trie, so only store needed exceptions.
                parent = trie.longest_match(suffix)
                if parent is None or parent["verdict"] != "block":
                    continue
            trie.add(
                suffix,
                {
                    "verdict": "block" if blocking else "allow",
                    "category": decision.category,
                    "set_by": decision.set_by,
                    "reason_code": decision.reason_code,
                },
            )
        return trie

    def _rule_decision(self, rule: Rule, blocked: str, allowed: str) -> Decision:
        """Apply a category block to limited rules while preserving explicit exceptions."""
        if rule.verdict == Verdict.LIMIT and self.category_verdicts.get(rule.category) == Verdict.BLOCK:
            return Decision(Verdict.BLOCK, "category_blocked", self.set_by_display, self.policy_id, rule.category)
        return self._decision(rule.verdict, blocked, allowed, rule.set_by, rule.category)

    def _decision(self, verdict: Verdict, blocked: str, allowed: str, set_by: str, category: str) -> Decision:
        reasons = {Verdict.BLOCK: blocked, Verdict.ALLOW: allowed, Verdict.LIMIT: "budget_limited"}
        return Decision(verdict, reasons[verdict], set_by, self.policy_id, category)

    def _budget_block(self, category: str) -> Decision:
        return Decision(
            Verdict.BLOCK, "budget_exhausted", self.set_by_display, self.policy_id, category, self.budgets.get(category)
        )

    def _with_budget(self, decision: Decision, budgets: BudgetView | None) -> Decision:
        if budgets is None or decision.verdict == Verdict.BLOCK:
            return decision
        if budgets.is_exhausted(decision.category):
            return self._budget_block(decision.category)
        if decision.verdict == Verdict.LIMIT:
            return replace(decision, minutes=budgets.minutes_left(decision.category))
        return decision


def safe_default_policy(
    *, child_id: str, now: datetime, tz: ZoneInfo | None = None, block_suffixes: Iterable[str] = ()
) -> Policy:
    """Keep basic content settings in force while the agent waits for a trusted policy.

    The schedules and quotas leave the computer usable, and the distant expiry keeps
    offline time from causing a lock. Version zero leaves room for the first signed policy.
    The adult catalog supplies the domains to block. Without catalog suffixes, the
    DNS trie is empty. Skip invalid entries so one bad hostname cannot prevent filtering.
    """
    try:
        expires_at = now.replace(year=now.year + 100)
    except ValueError:
        if (now.month, now.day) != (2, 29):
            raise
        # Some century years have no February 29, so use the last day of the month.
        expires_at = now.replace(year=now.year + 100, day=28)
    schedule = Schedule.all_open()
    return Policy(
        policy_id="safe-default",
        child_id=child_id,
        version=0,
        issued_at=now,
        expires_at=expires_at,
        tz=tz or ZoneInfo("UTC"),
        quota_min_weekday=1440,
        quota_min_weekend=1440,
        schedule_weekday=schedule,
        schedule_weekend=schedule,
        budgets={},
        app_rules=(),
        domain_rules=tuple(
            DomainRule(f"domain:{suffix}", "adult", Verdict.BLOCK, "OGK", suffix)
            for suffix in block_suffixes
            if isinstance(suffix, str) and len(suffix) <= HOSTNAME_MAX_LENGTH and re.fullmatch(HOSTNAME_PATTERN, suffix)
        ),
        category_verdicts={"adult": Verdict.BLOCK},
        safesearch="strict",
        set_by_display="OGK",
        set_by_at=now,
    )
