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
from ogk_server.application.policy_changes import JsonObject, PolicyChange, RuleLimitReached, RuleRejected
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.rule_audit import app_key, domain_key

# Rules a parent adds beyond the catalog. Every edit stores a whole new policy, so without a cap one
# account could grow its body to the wire limit (20 000 domains ≈ 5 MB) and fill the shared disk.
MAX_CUSTOM_DOMAINS = 500
MAX_CUSTOM_APPS = 200


def _check_room(
    rules: list[JsonObject], key_of: Callable[[JsonObject], str], key: str, known: frozenset[str], cap: int
) -> None:
    """``RuleLimitReached`` if ``key`` is a new rule outside the catalog and the parent's own rules are at ``cap``."""
    keys = {key_of(rule) for rule in rules}
    if key in keys or key in known:
        return  # a replacement, or a catalog row: neither adds to the parent's own rules
    if sum(1 for existing in keys if existing not in known) >= cap:
        raise RuleLimitReached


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
    known: frozenset[str] = frozenset()  # catalog suffixes: not counted against ``MAX_CUSTOM_DOMAINS``

    def apply(self, body: JsonObject) -> JsonObject:
        suffix = normalise_suffix(self.suffix)
        if self.verdict != "allow" and self.nt6.protects(suffix):
            raise RuleRejected("nt6_protected")
        _check_room(body["domains"], domain_key, suffix, self.known, MAX_CUSTOM_DOMAINS)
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
    known: frozenset[str] = frozenset()  # catalog name keys: not counted against ``MAX_CUSTOM_APPS``

    def apply(self, body: JsonObject) -> JsonObject:
        rule = {"sha256": self.sha256, "name": self.name}
        _check_room(body["apps"], app_key, app_key(rule), self.known, MAX_CUSTOM_APPS)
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


@dataclass(frozen=True)
class Chain:
    """Several changes applied in order (``CreateChild``: no restriction first, then the preset)."""

    changes: tuple[PolicyChange, ...]

    def apply(self, body: JsonObject) -> JsonObject:
        for change in self.changes:
            body = change.apply(body)
        return body


@dataclass(frozen=True)
class ApplyPreset:
    """An age preset: the six category verdicts and budgets, then the catalog's rules the body lacks.

    The parent wins (spec T-032 Q2): a rule already in the body, by suffix or by file name, is never
    overwritten, so applying twice changes nothing the second time. A catalog row that would block or
    limit a domain on the NT6 allowlist is skipped.
    """

    preset: str
    source: PresetCatalog

    def apply(self, body: JsonObject) -> JsonObject:
        out = copy.deepcopy(body)
        for category, (verdict, budget_min) in self.source.presets[self.preset].items():
            out = SetCategoryRule(category, verdict, budget_min).apply(out)
        added_domains, added_apps, _ = self._missing(out)
        out["domains"] += added_domains
        out["apps"] += added_apps
        return out

    def audit_summary(self, base: JsonObject) -> JsonObject:
        """The one ``policy.preset_applied`` row: counts only, never the hundreds of rules."""
        domains, apps, skipped = self._missing(base)  # the categories do not change which rules are missing
        return {"preset": self.preset, "domains_added": len(domains), "apps_added": len(apps), "skipped_nt6": skipped}

    def _missing(self, body: JsonObject) -> tuple[list[JsonObject], list[JsonObject], int]:
        have_domains = {domain_key(rule) for rule in body["domains"]}
        have_apps = {app_key(rule) for rule in body["apps"]}
        domains: list[JsonObject] = []
        apps: list[JsonObject] = []
        skipped = 0
        for entry in self.source.catalog.domains:
            if entry.key in have_domains:
                continue
            if entry.verdict != "allow" and self.source.nt6.protects(entry.key):
                skipped += 1
                continue
            domains.append({"suffix": entry.key, "category": entry.category, "verdict": entry.verdict})
        for entry in self.source.catalog.apps:
            rule = {"sha256": None, "name": entry.key, "category": entry.category, "verdict": entry.verdict}
            if app_key(rule) not in have_apps:
                apps.append(rule)
        return domains, apps, skipped


@dataclass(frozen=True)
class AllowSubject:
    """An approved "blocked by mistake" report (NT3, spec T-048 D2): allow exactly that domain or app.

    A host: the rule of that suffix becomes ``allow``, keeping its category (else the catalog's, else
    ``uncategorized``). An ``.exe``: the by-name rule of that file name becomes ``allow`` (added if there is
    none). A by-hash rule is never touched: it is the parent's choice for one exact file and keeps winning
    on the PC (review #142, option B), so the by-name allow goes after every by-hash rule of that name:
    without a hash yet the PC takes the first name match (review #142 round 2). A by-name allow also lets
    a renamed file through; doc 04 records that risk. Allowing never touches the NT6 list. The usual
    own-rule caps apply.
    """

    subject: str
    source: PresetCatalog

    def apply(self, body: JsonObject) -> JsonObject:
        if self.subject.lower().endswith(".exe"):
            return self._allow_app(body)
        suffix = normalise_suffix(self.subject)
        category = next((r["category"] for r in body["domains"] if domain_key(r) == suffix), None)
        category = category or self._catalog_category("domain", suffix)
        change = SetDomainRule(suffix, category, "allow", self.source.nt6, self.source.domain_keys)
        return change.apply(body)

    def _allow_app(self, body: JsonObject) -> JsonObject:
        name = self.subject.casefold()
        by_name = next(
            (rule for rule in body["apps"] if not rule.get("sha256") and str(rule["name"]).casefold() == name), None
        )
        label = self.subject if by_name is None else by_name["name"]
        category = self._catalog_category("app", name) if by_name is None else by_name["category"]
        out = SetAppRule(None, label, category, "allow", self.source.app_keys).apply(body)
        out["apps"] = _name_rule_after_hash_rules(out["apps"], name)
        return out

    def _catalog_category(self, kind: str, key: str) -> str:
        entries = self.source.catalog.domains if kind == "domain" else self.source.catalog.apps
        return next((entry.category for entry in entries if entry.key == key), "uncategorized")


def _name_rule_after_hash_rules(apps: list[JsonObject], name: str) -> list[JsonObject]:
    """Move the by-name rule of ``name`` behind the last by-hash rule of that name, if it stands before it.

    The agent keeps the first name match while it waits for a hash (``Policy.evaluate_app``), and a by-hash
    block also matches by name then; behind it, the allow cannot win over the parent's by-hash choice.
    """

    def same_name(rule: JsonObject) -> bool:
        return str(rule["name"]).casefold() == name

    at = next(i for i, rule in enumerate(apps) if not rule.get("sha256") and same_name(rule))
    last_hash = max((i for i, rule in enumerate(apps) if rule.get("sha256") and same_name(rule)), default=-1)
    if last_hash < at:
        return apps
    rest = apps[:at] + apps[at + 1 :]
    return [*rest[:last_hash], apps[at], *rest[last_hash:]]  # the hash rule now sits at last_hash - 1
