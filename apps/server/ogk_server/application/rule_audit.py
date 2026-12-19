"""Audit rows for the rule groups of a policy: categories, budgets, domains, apps, SafeSearch (NT5, T-032).

One row per changed rule, so a parent's change is visible to the child as it happened. The three
T-075 codes (``policy.category_blocked`` …) are the same strings the agent writes in its own rule
log (``ogk_core/domain/rule_diff.py``), so both sides read alike; the four new codes (``…_updated``)
cover changes the T-075 set has no word for. Values are strings and ints only (the audit hash is JCS).
A rule that no longer exists has ``new = {"policy_version"}`` and nothing else.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

from collections.abc import Callable

from ogk_server.application.policy_changes import AuditChange, JsonObject

CATEGORY_BLOCKED = "policy.category_blocked"
CATEGORY_UNBLOCKED = "policy.category_unblocked"
CATEGORY_UPDATED = "policy.category_updated"
BUDGET_UPDATED = "policy.budget_updated"
DOMAIN_BLOCKED = "policy.domain_blocked"
DOMAIN_UNBLOCKED = "policy.domain_unblocked"
DOMAIN_RULE_UPDATED = "policy.domain_rule_updated"
APP_BLOCKED = "policy.app_blocked"
APP_UNBLOCKED = "policy.app_unblocked"
APP_RULE_UPDATED = "policy.app_rule_updated"
SAFESEARCH_UPDATED = "policy.safesearch_updated"

_Codes = tuple[str, str, str]  # (blocked, unblocked, updated)


def _by_key(rules: list[JsonObject], key: Callable[[JsonObject], str]) -> dict[str, JsonObject]:
    return {key(rule): rule for rule in rules}  # the last rule for a key wins, as on the PC


def _domain_key(rule: JsonObject) -> str:
    return str(rule["suffix"]).lower().rstrip(".")


def _app_key(rule: JsonObject) -> str:
    sha = rule.get("sha256")
    return f"hash:{sha}" if sha else f"name:{str(rule['name']).casefold()}"


def _rule_rows(
    old: dict[str, JsonObject],
    new: dict[str, JsonObject],
    codes: _Codes,
    fields: tuple[str, ...],
    version: JsonObject,
) -> list[AuditChange]:
    blocked, unblocked, updated = codes
    rows: list[AuditChange] = []
    for key in sorted(old.keys() | new.keys()):
        before, after = old.get(key), new.get(key)
        if before == after:
            continue
        if after is not None and after["verdict"] == "block":
            action = blocked
        elif before is not None and before["verdict"] == "block":
            action = unblocked
        else:
            action = updated
        shown_before = None if before is None else {name: before[name] for name in fields}
        shown_after = {} if after is None else {name: after[name] for name in fields}
        rows.append((action, shown_before, {**shown_after, **version}))
    return rows


def _category_rows(old: JsonObject, new: JsonObject, version: JsonObject) -> list[AuditChange]:
    rows: list[AuditChange] = []
    old_v, new_v = old["category_verdicts"], new["category_verdicts"]
    for category in sorted(old_v.keys() | new_v.keys()):
        before, after = old_v.get(category), new_v.get(category)
        if before == after:
            continue
        if after == "block":
            action = CATEGORY_BLOCKED
        elif before == "block":
            action = CATEGORY_UNBLOCKED
        else:
            action = CATEGORY_UPDATED
        old_value = None if before is None else {"category": category, "verdict": before}
        rows.append((action, old_value, {"category": category, "verdict": after, **version}))
    return rows


def _budget_rows(old: JsonObject, new: JsonObject, version: JsonObject) -> list[AuditChange]:
    rows: list[AuditChange] = []
    old_b = {b["category"]: b["minutes"] for b in old["budgets"]}
    new_b = {b["category"]: b["minutes"] for b in new["budgets"]}
    for category in sorted(old_b.keys() | new_b.keys()):
        before, after = old_b.get(category), new_b.get(category)
        if before == after:
            continue
        old_value = None if category not in old_b else {"category": category, "budget_min": before}
        new_value = {"category": category, **({"budget_min": after} if category in new_b else {}), **version}
        rows.append((BUDGET_UPDATED, old_value, new_value))
    return rows


def rule_audit_changes(old: JsonObject, new: JsonObject, *, list_rules: bool = True) -> list[AuditChange]:
    """The rule rows between two bodies; ``list_rules=False`` leaves out the domain and app rows (a preset)."""
    version = {"policy_version": new["version"]}
    rows = _category_rows(old, new, version) + _budget_rows(old, new, version)
    if list_rules:
        rows += _rule_rows(
            _by_key(old["domains"], _domain_key),
            _by_key(new["domains"], _domain_key),
            (DOMAIN_BLOCKED, DOMAIN_UNBLOCKED, DOMAIN_RULE_UPDATED),
            ("suffix", "category", "verdict"),
            version,
        )
        rows += _rule_rows(
            _by_key(old["apps"], _app_key),
            _by_key(new["apps"], _app_key),
            (APP_BLOCKED, APP_UNBLOCKED, APP_RULE_UPDATED),
            ("name", "sha256", "category", "verdict"),
            version,
        )
    if old["safesearch"] != new["safesearch"]:
        rows.append(
            (SAFESEARCH_UPDATED, {"safesearch": old["safesearch"]}, {"safesearch": new["safesearch"], **version})
        )
    return rows
