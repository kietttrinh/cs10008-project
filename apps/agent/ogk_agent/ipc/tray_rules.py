"""Turn the signed policy into the "My parents' rules" message for the tray (NT5).

A pure function: no I/O, no clock. Two choices need a reason.

- Names of adult sites and apps are counted, never listed. A child who opens this window must not
  get a directory of them ("What I used today" hides them for the same reason). One adult rule hides
  the name, even when another rule files the same name under a different category.
- A policy may hold 20 000 sites, but one pipe frame holds 64 KB. The message lists what fits,
  blocked entries first, and counts the rest, so the child is told that more rules exist.

Owner: SV-Client · Task: T-115
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from ogk_core.domain.policy import Policy, Verdict
from ogk_core.protocol import ipc

MAX_APPS = 100  # the limits of `ipc.RulesSummary`
MAX_SITES = 200
_ADULT = "adult"
_ORDER = {"block": 0, "limit": 1, "allow": 2}
_SET_BY_MAX = 64
_COUNT_DIGITS = 16  # room for the two `hidden` counters to grow while rows are given up


@dataclass(frozen=True, slots=True)
class _Row:
    """One rule before the choice of what to show. `key` compares names, `name` is what is sent."""

    key: str
    name: str
    category: str
    verdict: str


def rules_summary(policy: Policy) -> ipc.RulesSummary:
    """The rules of one child as codes and numbers. Raise ValueError when they cannot be sent.

    Owner: SV-Client · Task: T-115
    """
    apps, app_names = _shown(_app_rows(policy), MAX_APPS)
    sites, site_names = _shown(_site_rows(policy), MAX_SITES)
    report = ipc.RulesSummary(
        quota_weekday_min=policy.quota_min_weekday,
        quota_weekend_min=policy.quota_min_weekend,
        weekday_b64=policy.schedule_weekday.to_b64(),
        weekend_b64=policy.schedule_weekend.to_b64(),
        category_budgets=dict(policy.budgets),
        category_verdicts={category: verdict.value for category, verdict in policy.category_verdicts.items()},
        safesearch=policy.safesearch,
        set_by=policy.set_by_display[:_SET_BY_MAX],
        updated_at=policy.set_by_at,
    )
    _trim(apps, sites, ipc.MAX_FRAME - _size(report) - _COUNT_DIGITS)
    hidden = {"apps_hidden": app_names - len(apps), "sites_hidden": site_names - len(sites)}
    return report.model_copy(update={"apps": apps, "sites": sites, **hidden})


def _app_rows(policy: Policy) -> Iterable[_Row]:
    """One row per program name. Rules may name the same program by several hashes: show the strictest."""
    rows = [
        _Row(rule.exe_name.casefold(), rule.exe_name, rule.category, _effective(policy, rule.category, rule.verdict))
        for rule in policy.app_rules
    ]
    # Later entries of a dict win, so the strictest rule goes last and an adult one after all others.
    rows.sort(key=lambda row: (row.category == _ADULT, -_ORDER[row.verdict]))
    return {row.key: row for row in rows}.values()


def _site_rows(policy: Policy) -> Iterable[_Row]:
    """One row per site; the last rule of a site decides, as in `Policy`.

    A site that is, or lies under, a site with an adult rule counts as adult: `help.<name>` would
    show the hidden name too.
    """
    adult = {_site_key(rule.suffix) for rule in policy.domain_rules if rule.category == _ADULT}
    rows: dict[str, _Row] = {}
    for rule in policy.domain_rules:
        key = _site_key(rule.suffix)
        labels = key.split(".")
        hidden = any(".".join(labels[start:]) in adult for start in range(len(labels)))
        category = _ADULT if hidden else rule.category
        rows[key] = _Row(key, key, category, _effective(policy, rule.category, rule.verdict))
    return rows.values()


def _site_key(suffix: str) -> str:
    return suffix.lower().rstrip(".")


def _shown(rows: Iterable[_Row], limit: int) -> tuple[list[ipc.RuleItemView], int]:
    """The rows to send, blocked first and then by name, and how many names there are in all."""
    known = list(rows)
    visible = sorted((r for r in known if r.category != _ADULT), key=lambda r: (_ORDER[r.verdict], r.key))
    items = [
        ipc.RuleItemView.model_validate({"subject": r.name, "category": r.category, "verdict": r.verdict})
        for r in visible[:limit]
    ]
    return items, len(known)


def _trim(apps: list[ipc.RuleItemView], sites: list[ipc.RuleItemView], room: int) -> None:
    """Give up rows until both lists fit in `room` bytes: allowed rows first, blocked rows last."""
    used = sum(_size(item) + 1 for item in (*apps, *sites))  # + 1 for the comma
    while used > room:
        if not apps and not sites:
            raise ValueError("IPC message too large")
        longest = max((rows for rows in (apps, sites) if rows), key=lambda rows: (_ORDER[rows[-1].verdict], len(rows)))
        used -= _size(longest.pop()) + 1


def _size(message: ipc.RuleItemView | ipc.RulesSummary) -> int:
    return len(message.model_dump_json().encode("utf-8"))


def _effective(policy: Policy, category: str, verdict: Verdict) -> str:
    """A "limit" rule in a blocked category blocks (as `Policy` decides), so say "block"."""
    if verdict == Verdict.LIMIT and policy.category_verdicts.get(category) == Verdict.BLOCK:
        return Verdict.BLOCK.value
    return verdict.value
