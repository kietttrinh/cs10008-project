"""Decide whether a name the child typed is something this PC really blocks (T-100, Q5).

A "this was blocked by mistake" report is only useful to a parent if it names a domain or an
app that the rules or the guards actually blocked here. Without this check a child could send
any host-shaped text, and an invented name tells the parent nothing. Two sources count:

* the rules of the active policy (a rule whose verdict is not "allow"), and
* the last blocks the guards reported (a small ring of at most 50 names, kept in memory only
  for 24 hours, so nothing about browsing is written to disk).

Owner: SV-Client · Task: T-100
"""

from __future__ import annotations

from collections import OrderedDict

from ogk_core.domain.clock import Clock
from ogk_core.domain.policy import AppRule, DomainRule, ProcessInfo, Verdict

from ogk_agent.modules.subjects import normalize_domain

MAX_RECENT = 50
RECENT_SEC = 24 * 3600


class BlockedSubjects:
    """Remember the active rules and the recent blocks, and name the block a typed subject refers to.

    Owner: SV-Client · Task: T-100
    """

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._domain_rules: tuple[DomainRule, ...] = ()
        self._app_rules: tuple[AppRule, ...] = ()
        self._recent: OrderedDict[str, float] = OrderedDict()  # lower-case name -> monotonic time

    def set_rules(self, domain_rules: tuple[DomainRule, ...], app_rules: tuple[AppRule, ...]) -> None:
        self._domain_rules, self._app_rules = domain_rules, app_rules

    def note(self, name: str) -> None:
        """Remember a block the guards reported. The newest sighting of a name replaces the old one."""
        key = name.casefold()
        self._recent.pop(key, None)
        self._recent[key] = self._clock.monotonic()
        while len(self._recent) > MAX_RECENT:
            self._recent.popitem(last=False)

    def match_host(self, host: str) -> str | None:
        """The rule domain or recent block name that covers `host`, or None.

        The caller stores and sends THIS name, never the child's own text: a child could add
        free text as a sub-domain label ("some-secret-words.blocked.example").
        """
        rules = [r for r in self._domain_rules if r.verdict != Verdict.ALLOW and r.matches(host)]
        if rules:
            best = max(rules, key=lambda rule: len(rule.suffix))
            return normalize_domain(best.suffix)
        covering = [seen for seen in self._fresh_names() if host == seen or host.endswith("." + seen)]
        return max(covering, key=len, default=None)

    def match_exe(self, exe_name: str) -> str | None:
        """The app rule's own exe name, or the recently blocked name, that covers `exe_name`, or None."""
        process = ProcessInfo(exe_name, None)
        for rule in self._app_rules:
            if rule.verdict != Verdict.ALLOW and rule.matches(process):
                return rule.exe_name
        return exe_name.casefold() if exe_name.casefold() in self._fresh_names() else None

    def _fresh_names(self) -> set[str]:
        now = self._clock.monotonic()
        stale = [key for key, seen_at in self._recent.items() if now - seen_at > RECENT_SEC]
        for key in stale:
            del self._recent[key]
        return set(self._recent)
