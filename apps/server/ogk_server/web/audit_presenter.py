"""Words for the parent audit page (``audit.html``, F4.4): the stored codes and values become ``t()`` texts.

Internal ids, hashes and encodings are never shown. An action code without a text gets a general one,
and a detail this module does not know is left out, so a newer server row never prints raw data.

Owner: SV-UI · Task: T-121 (codes: spec T-047 §3b)
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ogk_core.i18n.translator import Translator

from ogk_server.application.policy_edit import effective_rows
from ogk_server.web.viewmodels import AuditEntryVM, AuditPageVM

UNKNOWN_ACTION = "dash.audit.action.unknown"
# Every code written with a ``child:`` or ``device:`` target (test_t121_audit_page.py checks the list).
ACTION_KEYS: Mapping[str, str] = {
    code: f"dash.audit.action.{code.replace('.', '_')}"
    for code in (
        "child.created",
        "child.data_exported",
        "child.deleted",
        "child.history_deleted",
        "command.issued",
        "consent_recorded",
        "device.clock_tamper_detected",
        "device.deprovisioned",
        "device.enroll_code_issued",
        "device.event_quota_exceeded",
        "device.idle_expired",
        "device.profile_bound",
        "device.profile_unbound",
        "device.revoked",
        "policy.app_blocked",
        "policy.app_rule_updated",
        "policy.app_unblocked",
        "policy.budget_updated",
        "policy.category_blocked",
        "policy.category_unblocked",
        "policy.category_updated",
        "policy.domain_blocked",
        "policy.domain_rule_updated",
        "policy.domain_unblocked",
        "policy.preset_applied",
        "policy.quota_updated",
        "policy.safesearch_updated",
        "policy.schedule_updated",
        "request.approved",
        "request.rejected",
        "token_reuse_detected",
    )
}
COMMAND_KEYS: Mapping[str, str] = {
    kind: f"dash.audit.action.command_{kind}" for kind in ("lock", "unlock", "add_minutes")
}
_LABELS: Mapping[str, Mapping[str, str]] = {
    "category": {
        code: f"category.{code}" for code in ("education", "entertainment", "social", "games", "adult", "uncategorized")
    },
    "verdict": {code: f"dash.verdict.{code}" for code in ("allow", "limit", "block")},
    "safesearch": {code: f"changes.safesearch.{code}" for code in ("strict", "moderate", "off")},
    "request": {code: f"dash.audit.value.{code}" for code in ("more_time", "wrong_block")},
    "via": {"cli": "dash.audit.value.organization"},
}


@dataclass(frozen=True)
class AuditDetailView:
    label: str
    text: str


@dataclass(frozen=True)
class AuditRowView:
    time_text: str
    action_text: str
    details: tuple[AuditDetailView, ...]
    entry: AuditEntryVM


def present_audit(vm: AuditPageVM, tr: Translator) -> list[AuditRowView]:
    """Rows of ``audit.html``; ``entry.ts`` already carries the child's local offset."""
    return [
        AuditRowView(_time(e.ts, tr) or e.ts or "—", _action(e, tr), _Details(e, tr).build(), e) for e in vm.entries
    ]


def _action(entry: AuditEntryVM, tr: Translator) -> str:
    key = ACTION_KEYS.get(entry.action_code, UNKNOWN_ACTION)
    if entry.action_code == "command.issued":
        key = COMMAND_KEYS.get(_code(entry.new_summary.get("kind")), key)
    return tr.t(key)


def _code(value: object) -> str:
    """A stored code as a safe dictionary key (a damaged row may hold a list here)."""
    return value if isinstance(value, str) else ""


def _time(raw: object, tr: Translator, like: str = "") -> str | None:
    """``raw`` in the reader's format, moved to the offset of ``like`` when that is given."""
    try:
        at = datetime.fromisoformat(_code(raw))
        zone = datetime.fromisoformat(like).tzinfo if like else None
        return tr.dt(at.astimezone(zone) if zone is not None and at.tzinfo is not None else at)
    except (ValueError, OverflowError, OSError):
        return None


class _Details:
    """The readable details of one entry, in a fixed order."""

    def __init__(self, entry: AuditEntryVM, tr: Translator) -> None:
        self._entry, self._tr = entry, tr
        self._old, self._new = entry.old_summary, entry.new_summary

    def build(self) -> tuple[AuditDetailView, ...]:
        known = self._entry.action_code in ACTION_KEYS
        found = (*self._subject(), *self._changes(), *self._facts()) if known else ()
        return tuple(AuditDetailView(self._tr.t(f"dash.audit.detail.{key}"), text) for key, text in found if text)

    def _subject(self) -> list[tuple[str, str | None]]:
        """What the rule is about; a removed rule has it only in the old value."""
        both = {**self._old, **self._new}
        name = self._text(both.get("name"))
        if name and both.get("sha256"):
            name = self._tr.t("dash.audit.value.exact_version", name=name)
        return [
            ("site", self._text(both.get("suffix"))),
            ("app", name),
            ("category", self._label("category", both.get("category"))),
        ]

    def _changes(self) -> list[tuple[str, str | None]]:
        return [
            ("days", self._changed_days()),
            ("quota_weekday", self._change("quota_weekday_min", self._minutes)),
            ("quota_weekend", self._change("quota_weekend_min", self._minutes)),
            ("budget", self._change("budget_min", self._minutes)),
            ("verdict", self._change("verdict", lambda v: self._label("verdict", v))),
            ("safesearch", self._change("safesearch", lambda v: self._label("safesearch", v))),
        ]

    def _facts(self) -> list[tuple[str, str | None]]:
        new = self._new
        preset = self._text(new.get("preset", new.get("age_preset")))
        return [
            ("request", self._label("request", new.get("kind"))),
            ("minutes", self._minutes(new.get("minutes"))),
            ("preset", None if preset == "custom" else preset),
            ("domains_added", self._number(new.get("domains_added"))),
            ("apps_added", self._number(new.get("apps_added"))),
            ("skipped_nt6", self._number(new.get("skipped_nt6"))),
            ("expires_at", _time(new.get("expires_at"), self._tr, self._entry.ts)),
            ("devices", self._number(new.get("devices"))),
            ("idle_days", self._number(new.get("idle_since_days"))),
            ("via", self._label("via", new.get("via"))),
        ]

    def _change(self, key: str, show: Callable[[Any], str | None]) -> str | None:
        """``old → new``; only the new value for a first one, nothing when it did not change."""
        before, after = show(self._old.get(key)), show(self._new.get(key))
        if before == after:
            return None
        if before is None:
            return after
        return f"{before} → {after or self._tr.t('dash.audit.value.none')}"

    def _changed_days(self) -> str | None:
        try:
            before, after = (effective_rows(v["weekday_b64"], v["weekend_b64"]) for v in (self._old, self._new))
        except (KeyError, TypeError, ValueError):  # a first policy, another kind of row, or a damaged value
            return None
        days = [self._tr.t(f"dash.day.{day}") for day in range(7) if before[day] != after[day]]
        return ", ".join(days)

    def _label(self, table: str, value: object) -> str | None:
        key = _LABELS[table].get(_code(value))
        return None if key is None else self._tr.t(key)

    def _minutes(self, value: object) -> str | None:
        shown = self._number(value)
        return None if shown is None else self._tr.t("dash.audit.value.minutes", n=shown)

    def _number(self, value: object) -> str | None:
        return self._tr.number(value) if isinstance(value, int) and not isinstance(value, bool) else None

    @staticmethod
    def _text(value: object) -> str | None:
        return value if isinstance(value, str) and value else None
