"""i18n OGK (F6). Owner: SV-UI.

 One shared JSON catalog for the tray, the dashboard and the service's notifications.

- Catalog: ogk_core/locales/<locale>.json, flat keys of the form "blocked.domain.body".
- Parameters: {name} (str.format_map), CLDR plurals via Babel: sub-keys {"one": ..., "other": ...}.
- Fallback: requested locale → "vi" (default) → the key itself (never crashes the UI).
- Locale-aware date/time/number formatting with Babel.
- Runtime language switching: Translator.set_locale() notifies every listener (Observer).
"""

from __future__ import annotations

import json
import pathlib
import string
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from babel import Locale
from babel.dates import format_datetime, format_timedelta
from babel.numbers import format_decimal

SUPPORTED = ("vi", "en")
DEFAULT = "vi"
_FMT = string.Formatter()


def placeholders(template: str) -> set[str]:
    return {name for _, name, _, _ in _FMT.parse(template) if name}


class Catalog:
    def __init__(self, locale: str, messages: dict[str, Any]) -> None:
        self.locale, self.messages = locale, messages
        self._plural = Locale.parse(locale).plural_form  # CLDR: vi only has "other", en has "one"/"other"

    @classmethod
    def load(cls, directory: pathlib.Path, locale: str) -> Catalog:
        return cls(locale, json.loads((directory / f"{locale}.json").read_text(encoding="utf-8")))

    def lookup(self, key: str, count: int | None) -> str | None:
        v = self.messages.get(key)
        if isinstance(v, dict):
            form = self._plural(count if count is not None else 0)
            return v.get(form) or v.get("other")
        return v


LOCALES_DIR = pathlib.Path(__file__).resolve().parent.parent / "locales"


class Translator:
    def __init__(self, directory: pathlib.Path = LOCALES_DIR, locale: str = DEFAULT) -> None:
        self.catalogs = {loc: Catalog.load(directory, loc) for loc in SUPPORTED}
        self.locale = self._normalize(locale)
        self._listeners: list[Callable[[str], None]] = []
        self.missing: set[tuple[str, str]] = set()

    @staticmethod
    def _normalize(locale: str | None) -> str:
        base = (locale or DEFAULT).replace("_", "-").split("-")[0].lower()
        return base if base in SUPPORTED else DEFAULT

    def on_change(self, fn: Callable[[str], None]) -> None:
        self._listeners.append(fn)

    def set_locale(self, locale: str) -> None:
        new = self._normalize(locale)
        if new != self.locale:
            self.locale = new
            for fn in self._listeners:
                fn(new)

    def t(self, key: str, /, count: int | None = None, locale: str | None = None, **params: Any) -> str:
        loc = self._normalize(locale) if locale else self.locale
        for cand in dict.fromkeys((loc, DEFAULT)):
            tpl = self.catalogs[cand].lookup(key, count)
            if tpl is not None:
                if cand != loc:
                    self.missing.add((loc, key))
                return tpl.format_map({**params, "count": count} if count is not None else params)
        self.missing.add((loc, key))
        return key  # showing the key beats crashing

    # ---- locale-aware formatting ----
    def dt(self, value: datetime, fmt: str = "short") -> str:
        return format_datetime(value, fmt, locale=self.locale)

    def duration(self, seconds: int) -> str:
        return format_timedelta(timedelta(seconds=seconds), threshold=1.1, locale=self.locale)

    def number(self, n: float) -> str:
        return format_decimal(n, locale=self.locale)


def negotiate(accept_language: str | None, user_pref: str | None = None) -> str:
    """Priority order: the user's saved choice > Accept-Language header > default 'vi'."""
    if user_pref and Translator._normalize(user_pref) == user_pref.split("-")[0].lower():
        return Translator._normalize(user_pref)
    items: list[tuple[float, str]] = []
    for part in (accept_language or "").split(","):
        lang, _, q = part.strip().partition(";q=")
        if lang:
            try:
                items.append((float(q) if q else 1.0, lang))
            except ValueError:
                continue
    for _, lang in sorted(items, key=lambda x: -x[0]):
        base = lang.split("-")[0].lower()
        if base in SUPPORTED:
            return base
    return DEFAULT


def render_decision(tr: Translator, d: dict[str, Any]) -> tuple[str, str]:
    """A block decision travels on the wire as CODES + parameters (not a translated sentence).
    The display side (tray/dashboard) translates it into the current viewer's language."""
    category = tr.t(f"category.{d['category']}") if d.get("category") else ""
    title = tr.t(f"blocked.{d['kind']}.title", subject=d["subject"])
    if d["reason_code"] == "schedule_closed" and not d.get("set_by"):
        reason_key = "reason.schedule_closed_anon"
    elif d["reason_code"] == "budget_exhausted" and d.get("minutes") is None:
        reason_key = "reason.budget_exhausted_no_minutes"
    else:
        reason_key = f"reason.{d['reason_code']}"
    body = tr.t(
        reason_key,
        category=category,
        set_by=d["set_by"],
        minutes=d.get("minutes", 0),
        count=d.get("minutes"),
    )
    return title, body
