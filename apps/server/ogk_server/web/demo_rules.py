"""Demo-mode rule mutations & validation for /web/demo/rules (T-035 Dashboard).

Mirrors T-032's validation rules (suffix format, exe file name, budget bounds, NT6 allowlist)
on top of the static ``rules.json`` fixture so SV-UI can preview and test the UI without a DB.

Owner: SV-UI · Task: T-035
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Literal, cast

from fastapi import HTTPException
from fastapi.datastructures import FormData
from ogk_core.domain.policy import HOSTNAME_MAX_LENGTH, HOSTNAME_PATTERN, ProcessInfo

from ogk_server.application.catalog import CATEGORIES, VERDICTS, Nt6List, normalise_suffix
from ogk_server.application.presets import PRESET_6_11
from ogk_server.infra.catalog_loader import load_nt6
from ogk_server.web.viewmodels import AppRuleVM, CategoryRuleVM, DomainRuleVM, RulesPageVM

VerdictLit = Literal["allow", "block", "limit"]
SafeSearchLit = Literal["strict", "moderate", "off"]

_HOSTNAME = re.compile(HOSTNAME_PATTERN)
_SAFESEARCH = frozenset({"strict", "moderate", "off"})
_NT6_FILE = Path(__file__).resolve().parents[4] / "data" / "nt6_allowlist.json"


@lru_cache(maxsize=1)
def _nt6() -> Nt6List:
    return load_nt6(_NT6_FILE)


def _valid_category(raw: str) -> str:
    cat = raw.strip().lower()
    if cat not in CATEGORIES:
        raise HTTPException(status_code=422, detail="invalid_category")
    return cat


def _valid_verdict(raw: str) -> VerdictLit:
    verdict = raw.strip().lower()
    if verdict not in VERDICTS:
        raise HTTPException(status_code=422, detail="invalid_verdict")
    return cast(VerdictLit, verdict)


def _valid_suffix(raw: str) -> str:
    name = normalise_suffix(raw.strip())
    if not name or len(name) > HOSTNAME_MAX_LENGTH or not _HOSTNAME.fullmatch(name) or "." not in name:
        raise HTTPException(status_code=422, detail="invalid_suffix")
    return name


def _valid_exe(raw: str) -> str:
    try:
        return str(ProcessInfo(raw.strip(), None).exe_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid_exe") from exc


def _valid_budget(raw: str) -> int | None:
    text = raw.strip()
    if not text:
        return None
    try:
        mins = int(text)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid_budget") from exc
    if not (0 <= mins <= 1440):
        raise HTTPException(status_code=422, detail="budget_out_of_range")
    return mins


def _apply_category(base: RulesPageVM, form: FormData) -> RulesPageVM:
    cat = _valid_category(str(form.get("category", "")))
    verdict = _valid_verdict(str(form.get("verdict", "")))
    budget = _valid_budget(str(form.get("budget_min", "")))
    updated = [CategoryRuleVM(cat, verdict, budget) if row.category == cat else row for row in base.categories]
    return RulesPageVM(
        base.child_id, base.policy_version + 1, base.safesearch, updated, list(base.apps), list(base.domains)
    )


def _apply_domain(base: RulesPageVM, action: str, form: FormData, nt6: Nt6List) -> RulesPageVM:
    suffix = _valid_suffix(str(form.get("suffix", "")))
    if action == "domain_delete":
        domains = [d for d in base.domains if d.suffix != suffix]
        return RulesPageVM(
            base.child_id, base.policy_version + 1, base.safesearch, list(base.categories), list(base.apps), domains
        )
    cat = _valid_category(str(form.get("category", "")))
    verdict = _valid_verdict(str(form.get("verdict", "")))
    if verdict != "allow" and nt6.protects(suffix):
        raise HTTPException(status_code=422, detail="nt6_protected")
    domains = [d for d in base.domains if d.suffix != suffix]
    domains.append(DomainRuleVM(suffix=suffix, category=cat, verdict=verdict))
    return RulesPageVM(
        base.child_id, base.policy_version + 1, base.safesearch, list(base.categories), list(base.apps), domains
    )


def _apply_app(base: RulesPageVM, action: str, form: FormData) -> RulesPageVM:
    exe = _valid_exe(str(form.get("exe", "")))
    sha = str(form.get("sha256", "")).strip() or None
    if action == "app_delete":
        apps = [
            a
            for a in base.apps
            if not (a.sha256 == sha if sha else (a.sha256 is None and a.name.casefold() == exe.casefold()))
        ]
        return RulesPageVM(
            base.child_id, base.policy_version + 1, base.safesearch, list(base.categories), apps, list(base.domains)
        )
    cat = _valid_category(str(form.get("category", "")))
    verdict = _valid_verdict(str(form.get("verdict", "")))
    apps = [a for a in base.apps if a.name.casefold() != exe.casefold() or a.sha256 is not None]
    apps.append(AppRuleVM(name=exe, category=cat, verdict=verdict, sha256=None))
    return RulesPageVM(
        base.child_id, base.policy_version + 1, base.safesearch, list(base.categories), apps, list(base.domains)
    )


def apply_demo_rule_action(base: RulesPageVM, form: FormData, *, nt6: Nt6List | None = None) -> RulesPageVM:
    """Apply one validated demo form action to ``base`` and return the updated ``RulesPageVM``."""
    action = str(form.get("rule_action") or "").strip()
    if action == "preset":
        cats = [CategoryRuleVM(cat, v, b) for cat, (v, b) in PRESET_6_11.items()]
        return RulesPageVM(
            base.child_id, base.policy_version + 1, base.safesearch, cats, list(base.apps), list(base.domains)
        )
    if action == "safesearch":
        level = str(form.get("level", "")).strip()
        if level not in _SAFESEARCH:
            raise HTTPException(status_code=422, detail="invalid_safesearch")
        return RulesPageVM(
            base.child_id,
            base.policy_version + 1,
            cast(SafeSearchLit, level),
            list(base.categories),
            list(base.apps),
            list(base.domains),
        )
    if action == "category":
        return _apply_category(base, form)
    if action in ("domain_add", "domain_delete"):
        return _apply_domain(base, action, form, nt6 if nt6 is not None else _nt6())
    if action in ("app_add", "app_delete"):
        return _apply_app(base, action, form)
    raise HTTPException(status_code=422, detail="invalid_action")
