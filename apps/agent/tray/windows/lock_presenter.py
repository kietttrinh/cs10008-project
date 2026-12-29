"""LockScreenPresenter: pure-Python NT1/NT3/NT4/NT6 full-screen lock state and VI/EN translation.

Owner: SV-UI · Task: T-080
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ogk_core.i18n.translator import Translator, render_decision
from ogk_core.protocol import ipc

from tray.windows.request_presenter import format_update_message

EMERGENCY_NUMBERS: tuple[str, ...] = ("111", "113", "114", "115")
_DEFAULT_NT6_DOMAINS: tuple[str, ...] = ("111.gov.vn", "moet.gov.vn")
_DEFAULT_NT6_PATH = Path(__file__).resolve().parents[4] / "data" / "nt6_allowlist.json"
_MAX_EXTRA_HELP_DOMAINS = 10
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def _normalize_help_domain(raw: str) -> str | None:
    cleaned = raw.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253 or not _HOST_RE.match(cleaned):
        return None
    return cleaned


def load_nt6_help_domains(path: Path | None = None) -> tuple[str, ...]:
    """Load mandatory always-allowed NT6 help domains from data/nt6_allowlist.json."""
    target = path or _DEFAULT_NT6_PATH
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        domains = raw.get("domains", []) if isinstance(raw, dict) else []
        cleaned = tuple(d for item in domains if isinstance(item, str) and (d := _normalize_help_domain(item)))
        return cleaned or _DEFAULT_NT6_DOMAINS
    except (OSError, ValueError, TypeError):
        return _DEFAULT_NT6_DOMAINS


def is_allowed_help_url(url: str, allowed_domains: Iterable[str]) -> bool:
    """Allow only https:// URLs whose host equals or is a subdomain of an allowed help domain."""
    if url == "about:blank":
        return True
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    for domain in allowed_domains:
        norm = _normalize_help_domain(domain)
        if norm and (host == norm or host.endswith(f".{norm}")):
            return True
    return False


@dataclass(frozen=True)
class LockSnapshot:
    """Immutable translated view state for LockScreenWindow. Owner: SV-UI · Task: T-080"""

    active: bool
    generation: int
    app_name: str
    title: str
    reason_title: str
    reason_body: str
    more_time_label: str
    request_status_kind: str
    request_status_text: str
    emergency_heading: str
    emergency_body: str
    help_heading: str
    help_domains: tuple[str, ...]
    selected_help_domain: str
    selected_help_url: str
    help_panel_body: str
    close_help_label: str
    secondary_notice: str
    lang_vi_label: str
    lang_en_label: str
    locale: str
    theme_menu_label: str = ""
    theme_light_label: str = ""
    theme_dark_label: str = ""
    theme_system_label: str = ""


class LockScreenPresenter:
    """Display-only full-screen lock state; never unlocks on its own. Owner: SV-UI · Task: T-080"""

    def __init__(self, tr: Translator, *, nt6_domains: tuple[str, ...] | None = None) -> None:
        self.tr = tr
        base = (
            tuple(d for item in nt6_domains if (d := _normalize_help_domain(item)))
            if nt6_domains
            else load_nt6_help_domains()
        )
        self._mandatory_domains: tuple[str, ...] = base or _DEFAULT_NT6_DOMAINS
        self._extra_domains: tuple[str, ...] = ()
        self.active: bool = False
        self.generation: int = 0
        self.decision: ipc.DecisionView | None = None
        self.selected_help_domain: str = ""
        self._last_request_update: ipc.RequestUpdate | None = None

    @property
    def help_domains(self) -> tuple[str, ...]:
        """Mandatory NT6 domains (cannot be removed) plus any parent-added extra domains."""
        return self._mandatory_domains + self._extra_domains

    def set_extra_help_domains(self, domains: Iterable[str]) -> LockSnapshot:
        """Add parent-configured help domains (e.g. school site); mandatory NT6 domains stay locked."""
        mandatory = set(self._mandatory_domains)
        extras: list[str] = []
        seen: set[str] = set()
        for raw in domains:
            if not isinstance(raw, str):
                continue
            norm = _normalize_help_domain(raw)
            if norm and norm not in mandatory and norm not in seen:
                extras.append(norm)
                seen.add(norm)
                if len(extras) >= _MAX_EXTRA_HELP_DOMAINS:
                    break
        self._extra_domains = tuple(extras)
        if self.selected_help_domain and self.selected_help_domain not in self.help_domains:
            self.selected_help_domain = ""
        return self.snapshot()

    def apply_show(self, msg: ipc.ShowLockScreen) -> LockSnapshot | None:
        """Accept ShowLockScreen unless its generation is older than the current generation."""
        if msg.generation < self.generation:
            return None
        self.active = True
        self.generation = msg.generation
        self.decision = msg.decision
        return self.snapshot()

    def apply_clear(self, msg: ipc.ClearLockScreen) -> LockSnapshot | None:
        """Dismiss lock when generation == 0 or generation >= current; ignore stale clears."""
        if msg.generation > 0 and msg.generation < self.generation:
            return None
        self.active = False
        self.generation = max(self.generation, msg.generation)
        self.decision = None
        self.selected_help_domain = ""
        self._last_request_update = None
        return self.snapshot()

    def on_disconnected(self) -> LockSnapshot:
        """Dismiss overlay immediately on pipe disconnect (NT1) and reset generation."""
        self.active = False
        self.generation = 0
        self.decision = None
        self.selected_help_domain = ""
        self._last_request_update = None
        return self.snapshot()

    def apply_request_update(self, msg: ipc.RequestUpdate) -> LockSnapshot:
        """Show latest parent reply status inline on the lock screen (no free-text chat)."""
        self._last_request_update = msg
        return self.snapshot()

    def select_help_domain(self, domain: str) -> LockSnapshot:
        """Open embedded help view only for a domain in the allowed help list."""
        norm = _normalize_help_domain(domain)
        if norm and norm in self.help_domains:
            self.selected_help_domain = norm
        return self.snapshot()

    def close_help_panel(self) -> LockSnapshot:
        """Close the embedded help view and return to the lock card."""
        self.selected_help_domain = ""
        return self.snapshot()

    def snapshot(self) -> LockSnapshot:
        """Build a freshly translated snapshot in the active locale."""
        if self.decision is not None:
            reason_title, reason_body = render_decision(self.tr, self.decision.model_dump())
            if self.decision.reason_code == "parent_lock":
                # A parent locked the PC by hand: that person set no rule. Always say who it was (NT4, T-122).
                set_by = self.decision.set_by.strip() or self.tr.t("rule.set_by.fallback")
                reason_body = f"{reason_body} {self.tr.t('lock.locked_by', set_by=set_by)}"
            elif self.decision.set_by and self.decision.set_by not in reason_body:
                reason_body = f"{reason_body} {self.tr.t('lock.set_by', set_by=self.decision.set_by)}"
        else:
            reason_title, reason_body = "", ""
        req_kind: str = ""
        req_text = ""
        if self._last_request_update is not None:
            req_kind = self._last_request_update.status
            req_text = format_update_message(self.tr, self._last_request_update)
        selected_url = f"https://{self.selected_help_domain}/" if self.selected_help_domain else ""
        help_body = (
            self.tr.t("lock.help.panel_body", domain=self.selected_help_domain) if self.selected_help_domain else ""
        )
        return LockSnapshot(
            active=self.active,
            generation=self.generation,
            app_name=self.tr.t("app.name"),
            title=self.tr.t("lock.title"),
            reason_title=reason_title,
            reason_body=reason_body,
            more_time_label=self.tr.t("lock.ask_more_time"),
            request_status_kind=req_kind,
            request_status_text=req_text,
            emergency_heading=self.tr.t("lock.emergency.heading"),
            emergency_body=self.tr.t("lock.emergency.body"),
            help_heading=self.tr.t("lock.help.heading"),
            help_domains=self.help_domains,
            selected_help_domain=self.selected_help_domain,
            selected_help_url=selected_url,
            help_panel_body=help_body,
            close_help_label=self.tr.t("common.close"),
            secondary_notice=self.tr.t("lock.secondary_notice"),
            lang_vi_label=self.tr.t("tray.lang_code.vi"),
            lang_en_label=self.tr.t("tray.lang_code.en"),
            locale=self.tr.locale,
            theme_menu_label=self.tr.t("tray.theme.menu"),
            theme_light_label=self.tr.t("tray.theme.light"),
            theme_dark_label=self.tr.t("tray.theme.dark"),
            theme_system_label=self.tr.t("tray.theme.system"),
        )
