"""LockScreenPresenter: pure-Python NT1/NT3/NT4/NT6 full-screen lock state and VI/EN translation.

Owner: SV-UI · Task: T-080
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ogk_core.i18n.translator import Translator, render_decision
from ogk_core.protocol import ipc

from tray.windows.request_presenter import format_update_message

EMERGENCY_NUMBERS: tuple[str, ...] = ("111", "113", "114", "115")
_DEFAULT_NT6_DOMAINS: tuple[str, ...] = ("111.gov.vn", "moet.gov.vn")
_DEFAULT_NT6_PATH = Path(__file__).resolve().parents[4] / "data" / "nt6_allowlist.json"


def load_nt6_help_domains(path: Path | None = None) -> tuple[str, ...]:
    """Load always-allowed NT6 help domains from data/nt6_allowlist.json with a safe fallback."""
    target = path or _DEFAULT_NT6_PATH
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        domains = raw.get("domains", []) if isinstance(raw, dict) else []
        cleaned = tuple(d.strip() for d in domains if isinstance(d, str) and d.strip())
        return cleaned or _DEFAULT_NT6_DOMAINS
    except (OSError, ValueError, TypeError):
        return _DEFAULT_NT6_DOMAINS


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
    help_panel_body: str
    close_help_label: str
    secondary_notice: str
    lang_vi_label: str
    lang_en_label: str
    locale: str


class LockScreenPresenter:
    """Display-only full-screen lock state; never unlocks on its own. Owner: SV-UI · Task: T-080"""

    def __init__(self, tr: Translator, *, nt6_domains: tuple[str, ...] | None = None) -> None:
        self.tr = tr
        self._nt6_domains = tuple(nt6_domains) if nt6_domains else load_nt6_help_domains()
        self.active: bool = False
        self.generation: int = 0
        self.decision: ipc.DecisionView | None = None
        self.selected_help_domain: str = ""
        self._last_request_update: ipc.RequestUpdate | None = None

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
        """Open inline NT6 help panel for an allowlisted domain."""
        if domain in self._nt6_domains:
            self.selected_help_domain = domain
        return self.snapshot()

    def close_help_panel(self) -> LockSnapshot:
        """Close the inline NT6 help panel."""
        self.selected_help_domain = ""
        return self.snapshot()

    def snapshot(self) -> LockSnapshot:
        """Build a freshly translated snapshot in the active locale."""
        if self.decision is not None:
            reason_title, reason_body = render_decision(self.tr, self.decision.model_dump())
            if self.decision.set_by and self.decision.set_by not in reason_body:
                reason_body = f"{reason_body} {self.tr.t('lock.set_by', set_by=self.decision.set_by)}"
        else:
            reason_title, reason_body = "", ""
        if self._last_request_update is not None:
            req_kind = self._last_request_update.status
            req_text = format_update_message(self.tr, self._last_request_update)
        else:
            req_kind, req_text = "", ""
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
            help_domains=self._nt6_domains,
            selected_help_domain=self.selected_help_domain,
            help_panel_body=help_body,
            close_help_label=self.tr.t("common.close"),
            secondary_notice=self.tr.t("lock.secondary_notice"),
            lang_vi_label=self.tr.t("tray.lang_code.vi"),
            lang_en_label=self.tr.t("tray.lang_code.en"),
            locale=self.tr.locale,
        )
