"""BlockedPresenter: pure-Python NT4 block-reason rendering and VI/EN i18n state.

Owner: SV-UI · Task: T-035
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from ogk_core.i18n.translator import Translator, render_decision
from ogk_core.protocol import ipc

DEFAULT_DEDUPE_SEC = 5.0
_MAX_RECENT_KEYS = 64

_KIND_ICONS: dict[str, str] = {
    "domain": "globe",
    "app": "puzzle",
    "quota": "hourglass",
    "schedule": "clock",
}


@dataclass(frozen=True)
class BlockedSnapshot:
    """Immutable translated view state for BlockedWindow. Owner: SV-UI · Task: T-035"""

    icon_glyph: str
    title: str
    category_label: str
    body: str
    wrong_block_label: str
    close_label: str
    can_appeal: bool = True


class BlockedPresenter:
    """Display-only block explanation state; never unblocks or edits rules. Owner: SV-UI · Task: T-035"""

    def __init__(
        self,
        tr: Translator,
        *,
        dedupe_sec: float = DEFAULT_DEDUPE_SEC,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.tr = tr
        self._dedupe_sec = dedupe_sec
        self._clock = clock
        self.decision: ipc.DecisionView | None = None
        self._recent: dict[tuple[str, str], float] = {}

    def _prune(self, now: float) -> None:
        expired = [k for k, ts in self._recent.items() if (now - ts) >= self._dedupe_sec]
        for k in expired:
            del self._recent[k]
        while len(self._recent) >= _MAX_RECENT_KEYS:
            oldest = min(self._recent, key=lambda k: self._recent[k])
            del self._recent[oldest]

    def show(self, msg: ipc.ShowBlocked) -> BlockedSnapshot:
        """Store raw DecisionView codes and build a translated snapshot."""
        now = self._clock()
        self._prune(now)
        self.decision = msg.decision
        self._recent[(msg.decision.kind, msg.decision.subject)] = now
        return self.snapshot()

    def accept(self, msg: ipc.ShowBlocked) -> BlockedSnapshot | None:
        """Accept a ShowBlocked unless the same (kind, subject) was shown within dedupe_sec."""
        now = self._clock()
        self._prune(now)
        key = (msg.decision.kind, msg.decision.subject)
        if key in self._recent:
            return None
        return self.show(msg)

    def snapshot(self) -> BlockedSnapshot:
        """Build a freshly translated snapshot in the active locale."""
        if self.decision is None:
            return BlockedSnapshot(
                icon_glyph="globe",
                title="",
                category_label="",
                body="",
                wrong_block_label=self.tr.t("tray.menu.wrong_block"),
                close_label=self.tr.t("common.close"),
                can_appeal=False,
            )
        d = self.decision
        title, body = render_decision(self.tr, d.model_dump())
        wrong_key = "blocked.app.wrong_block" if d.kind == "app" else "tray.menu.wrong_block"
        return BlockedSnapshot(
            icon_glyph=_KIND_ICONS.get(d.kind, "globe"),
            title=title,
            category_label=self.tr.t(f"category.{d.category}") if d.category else "",
            body=body,
            wrong_block_label=self.tr.t(wrong_key),
            close_label=self.tr.t("common.close"),
            can_appeal=bool(d.subject),
        )
