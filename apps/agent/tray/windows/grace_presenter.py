"""GracePresenter: pure-Python countdown and i18n state for the 60 s grace window.

Owner: SV-UI · Task: T-023
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc


@dataclass(frozen=True)
class GraceSnapshot:
    """Immutable translated view state for GraceWindow. Owner: SV-UI · Task: T-023"""

    title: str
    body: str
    reason: str
    done_label: str
    more_time_label: str
    compact_countdown: str
    minimize_tip: str
    expand_tip: str
    remaining_sec: int
    total_sec: int
    remaining_pct: int


class GracePresenter:
    """Display-only countdown state; never locks, unlocks or adds time. Owner: SV-UI · Task: T-023"""

    def __init__(self, tr: Translator, clock: Callable[[], float] = time.monotonic) -> None:
        self.tr = tr
        self._clock = clock
        self.decision: ipc.DecisionView | None = None
        self.total_sec = 0
        self.remaining_sec = 0
        self._deadline = 0.0
        self.active = False

    def start(self, msg: ipc.GraceStart) -> GraceSnapshot:
        """Start (or restart) countdown from a GraceStart message."""
        self.decision = msg.decision
        self.total_sec = max(0, msg.seconds)
        self._deadline = self._clock() + self.total_sec
        self.remaining_sec = self.total_sec
        self.active = True
        return self.snapshot()

    def tick(self) -> GraceSnapshot:
        """Recompute remaining seconds from the monotonic deadline, clamping at 0."""
        if self.active and self.remaining_sec > 0:
            self.remaining_sec = max(0, math.ceil(self._deadline - self._clock()))
        return self.snapshot()

    def stop(self) -> None:
        """Mark the grace countdown inactive."""
        self.active = False

    def _render_reason(self) -> str:
        if self.decision is None:
            return ""
        d = self.decision
        key = (
            "reason.schedule_closed_anon"
            if d.reason_code == "schedule_closed" and not d.set_by
            else f"reason.{d.reason_code}"
        )
        category = self.tr.t(f"category.{d.category}") if d.category else ""
        return self.tr.t(
            key,
            category=category,
            set_by=d.set_by,
            minutes=d.minutes or 0,
            count=d.minutes,
        )

    def snapshot(self) -> GraceSnapshot:
        """Build a freshly translated snapshot without mutating remaining_sec."""
        pct = min(100, max(0, round(self.remaining_sec * 100 / self.total_sec))) if self.total_sec > 0 else 0
        return GraceSnapshot(
            title=self.tr.t("grace.title"),
            body=self.tr.t("grace.body", count=self.remaining_sec),
            reason=self._render_reason(),
            done_label=self.tr.t("grace.done"),
            more_time_label=self.tr.t("tray.menu.more_time"),
            compact_countdown=f"⏳ {self.tr.t('grace.compact_seconds', seconds=self.remaining_sec)}",
            minimize_tip=self.tr.t("grace.minimize"),
            expand_tip=self.tr.t("grace.expand"),
            remaining_sec=self.remaining_sec,
            total_sec=self.total_sec,
            remaining_pct=pct,
        )
