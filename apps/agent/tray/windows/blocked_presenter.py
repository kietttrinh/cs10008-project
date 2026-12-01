"""BlockedPresenter: pure-Python NT4 block-reason rendering and VI/EN i18n state.

Owner: SV-UI · Task: T-035
"""

from __future__ import annotations

from dataclasses import dataclass

from ogk_core.i18n.translator import Translator, render_decision
from ogk_core.protocol import ipc

_KIND_ICONS: dict[str, str] = {
    "domain": "🌐",
    "app": "🧩",
    "quota": "⏳",
    "schedule": "🕒",
}


@dataclass(frozen=True)
class BlockedSnapshot:
    """Immutable translated view state for BlockedWindow. Owner: SV-UI · Task: T-035"""

    icon_glyph: str
    title: str
    category_label: str
    body: str
    wrong_block_label: str
    more_time_label: str
    close_label: str


class BlockedPresenter:
    """Display-only block explanation state; never unblocks or edits rules. Owner: SV-UI · Task: T-035"""

    def __init__(self, tr: Translator) -> None:
        self.tr = tr
        self.decision: ipc.DecisionView | None = None

    def show(self, msg: ipc.ShowBlocked) -> BlockedSnapshot:
        """Store raw DecisionView codes and build a translated snapshot."""
        self.decision = msg.decision
        return self.snapshot()

    def snapshot(self) -> BlockedSnapshot:
        """Build a freshly translated snapshot in the active locale."""
        if self.decision is None:
            return BlockedSnapshot(
                icon_glyph="🌐",
                title="",
                category_label="",
                body="",
                wrong_block_label=self.tr.t("tray.menu.wrong_block"),
                more_time_label=self.tr.t("tray.menu.more_time"),
                close_label=self.tr.t("common.close"),
            )
        d = self.decision
        title, body = render_decision(self.tr, d.model_dump())
        return BlockedSnapshot(
            icon_glyph=_KIND_ICONS.get(d.kind, "🌐"),
            title=title,
            category_label=self.tr.t(f"category.{d.category}"),
            body=body,
            wrong_block_label=self.tr.t("tray.menu.wrong_block"),
            more_time_label=self.tr.t("tray.menu.more_time"),
            close_label=self.tr.t("common.close"),
        )
