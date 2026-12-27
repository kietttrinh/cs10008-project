"""Owner: SV-UI · Task: T-073 — Tray zero-emoji guard, static Lucide SVG icons, and blue-scale theme tests (F6.1)."""

from __future__ import annotations

import pathlib
import re

import pytest

TRAY_DIR = pathlib.Path(__file__).resolve().parents[2] / "tray"
EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF\uFE0F]")

REQUIRED_ICONS = (
    "shield",
    "chart-column",
    "scroll-text",
    "bell",
    "clock",
    "hand",
    "lock",
    "lock-open",
    "globe",
    "puzzle",
    "book-open",
    "gamepad-2",
    "clapperboard",
    "message-circle",
    "folder",
    "search",
    "circle-check",
    "save",
    "moon",
    "circle-dot",
    "info",
    "calendar",
    "target",
    "sparkles",
    "pause",
    "hourglass",
    "clipboard-list",
    "timer",
)


def test_f6_1_tray_source_contains_zero_emojis() -> None:
    offenders: list[str] = []
    for path in sorted(TRAY_DIR.rglob("*.py")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if EMOJI_RE.search(line):
                offenders.append(f"{path.relative_to(TRAY_DIR)}:{lineno}: {line.strip()}")
    assert not offenders, "Emojis found in tray source:\n" + "\n".join(offenders)


def test_f6_1_tray_theme_exposes_logo_blue_scale_tokens() -> None:
    from tray import theme

    assert theme.PRIMARY == "#1D6FA5"
    assert theme.PRIMARY_DARK == "#165580"
    assert theme.INK == "#0F2D42"
    assert theme.BG == "#F4F7F9"
    assert theme.SURFACE == "#FFFFFF"
    assert theme.BORDER == "#BDD6E6"
    assert "IBM Plex Sans" in theme.FONT_SANS
    assert "IBM Plex Mono" in theme.FONT_MONO


def test_f6_1_tray_icons_render_all_lucide_svgs() -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication
    from tray import icons

    app = QApplication.instance() or QApplication([])
    assert app is not None
    for name in REQUIRED_ICONS:
        pm = icons.render_pixmap(name, size=16)
        assert not pm.isNull(), f"Null pixmap for icon {name}"
        assert pm.width() == 16 and pm.height() == 16
        ico = icons.render_icon(name, size=16)
        assert not ico.isNull(), f"Null icon for icon {name}"
