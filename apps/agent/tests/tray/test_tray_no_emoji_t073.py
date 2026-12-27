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
    "sun",
    "monitor",
    "film",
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
    assert "Be Vietnam Pro" in theme.FONT_SANS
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


def test_nt1_popup_follows_taskbar_edges() -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtCore import QPoint, QRect, QSize
    from tray.popup import _compute_popup_pos

    full = QRect(0, 0, 1920, 1080)
    size = QSize(380, 420)

    # Top taskbar (48 px high): popup docks right below the top bar.
    top_avail = QRect(0, 48, 1920, 1032)
    pos_top = _compute_popup_pos(full, top_avail, QRect(1700, 10, 24, 24), size)
    assert pos_top.y() == 56

    # Bottom taskbar (48 px high): popup docks above the bottom bar.
    bot_avail = QRect(0, 0, 1920, 1032)
    pos_bot = _compute_popup_pos(full, bot_avail, QRect(1700, 1044, 24, 24), size)
    assert pos_bot.y() == bot_avail.bottom() - size.height() - 8

    # Left taskbar (64 px wide): popup docks beside the left edge.
    left_avail = QRect(64, 0, 1856, 1080)
    pos_left = _compute_popup_pos(full, left_avail, QRect(16, 900, 24, 24), size)
    assert pos_left.x() == 76

    # Right taskbar (64 px wide): popup docks beside the right edge.
    right_avail = QRect(0, 0, 1856, 1080)
    pos_right = _compute_popup_pos(full, right_avail, QRect(1870, 900, 24, 24), size)
    assert pos_right.x() == right_avail.right() - size.width() - 12

    # Auto-hide top taskbar (avail == full) with cursor near top edge.
    pos_auto_top = _compute_popup_pos(full, full, QRect(), size, cursor_pos=QPoint(1700, 12))
    assert pos_auto_top.y() == 8


def test_f6_7_tray_theme_prefs_and_dropdown_menu(tmp_path: pathlib.Path) -> None:
    pytest.importorskip("PySide6")
    from ogk_core.i18n.translator import Translator
    from PySide6.QtWidgets import QApplication
    from tray import theme
    from tray.app import TrayApp
    from tray.prefs import PrefsStore
    from tray.presenter import TrayPresenter

    assert theme.palette(False) is theme.LIGHT_PALETTE
    assert theme.palette(True) is theme.DARK_PALETTE
    assert theme.resolve_is_dark("dark") is True
    assert theme.resolve_is_dark("light") is False

    app = QApplication.instance() or QApplication([])
    assert app is not None
    prefs = PrefsStore(tmp_path / "prefs.json")
    assert prefs.load_theme() == "system"
    tr = Translator(locale="vi")
    tray = TrayApp(tr, TrayPresenter(tr), prefs)

    # Dropdown menu has exactly 3 options in VI
    assert list(tray.popup.theme_actions.keys()) == ["light", "dark", "system"]
    assert tray.popup.theme_actions["light"].text() == "Sáng"
    assert tray.popup.theme_actions["dark"].text() == "Tối"
    assert tray.popup.theme_actions["system"].text() == "Theo hệ thống"

    # Switching to dark persists to prefs.json and updates stylesheet + checked state
    tray.popup.theme_actions["dark"].trigger()
    assert prefs.load_theme() == "dark"
    assert tray.popup.theme_actions["dark"].isChecked()
    assert theme.DARK_PALETTE.SURFACE in tray.popup.styleSheet()
    assert theme.DARK_PALETTE.SURFACE in tray.menu.styleSheet()
    assert theme.DARK_PALETTE.SURFACE_ALT in tray.popup.today_view.styleSheet()
    assert theme.DARK_PALETTE.SURFACE_ALT in tray.popup.rules_view.styleSheet()
    assert theme.DARK_PALETTE.SURFACE_ALT in tray.popup.changes_view.styleSheet()
    assert theme.DARK_PALETTE.SURFACE in tray.grace_window.styleSheet()
    assert theme.DARK_PALETTE.SURFACE in tray.blocked_window.styleSheet()
    assert theme.DARK_PALETTE.SURFACE in tray.request_dialog.styleSheet()
    assert theme.DARK_PALETTE.SURFACE in tray.lock_window.styleSheet()

    # Retranslate to EN updates dropdown labels without resetting theme choice
    tray.switch("en")
    assert tray.popup.theme_actions["light"].text() == "Light"
    assert tray.popup.theme_actions["dark"].text() == "Dark"
    assert tray.popup.theme_actions["system"].text() == "System"
    assert tray.popup.theme_actions["dark"].isChecked()

    # Lock screen exposes the same 3-way theme menu and wider center card
    assert list(tray.lock_window.theme_actions.keys()) == ["light", "dark", "system"]
    assert tray.lock_window.theme_actions["dark"].isChecked()
    assert tray.lock_window.card.minimumWidth() >= 520
    tray.lock_window.theme_actions["light"].trigger()
    assert prefs.load_theme() == "light"
    assert tray.popup.theme_actions["light"].isChecked()


def test_f6_7_hidden_subwindows_render_dark_pixels_when_shown(tmp_path: pathlib.Path) -> None:
    pytest.importorskip("PySide6")
    from ogk_core.i18n.translator import Translator
    from ogk_core.protocol import ipc
    from PySide6.QtWidgets import QApplication
    from tray import theme
    from tray.app import TrayApp
    from tray.fake_bridge import demo_script
    from tray.prefs import PrefsStore
    from tray.presenter import TrayPresenter

    app = QApplication.instance() or QApplication([])
    assert app is not None
    prefs = PrefsStore(tmp_path / "prefs.json")
    prefs.save_theme("dark")
    tr = Translator(locale="vi")
    tray = TrayApp(tr, TrayPresenter(tr), prefs)

    for msg in demo_script():
        if isinstance(msg, ipc.GraceStart):
            tray.grace_window.start(msg)
        elif isinstance(msg, ipc.ShowBlocked):
            tray.blocked_window.open_decision(msg)
    tray.request_dialog.open_request("more_time")
    app.processEvents()

    dark_surface = theme.DARK_PALETTE.SURFACE.lower()
    for widget in (tray.grace_window, tray.blocked_window.card, tray.request_dialog.card):
        img = widget.grab().toImage()
        assert img.pixelColor(10, 10).name().lower() == dark_surface
    tray.grace_window.dismiss()
    tray.blocked_window.dismiss()
    tray.request_dialog.dismiss()
