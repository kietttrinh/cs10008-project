"""Shared blue-scale retro/basic palette and bundled font loader for OGK Tray UI.

Derived from the OGK shield logo (``tray/assets/ogk.png``) with WCAG AA contrast (>= 4.5:1)
and crisp utilitarian geometry. Zero external assets.

Owner: SV-UI · Task: T-073
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass

ASSETS_DIR = pathlib.Path(__file__).resolve().parent / "assets"
FONTS_DIR = ASSETS_DIR / "fonts"
ICONS_DIR = ASSETS_DIR / "icons"


@dataclass(frozen=True)
class Palette:
    """Complete color palette for Light or Dark mode on Tray UI. Owner: SV-UI · Task: T-073"""

    PRIMARY: str
    PRIMARY_DARK: str
    PRIMARY_TEXT: str
    SKY: str
    INK: str
    MUTED: str
    BG: str
    SURFACE: str
    SURFACE_ALT: str
    BORDER: str
    BORDER_SOFT: str
    ICE_BG: str
    ICE_BORDER: str
    TONAL: str
    TONAL_HOVER: str
    NEUTRAL_TONAL: str
    BACKDROP_DARK: str
    SUCCESS_BG: str
    SUCCESS_TEXT: str
    SUCCESS_BORDER: str
    WARN_BG: str
    WARN_TEXT: str
    WARN_BORDER: str
    DANGER_BG: str
    DANGER_TEXT: str
    DANGER_BORDER: str
    DANGER_DEEP: str
    AMBER_ACCENT: str
    AMBER_BTN: str


LIGHT_PALETTE = Palette(
    PRIMARY="#1D6FA5",
    PRIMARY_DARK="#165580",
    PRIMARY_TEXT="#165580",
    SKY="#5CB3E6",
    INK="#0F2D42",
    MUTED="#4A687D",
    BG="#F4F7F9",
    SURFACE="#FFFFFF",
    SURFACE_ALT="#EEF5FA",
    BORDER="#BDD6E6",
    BORDER_SOFT="#D8E6F0",
    ICE_BG="#E6F3FB",
    ICE_BORDER="#A8D4EE",
    TONAL="#DCEBF5",
    TONAL_HOVER="#CBE2F2",
    NEUTRAL_TONAL="#E6EEF4",
    BACKDROP_DARK="#0B1620",
    SUCCESS_BG="#DCFCE7",
    SUCCESS_TEXT="#15803D",
    SUCCESS_BORDER="#86EFAC",
    WARN_BG="#FEF3C7",
    WARN_TEXT="#92400E",
    WARN_BORDER="#FDE68A",
    DANGER_BG="#FEE2E2",
    DANGER_TEXT="#B91C1C",
    DANGER_BORDER="#FECACA",
    DANGER_DEEP="#7F1D1D",
    AMBER_ACCENT="#D97706",
    AMBER_BTN="#B45309",
)

DARK_PALETTE = Palette(
    PRIMARY="#1D6FA5",
    PRIMARY_DARK="#247CB8",
    PRIMARY_TEXT="#7AC7F2",
    SKY="#5CB3E6",
    INK="#E6F0F7",
    MUTED="#B7CDE0",
    BG="#0B1620",
    SURFACE="#10202E",
    SURFACE_ALT="#162A3B",
    BORDER="#2B4A63",
    BORDER_SOFT="#203A4F",
    ICE_BG="#163046",
    ICE_BORDER="#275070",
    TONAL="#1C354A",
    TONAL_HOVER="#24445E",
    NEUTRAL_TONAL="#1A2E3F",
    BACKDROP_DARK="#070E14",
    SUCCESS_BG="#113322",
    SUCCESS_TEXT="#6EE7A0",
    SUCCESS_BORDER="#1E5238",
    WARN_BG="#38260B",
    WARN_TEXT="#E2B06A",
    WARN_BORDER="#4F3610",
    DANGER_BG="#3B1717",
    DANGER_TEXT="#FCA5A5",
    DANGER_BORDER="#5C2424",
    DANGER_DEEP="#FECACA",
    AMBER_ACCENT="#D97706",
    AMBER_BTN="#B45309",
)


def palette(dark: bool = False) -> Palette:
    """Return the active Light or Dark tray color palette."""
    return DARK_PALETTE if dark else LIGHT_PALETTE


def resolve_is_dark(mode: str) -> bool:
    """Resolve ``light`` / ``dark`` / ``system`` into a concrete dark-mode boolean."""
    if mode == "dark":
        return True
    if mode == "light":
        return False
    try:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QGuiApplication

        hints = QGuiApplication.styleHints()
        if hints is not None:
            return bool(hints.colorScheme() == Qt.ColorScheme.Dark)
    except (AttributeError, ImportError):
        pass
    return False


# Cerulean blue-scale tokens derived from ogk.png (Light defaults)
PRIMARY = LIGHT_PALETTE.PRIMARY
PRIMARY_DARK = LIGHT_PALETTE.PRIMARY_DARK
SKY = LIGHT_PALETTE.SKY
INK = LIGHT_PALETTE.INK
MUTED = LIGHT_PALETTE.MUTED
BG = LIGHT_PALETTE.BG
SURFACE = LIGHT_PALETTE.SURFACE
SURFACE_ALT = LIGHT_PALETTE.SURFACE_ALT
BORDER = LIGHT_PALETTE.BORDER
BORDER_SOFT = LIGHT_PALETTE.BORDER_SOFT
ICE_BG = LIGHT_PALETTE.ICE_BG
ICE_BORDER = LIGHT_PALETTE.ICE_BORDER
TONAL = LIGHT_PALETTE.TONAL
TONAL_HOVER = LIGHT_PALETTE.TONAL_HOVER
NEUTRAL_TONAL = LIGHT_PALETTE.NEUTRAL_TONAL
BACKDROP_DARK = LIGHT_PALETTE.BACKDROP_DARK

# Semantic accents harmonized with the blue scale (Light defaults)
SUCCESS_BG = LIGHT_PALETTE.SUCCESS_BG
SUCCESS_TEXT = LIGHT_PALETTE.SUCCESS_TEXT
SUCCESS_BORDER = LIGHT_PALETTE.SUCCESS_BORDER
WARN_BG = LIGHT_PALETTE.WARN_BG
WARN_TEXT = LIGHT_PALETTE.WARN_TEXT
WARN_BORDER = LIGHT_PALETTE.WARN_BORDER
DANGER_BG = LIGHT_PALETTE.DANGER_BG
DANGER_TEXT = LIGHT_PALETTE.DANGER_TEXT
DANGER_BORDER = LIGHT_PALETTE.DANGER_BORDER

FONT_SANS = '"Be Vietnam Pro", "Segoe UI", sans-serif'
FONT_MONO = '"IBM Plex Mono", "Consolas", monospace'

_BUNDLED_FONT_FILES = (
    FONTS_DIR / "Be_Vietnam_Pro" / "BeVietnamPro-Regular.ttf",
    FONTS_DIR / "Be_Vietnam_Pro" / "BeVietnamPro-Medium.ttf",
    FONTS_DIR / "Be_Vietnam_Pro" / "BeVietnamPro-SemiBold.ttf",
    FONTS_DIR / "Be_Vietnam_Pro" / "BeVietnamPro-Bold.ttf",
    FONTS_DIR / "IBM_Plex_Mono" / "IBMPlexMono-Regular.ttf",
    FONTS_DIR / "IBM_Plex_Mono" / "IBMPlexMono-SemiBold.ttf",
    FONTS_DIR / "IBM_Plex_Mono" / "IBMPlexMono-Bold.ttf",
)

_FONTS_LOADED = False


def apply_stylesheet(widget: object, qss: str) -> None:
    """Apply ``qss`` and re-polish ``widget`` and all QWidget descendants (even while hidden)."""
    from PySide6.QtWidgets import QWidget

    if not isinstance(widget, QWidget):
        return
    widget.setStyleSheet(qss)
    style = widget.style()
    if style is None:
        return
    for child in (widget, *widget.findChildren(QWidget)):
        style.unpolish(child)
        style.polish(child)
        child.update()


def load_tray_fonts() -> None:
    """Register bundled Be Vietnam Pro & IBM Plex Mono TTF fonts with Qt once per process."""
    global _FONTS_LOADED
    if _FONTS_LOADED:
        return
    try:
        from PySide6.QtGui import QFont, QFontDatabase
        from PySide6.QtWidgets import QApplication
    except ImportError:
        return
    loaded_any = False
    for path in _BUNDLED_FONT_FILES:
        if path.is_file() and QFontDatabase.addApplicationFont(str(path)) >= 0:
            loaded_any = True
    app = QApplication.instance()
    if loaded_any and isinstance(app, QApplication):
        app.setFont(QFont("Be Vietnam Pro", 10))
    _FONTS_LOADED = True
