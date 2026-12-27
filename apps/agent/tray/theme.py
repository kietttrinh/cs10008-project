"""Shared blue-scale retro/basic palette and bundled font loader for OGK Tray UI.

Derived from the OGK shield logo (``tray/assets/ogk.png``) with WCAG AA contrast (>= 4.5:1)
and crisp utilitarian geometry. Zero external assets.

Owner: SV-UI · Task: T-073
"""

from __future__ import annotations

import pathlib

ASSETS_DIR = pathlib.Path(__file__).resolve().parent / "assets"
FONTS_DIR = ASSETS_DIR / "fonts"
ICONS_DIR = ASSETS_DIR / "icons"

# Cerulean blue-scale tokens derived from ogk.png
PRIMARY = "#1D6FA5"
PRIMARY_DARK = "#165580"
SKY = "#5CB3E6"
INK = "#0F2D42"
MUTED = "#4A687D"
BG = "#F4F7F9"
SURFACE = "#FFFFFF"
SURFACE_ALT = "#EEF5FA"
BORDER = "#BDD6E6"
BORDER_SOFT = "#D8E6F0"
ICE_BG = "#E6F3FB"
ICE_BORDER = "#A8D4EE"
BACKDROP_DARK = "#0B1620"

# Semantic accents harmonized with the blue scale
SUCCESS_BG = "#DCFCE7"
SUCCESS_TEXT = "#15803D"
SUCCESS_BORDER = "#86EFAC"
WARN_BG = "#FEF3C7"
WARN_TEXT = "#92400E"
WARN_BORDER = "#FDE68A"
DANGER_BG = "#FEE2E2"
DANGER_TEXT = "#B91C1C"
DANGER_BORDER = "#FECACA"

FONT_SANS = '"IBM Plex Sans", "Segoe UI", sans-serif'
FONT_MONO = '"IBM Plex Mono", "Consolas", monospace'

_BUNDLED_FONT_FILES = (
    FONTS_DIR / "IBM_Plex_Sans" / "static" / "IBMPlexSans-Regular.ttf",
    FONTS_DIR / "IBM_Plex_Sans" / "static" / "IBMPlexSans-SemiBold.ttf",
    FONTS_DIR / "IBM_Plex_Sans" / "static" / "IBMPlexSans-Bold.ttf",
    FONTS_DIR / "IBM_Plex_Mono" / "IBMPlexMono-Regular.ttf",
    FONTS_DIR / "IBM_Plex_Mono" / "IBMPlexMono-Bold.ttf",
)

_FONTS_LOADED = False


def load_tray_fonts() -> None:
    """Register bundled IBM Plex TTF fonts with Qt once per process (no-op if files missing)."""
    global _FONTS_LOADED
    if _FONTS_LOADED:
        return
    try:
        from PySide6.QtGui import QFontDatabase
    except ImportError:
        return
    for path in _BUNDLED_FONT_FILES:
        if path.is_file():
            QFontDatabase.addApplicationFont(str(path))
    _FONTS_LOADED = True
