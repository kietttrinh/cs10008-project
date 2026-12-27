"""Self-hosted Lucide SVG icon loader for PySide6 tray widgets (zero OS emojis, zero CDN).

Owner: SV-UI · Task: T-073
"""

from __future__ import annotations

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from tray import theme

_PIXMAP_CACHE: dict[tuple[str, int, str], QPixmap] = {}


def _load_svg_bytes(name: str, color: str) -> bytes | None:
    path = theme.ICONS_DIR / f"{name}.svg"
    if not path.is_file():
        return None
    raw = path.read_text(encoding="utf-8")
    return raw.replace('stroke="currentColor"', f'stroke="{color}"').encode("utf-8")


def render_pixmap(name: str, size: int = 16, color: str = theme.PRIMARY_DARK) -> QPixmap:
    """Render a bundled Lucide SVG icon to a transparent ``QPixmap`` of ``size x size``."""
    key = (name, size, color)
    cached = _PIXMAP_CACHE.get(key)
    if cached is not None:
        return cached
    data = _load_svg_bytes(name, color) or _load_svg_bytes("shield", color)
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    if data is not None:
        renderer = QSvgRenderer(QByteArray(data))
        if renderer.isValid():
            painter = QPainter(pm)
            renderer.render(painter, QRectF(0.0, 0.0, float(size), float(size)))
            painter.end()
    _PIXMAP_CACHE[key] = pm
    return pm


def render_icon(name: str, size: int = 16, color: str = theme.PRIMARY_DARK) -> QIcon:
    """Return a ``QIcon`` backed by the rendered Lucide SVG pixmap."""
    return QIcon(render_pixmap(name, size=size, color=color))
