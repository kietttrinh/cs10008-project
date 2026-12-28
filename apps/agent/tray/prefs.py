"""Child's local tray preferences in %APPDATA%/OGK/prefs.json — never sent to the service or server (F6.3, F6.7).

Owner: SV-UI · Task: T-016
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

import structlog
from ogk_core.i18n.translator import DEFAULT, SUPPORTED

log = structlog.get_logger(__name__)
THEME_MODES = ("light", "dark", "system")
DEFAULT_THEME = "system"


def default_prefs_path() -> Path:
    appdata = os.environ.get("APPDATA")
    return Path(appdata) / "OGK" / "prefs.json" if appdata else Path.home() / ".ogk" / "prefs.json"


class PrefsStore:
    """Reads/writes the child's own preferences file. Owner: SV-UI · Task: T-016, T-073"""

    def __init__(self, path: Path) -> None:
        self.path = path

    def _read(self) -> dict[str, object]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save_data(self, data: dict[str, object]) -> None:
        tmp_path: Path | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp.write(json.dumps(data))
                tmp_path = Path(tmp.name)
            os.replace(tmp_path, self.path)
        except OSError as exc:
            log.warning("prefs.save_failed", error_type=type(exc).__name__)
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    def load_locale(self) -> str | None:
        loc = self._read().get("locale")
        return loc if isinstance(loc, str) and loc in SUPPORTED else None

    def save_locale(self, code: str) -> None:
        data = self._read()
        data["locale"] = code
        self._save_data(data)

    def load_theme(self) -> str:
        mode = self._read().get("theme")
        return mode if isinstance(mode, str) and mode in THEME_MODES else DEFAULT_THEME

    def save_theme(self, mode: str) -> None:
        if mode not in THEME_MODES:
            return
        data = self._read()
        data["theme"] = mode
        self._save_data(data)


def windows_ui_language() -> str | None:
    """Windows display language, e.g. 'en_US'; None on other platforms or on error."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        import locale

        return locale.windows_locale.get(ctypes.windll.kernel32.GetUserDefaultUILanguage())
    except (AttributeError, OSError):
        return None


def _supported(code: str | None) -> str | None:
    if not code:
        return None
    base = code.replace("_", "-").split("-")[0].lower()
    return base if base in SUPPORTED else None


def initial_locale(prefs: PrefsStore, ui_lang_fn: Callable[[], str | None] = windows_ui_language) -> str:
    """Priority: saved choice > Windows UI language > 'vi' (F6.7)."""
    return prefs.load_locale() or _supported(ui_lang_fn()) or DEFAULT
