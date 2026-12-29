"""CI must run the tray tests, not skip them: they skip by themselves when PySide6 is missing (T-124 part C).

With ``OGK_REQUIRE_TRAY=1`` (set in ``.github/workflows/ci.yml``) a PySide6 that cannot be imported stops
the whole run here. Locally Qt stays optional (``python tools/dev.py setup --tray``).

Owner: SV-UI · Task: T-124
"""

from __future__ import annotations

import importlib
import os

if os.environ.get("OGK_REQUIRE_TRAY") == "1":
    importlib.import_module("PySide6.QtWidgets")
