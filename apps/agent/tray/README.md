# tray — tray application for the child · Owner: **SV-UI**

Runs in the child's session. **Only displays information and sends requests**, decides nothing (never locks by itself, never adds time by itself).

| File | Content | Task |
|------|---------|------|
| `app.py` | Icon, tooltip "X minutes left", menu, language switching | T-016, T-071 |
| `windows/` | Grace period, block reason, "What I used today", ask for time, "What my parents changed" | T-023, T-035, T-042, T-047, T-049 |
| `bridge.py` | Named-pipe client (SV-Client reviews) | T-015 |
| `fake_bridge.py` | Fake message script ✅ — build the tray without the service, runs on macOS/Linux | — |

Install PySide6: `uv sync --all-packages --extra tray` · Contract: `ogk_core/protocol/ipc.py` · Translation: `ogk_core.i18n.render_decision()`
