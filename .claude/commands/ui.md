---
description: Design or change a screen (child tray or parent dashboard) with UX review and mobile checks
argument-hint: <screen / change>
---
Screen: $ARGUMENTS

1. Identify the user (child 6–11, 12–15, or a parent on a phone) and the relevant principles (NT1, NT3, NT4, NT5).
2. Write the Vietnamese copy first in `ogk_core/locales/vi.json`, then the English version with the same keys in `en.json` (a friendly tone for children in both languages; `one/other` plurals for EN). Follow the checklist in `docs/en/06 §7` and `docs/en/08_I18N.md`.
2b. The screen must support runtime language switching: tray → subscribe to `tr.on_change` and implement `retranslate()`; dashboard → every template string goes through `t()`.
3. Dashboard: Jinja2 + HTMX + Alpine, self-hosted assets, mobile-first; use the `frontend-design` skill if available. Tray: PySide6/QML, a view only — logic lives in the service/ogk_core.
4. Ask the `ux-reviewer` subagent to grade it and fix according to its feedback.
5. Dashboard: use the `webapp-testing` skill (Playwright) to take 360×800 and 1280×800 screenshots **in both VI and EN**, check for no horizontal scroll, no text overflow, buttons ≥ 44 px; toggle VI↔EN and confirm the URL/filters are kept; attach the screenshots.
5b. Run `uv run python tools/guards/check_i18n.py`.
6. Do not add new data just to "decorate" the UI (NT2).
