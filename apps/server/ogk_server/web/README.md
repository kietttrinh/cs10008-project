# web — parent dashboard · Owner: **SV-UI** (routes: **SV-Server**)

1. Build the templates first with fake data: `fixtures/*.json` → `viewmodels.py` → route `/web/demo/*` (served only with `OGK_ENV=dev`).
2. SV-Server implements the real use cases returning exactly those view models; `pages.py` renders the same templates with them (`api_mode`), and the scripts call `/api/v1`.
   Templates take every page address from `urls` (`nav.py`), never a literal `/web/demo/…`.
3. Every string goes through `t('key')`; every HTMX form sends `X-CSRF-Token`; no `|safe`; self-hosted assets (no CDN).

Check: 360 px + 1280 px screenshots in VI and EN; checklist `docs/06 §7`.
