# web — parent dashboard · Owner: **SV-UI** (routes: **SV-Server**)

1. Build the templates first with fake data: `fixtures/*.json` → `viewmodels.py` → route `/web/demo/*`.
2. SV-Server implements the real use cases returning exactly those view models; integrating only swaps the data source.
3. Every string goes through `t('key')`; every HTMX form sends `X-CSRF-Token`; no `|safe`; self-hosted assets (no CDN).

Check: 360 px + 1280 px screenshots in VI and EN; checklist `docs/06 §7`.
