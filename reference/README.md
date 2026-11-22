# reference/ — tested sample code

Minimal code, **tested on Linux (Python 3.12+)**, illustrating the hardest core parts. Use it as a starting point, then split it into the `packages/` + `apps/` structure following `docs/02_ARCHITECTURE.md §3`.

| File | Content | Requirements |
|------|---------|---------|
| `core.py` | JCS, 7×48 `Schedule`, `TrustedTime` (clock-tamper resistant), `UsageMeter` (state machine) | F1.1–F1.5 |
| `dnsguard.py` | UDP+TCP DNS forwarder, filter pipeline (NT6, DoH canary, SafeSearch, policy trie, cache), random-ID/port upstream, EDNS0, TC→TCP | F2.3, F2.5, F2.6 |
| `server.py` | FastAPI: idempotent ingest, `extra=forbid` schema, anti-IDOR in the repository, Ed25519 command signing, WebSocket hub | F3.1, F4.2, F4.3, F5 |
| `i18n.py`, `locales/{vi,en}.json` | Translator with runtime language switching (Observer), CLDR plurals, fallback, `Accept-Language`, date/number formatting (Babel), translating block reasons from codes | F6.1–F6.7 |
| `test_*.py` | 17 tests covering the main acceptance criteria | — |

```bash
cd reference
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -q          # 17 passed
```

> `server.py` uses a fake `X-Actor` header to demo authorization — **replace it with a real session cookie / JWT** (docs/04 §5) before use. In tests DnsGuard runs on port 15354 with a fake upstream; on Windows it runs on port 53 as SYSTEM.
