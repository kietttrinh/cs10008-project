# ogk_core — shared core (pure Python)

Imports no framework and no Windows API (checked in CI with `lint-imports`).

| Folder | Owner | Content |
|---------|-------|---------|
| `domain/` | **SV-Client** | Policy, 7×48 schedule, time meter, trusted time, domain matching, 7-field event |
| `protocol/messages.py`, `canonical.py` | **SV-Server** (Client reviews) | Agent ↔ server contract, JCS |
| `protocol/ipc.py` | **SV-Client + SV-UI** | Contract A: tray ↔ service |
| `crypto/` | **SV-Server** | Ed25519, AES-GCM |
| `i18n/`, `locales/` | **SV-UI** | VI/EN translation |

Tests: `uv run pytest packages/ogk_core/tests -q`
