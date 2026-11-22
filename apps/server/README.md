# ogk_server — backend · Owner: **SV-Server** (except `web/templates`, `web/static`, `web/fixtures`, owned by **SV-UI**)

| Folder | Owner | Content |
|---------|-------|---------|
| `api/` | Server | REST + WebSocket for the agent |
| `application/` | Server | Use cases: publish policy, send commands, approve requests, reports |
| `auth/` | Server | Argon2id, sessions, CSRF, TOTP, device tokens |
| `infra/` | Server | Models, anti-IDOR repositories, WS hub, rate limit, audit |
| `workers/` | Server | Rollup, 90-day retention |
| `web/routes.py`, `web/viewmodels.py` | Server + UI | Contract B |
| `web/templates/`, `static/`, `fixtures/` | **UI** | Dashboard UI |
| `migrations/` | Server | Alembic — only Server creates migrations |

Run: `uv run uvicorn ogk_server.main:app --reload --host 127.0.0.1 --port 8000` → `/healthz`, `/web/demo/child-today`
Tests: `uv run pytest apps/server/tests -q`
