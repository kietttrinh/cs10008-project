# ogk_agent — service on the child's PC · Owner: **SV-Client**

Runs as LocalSystem (Session 0). Decides everything: time counting, app blocking, DNS filtering, server sync. Has no UI.

| Folder | Content | Task |
|---------|---------|------|
| `service/` | Service host, Supervisor, EventBus ✅ | T-013 |
| `modules/` | policy_engine, screen_time, app_guard, dns_guard ✅, sync_client, command_channel | T-005, T-010, T-014, T-030, T-045 |
| `platform/windows/` | WMI/ETW, DNS adapter, firewall/WFP, DPAPI, WTS | T-021, T-030, T-031, T-052, T-053 |
| `platform/fake/` | Fakes for testing on Linux/macOS ✅ | — |
| `ipc/` | Service-side named pipe — uses `ogk_core/protocol/ipc.py` (SV-UI reviews) | T-015 |
| `store/` | Outbox, policy cache (SQLite WAL) | T-014 |

Tests: `uv run pytest apps/agent/tests/service -q` · Design: `docs/02 §4.3–4.6`, `docs/05 §4` · Skill: `ogk-windows-agent`
