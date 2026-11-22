---
name: ogk-protocol-change
description: Use when adding or changing any OGK agent↔server message, REST/WebSocket endpoint, urgent command, field in the signed policy, or the event schema — so the change is backward compatible, versioned, covered by contract tests and documented.
---
# Changing the OGK protocol safely

The protocol is a contract between the agent (possibly an old version on the child's PC) and the server. One wrong field = agents in the field break.

## Checklist (do all of it, in order)
1. **Define it in one place**: Pydantic models in `packages/ogk_core/ogk_core/protocol/`. Agent and server both import them — never redefine.
2. **Backward compatibility**:
   - Adding a field: optional with a default; the server accepts old agents that lack it.
   - Changing the meaning of / removing a field: NEVER in place. Bump `schema_version` (policy) or add an `/api/v2/...` endpoint; keep v1 until every agent has updated.
   - Input stays `extra="forbid"` on the server; the agent reads responses with `extra="ignore"` so it tolerates new fields from the server.
3. **Signed policy**: every field lives in `body` → signed via JCS. Never put a behaviour-affecting field outside `body`. No floats (JCS + float is error-prone) — use integers (seconds/minutes).
4. **New urgent command**: a `Command` class + handler + registration in `CommandRegistry`; has `cmd_id`, `device_id`, `issued_at`, `not_after`; idempotent; acked; audited.
5. **Event schema**: only the 7 fields + `eid`. A new `type` value must be one of the 9 values in the assignment brief — if you need something else, use the heartbeat state (`flags`) instead of an event. Any change → update PRIVACY.md.
6. **Contract tests**: serialize/parse round-trip; an old agent (JSON fixture from the previous version) can still parse the new response; the server rejects unknown fields (422); signatures stay valid after a round-trip.
7. **Network**: estimate the new size (bytes) and the frequency impact → update §2/§10 of `docs/03_NETWORK_ANALYSIS.md` and `docs/en/03_NETWORK_ANALYSIS.md` if it changes significantly.
8. **Docs**: the API table in `docs/02_ARCHITECTURE.md §6`, the flows in §7, payload examples — update both the Vietnamese file and its `docs/en/` mirror, then run `python tools/guards/check_docs_sync.py --fix-hash docs/en/<file>`.
9. **Commit**: `feat(protocol): …` + write "BREAKING" if it is.
