---
description: Network analysis and review of the current change (layers, bytes, latency, reliability, Wireshark lab)
argument-hint: "[scope, default: git diff main...HEAD]"
---
Use the `network-engineer` subagent to analyse the scope: $ARGUMENTS (if empty: `git diff main...HEAD`).

The report must contain:
1. Traffic table: flow · client→server · layer-7 protocol · layer 4/port · frequency · size.
2. Per-layer encapsulation for 1 typical message (bytes), payload efficiency, bytes/day.
3. Latency budget against the requirements (≤ 5 s commands, ≤ 60 s policy) — normal and worst case.
4. Issues with file:line: connections not reused, missing timeouts, retries without backoff/jitter, missing idempotency, DNS without TCP/EDNS0, IPv6 overlooked, NAT keepalive…
5. Slide references [ch-slide].
6. One Wireshark lab (filter + 3 questions) for the student to verify.
If the change makes `docs/en/03_NETWORK_ANALYSIS.md` outdated, propose updates for BOTH `docs/03_NETWORK_ANALYSIS.md` (Vietnamese) and `docs/en/03_NETWORK_ANALYSIS.md`, then `python tools/guards/check_docs_sync.py --fix-hash docs/en/03_NETWORK_ANALYSIS.md`.
