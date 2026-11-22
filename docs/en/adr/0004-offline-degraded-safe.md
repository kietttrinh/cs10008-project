<!-- source: docs/adr/0004-offline-degraded-safe.md sha256: f9160d6cfb1c20e059e2cf439811fae697fb56bedec3d319b4b7b6e59f259550 — update this file whenever the source changes -->
# ADR-0004: Policy for long disconnections — "Degraded-safe" after 7 days

- **Status:** Accepted · **Related:** F4.7, PDD §7

## Context
The assignment brief requires the team to choose fail-open/fail-closed after N days without a connection and to defend the choice in the oral defense.

## Options
| Option | Pros | Cons |
|-----------|----|-------|
| Fail-open | Never blocks unfairly | Unplugging the network cable = bypassing the rules |
| Fail-closed | The rules always hold | Server broken → the child cannot study |
| **Hybrid: content fail-closed, time fail-soft, night schedule kept** | Balances I (content rules) and A (the PC for studying) | Slightly more complex |

## Decision
N = 7 days (the `expires_at` field). After expiry: web/app filtering stays; the quota becomes warnings only; the 22:00–06:00 lock schedule still locks; the child is notified; the `policy_expired` flag is set in the heartbeat once the network is back.

## Consequences
- Implemented with the Strategy `OfflinePolicyStrategy` → the configuration can change if the lecturer asks for something different.
- Verification: test simulating the server clock + 8 days offline.
