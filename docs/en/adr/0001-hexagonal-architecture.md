<!-- source: docs/adr/0001-hexagonal-architecture.md sha256: 3eb79e6a1c2e96b88830f2f03043184e62b0e717c5011f6a732d4e05aa1d07da — update this file whenever the source changes -->
# ADR-0001: Hexagonal architecture (Ports & Adapters) with a pure-Python `ogk_core` core

- **Status:** Accepted · **Date:** week 1 · **Related:** the whole system

## Context
The agent runs on Windows (pywin32, WMI, DPAPI) but CI and 2/3 of the members use Linux/macOS. We need to test the logic (time counting, the 7×48 schedule, DNS filtering, policy signing) quickly, without a Windows machine. We need to swap modules (DB, UI, blocking mechanism) without touching the business logic.

## Options
| Option | Pros | Cons |
|-----------|----|-------|
| Monolithic script (everything in `service.py`) | Fast at first | Untestable outside Windows; fixing one place breaks another |
| Simple MVC | Familiar | Does not solve the dependency on Windows APIs |
| **Hexagonal + a shared core package** | 80% of the logic tested on Linux; adapters are easy to swap | More files/interfaces |

## Decision
Hexagonal. `packages/ogk_core` imports no framework/OS code. Windows adapters live in `apps/agent/ogk_agent/platform/windows`, fake adapters in `platform/fake`. The dependency rule is checked with `import-linter`.

## Consequences
- (+) `pytest` runs on ubuntu-latest in < 30 s; coding agents can change logic safely.
- (−) Extra Protocol/Adapter boilerplate; needs the architecture document §4.
- Verification: the CI `contracts` job (import-linter) is green.
