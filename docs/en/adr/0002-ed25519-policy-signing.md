<!-- source: docs/adr/0002-ed25519-policy-signing.md sha256: fe62f76e906cfa64aa1fedd8d304bb8f2fc4d95c59e110a749886e396b5cad3f — update this file whenever the source changes -->
# ADR-0002: Sign policies and commands with Ed25519 instead of HMAC

- **Status:** Accepted · **Related:** F4.3, 04_SECURITY_CIA §4.2

## Context
The assignment brief allows "HMAC or a signature". The policy cache sits on the child's PC; urgent commands travel over the network.

## Options
| Option | Pros | Cons |
|-----------|----|-------|
| HMAC-SHA256 with a shared key | Simple, fast | The secret key **must be on the child's PC** to verify → extracting the key allows forging policies for every PC sharing that key |
| HMAC with a per-device key | A compromised PC only affects that PC | Policies can still be forged for that very PC (exactly the PC the child wants to get around) |
| **Ed25519** | The child's PC only has the public key → forgery impossible; 64 B signature; signing ~50 µs, verifying ~120 µs | The server private key must be managed, key rotation via `kid` |

## Decision
Ed25519 (`cryptography`); the signed data is the JCS (RFC 8785) of `body`. The agent pins at most 2 public keys (current `kid` + next).

## Consequences
- (+) Integrity holds even if the child's PC is reverse-engineered.
- (−) A leaked server private key = a serious incident → store it as a 0600 file outside the repo, with a key-rotation procedure.
- Verification: test changing 1 byte of the body → `InvalidSignature`; test an older version → `rollback`.
