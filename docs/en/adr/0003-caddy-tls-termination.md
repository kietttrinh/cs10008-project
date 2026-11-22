<!-- source: docs/adr/0003-caddy-tls-termination.md sha256: 7c017ec4e1a9963cda07d5cc005765e79c3bc818200a9ac3455a86757fd16402 — update this file whenever the source changes -->
# ADR-0003: Caddy as the TLS-terminating reverse proxy, Uvicorn listens on loopback only

- **Status:** Accepted · **Related:** F5 (transport channel), 03 §6

## Context
We need TLS 1.2+ (preferably 1.3), HTTP/2, security headers, an internal CA for the lab, and the option of exposing it to the Internet on a VPS.

## Options
| Option | Pros | Cons |
|-----------|----|-------|
| Uvicorn `--ssl-keyfile` | Fewer components | No HTTP/2, manual TLS configuration, no HTTP/3 |
| nginx | Popular | Long configuration, certificates managed by hand |
| **Caddy 2** | TLS 1.3 by default, `tls internal` creates a lab CA, HTTP/2+3, automatic ACME on a VPS | One more process |

## Decision
Caddy on :443 → `reverse_proxy 127.0.0.1:8000`. Uvicorn runs with `--proxy-headers --forwarded-allow-ips 127.0.0.1`.

## Consequences
- (+) The agent pins the SPKI of Caddy's leaf certificate (use a fixed key `key_type ed25519`/`p256` and manage the cert yourself in the lab so the key does not change).
- (−) The `X-Forwarded-For` header must be understood to rate-limit the right IP.
