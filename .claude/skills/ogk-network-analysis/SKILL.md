---
name: ogk-network-analysis
description: Use when writing or checking the "Network analysis" part of an OGK feature (spec, PR, project report) — OSI/TCP-IP layer analysis, byte-level encapsulation, latency, bandwidth, reliability, channel security, and links to the Kurose & Ross v9 slides.
---
# Writing a proper network analysis for a feature

## 7-section frame (use as is)
1. **Flows & roles** — who opens the connection (always the agent when behind NAT), client–server model [2-5].
2. **Layer 7** — protocol, sample messages (JSON/HTTP/DNS hex), status codes, state mechanism (cookie/token), caching (ETag/304, TTL).
3. **Layer 4** — TCP or UDP and why [2-12..14]; ports; 2-tuple/4-tuple demux [3-21..24]; does the handshake [3-104] happen every time; what flow/congestion control changes (IW10 ≈ 14.6 KB) [3-93..122]; timeouts & retries [3-86].
4. **Layer 3** — addressing (subnets, private/NAT [4-64..68]), IPv6 [4-70], firewall match+action [4-80..87], fragmentation/MTU.
5. **Layers 2/1** — Ethernet/Wi-Fi, first-time ARP [6-44..47], CSMA/CA & jitter [7-59..62], network change/association [7-100].
6. **Quantification** — encapsulation table (payload + 9 HTTP/2 + 22 TLS + 20 TCP + 20 IP + 18 Eth), bytes/day, latency budget (proc/queue/trans/prop [1-47..49]) against the ≤ 5 s / ≤ 60 s requirements.
7. **Channel security & CIA** — TLS/pinning, signatures, idempotency, replay; which layer each threat is at and which layer each countermeasure is at.

## Reference constants
- TLS 1.3 record overhead: 5 header + 1 content type + 16 tag = 22 B. HTTP/2 frame header 9 B. WebSocket header 2–14 B (+4 mask client→server).
- TCP 20 B (+12 timestamps, off by default on Windows), IPv4 20 B, IPv6 40 B, UDP 8 B, Ethernet 14+4 B, 802.11 ≈ 24–30 + 8 LLC + 16 CCMP + 4 FCS.
- DNS header 12 B; names encoded as length-prefixed labels; compression pointer 0xC00C; recommended EDNS0 size 1232 B.
- Transmitting 400 B @100 Mb/s = 32 µs; propagation ~5 µs/km.

## Verification
Always include 1 Wireshark lab: interface, display filter, 3 questions about specific fields. Estimated figures must be labelled "estimate" together with how to measure them for real.
