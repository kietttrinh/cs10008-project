<!-- source: docs/07_KNOWLEDGE_MAP.md sha256: d3cfb12cb2585c19e89bbfe543602324f2ea88b183244b066dd4ab4f7a9b39df — update this file whenever the source changes -->
# 07 — Knowledge map and oral-defense questions

> For students: what you need to know, where to learn it, where it applies in OGK, and common oral-defense questions with answer hints.

## 1. Knowledge map

```mermaid
mindmap
  root((OGK))
    Computer networks
      Layering & encapsulation [1-67..88]
      Delay: proc/queue/trans/prop [1-47..49]
      HTTP, cookies, conditional GET, HTTP/2/3 [2-18..57]
      DNS: hierarchy, caching, message format [2-68..83]
      UDP/TCP sockets [2-100..116]
      Mux/Demux, UDP, checksum [3-11..37]
      rdt, TCP handshake, flow/congestion [3-40..140]
      IP, subnets, DHCP, NAT, IPv6 [4-43..70]
      Longest prefix match, match+action, middlebox [4-18..20, 4-80..90]
      Network management SNMP/NETCONF [5-107..]
      Ethernet, ARP, switch, VLAN [6-44..80]
      Day in the life [6-100..107]
      Wi-Fi CSMA/CA, association [7-59..100]
    Security
      CIA, STRIDE
      TLS 1.3, PKI, pinning
      Ed25519, HMAC, AES-GCM, Argon2
      OWASP: IDOR, CSRF, XSS
    Windows systems
      Service, SCM, Session 0
      WMI/ETW, process
      Named pipe, ACL, DPAPI
      Firewall/WFP, DNS client
    Software engineering
      OOP, SOLID
      Hexagonal, DI
      Design patterns
      Test pyramid, CI
      asyncio
```

## 2. Weekly study path (in parallel with coding)

| Week | Networking knowledge | Systems/security knowledge | Small exercise before coding |
|------|---------------|---------------------------|---------------------------|
| 1 | Ch.1 layering, encapsulation, delay; Ch.2 sockets | Python asyncio, OOP/SOLID | Write a UDP echo server + client with asyncio; capture packets with Wireshark |
| 2 | Ch.2 HTTP, cookies, HTTP/2; Ch.3 TCP handshake | TLS basics, JWT | `curl -v --http2 https://…`, read every line; use `openssl s_client` to view the certificate |
| 3 | Ch.3 rdt, timeouts, flow control | Windows services, Session 0 | Write a "hello" service with pywin32, view it in `services.msc` |
| 4 | Ch.2 DNS in depth; Ch.4 IP, DHCP, NAT | Firewall, WFP | Write a 50-line DNS forwarder (no filtering), `nslookup` through it |
| 5 | WebSocket (RFC 6455); Ch.4 NAT traversal | Ed25519, replay | 2-client WebSocket chat; try losing the network and reconnecting |
| 6 | Ch.6 ARP, Ethernet; Ch.7 Wi-Fi | OWASP Top 10, Argon2, CSRF | Try IDOR against the team's own API |
| 7 | Review "day in the life" | Threat modeling | Present "a day in the life of OGK" in 5 minutes |

## 3. Common oral-defense questions (and how to answer)

### Networking

1. **Why filter the web at the DNS layer instead of the HTTP layer?**
   More than 95% of the web is HTTPS: reading URLs would require decrypting TLS (MITM, installing a fake CA) → violates privacy and the Forbidden list. DNS is the point that *every* name-based connection goes through, it is cheap (UDP, ~50 bytes) and needs no decryption. The trade-off: blocking only works by domain name, not by path; it can be bypassed with DoH/direct IPs → hence the extra measures at layers 3/4.

2. **Why return 0.0.0.0 with TTL 60 instead of NXDOMAIN or a block page?** → [03 §5.3](03_NETWORK_ANALYSIS.md). Key points: HTTPS + HSTS make a block page useless; a short TTL makes unblocking take effect within ≤ 60 s; NT4 is ensured by the tray notification.

3. **How does the server send a "lock now" command to a child's PC behind NAT?**
   A connection cannot be opened from outside (NAT has no mapping). The agent opens a WSS connection to the server in advance and keeps it (25 s ping so the NAT mapping does not expire); the server pushes the command over the existing connection. Latency ≈ ½ RTT.

4. **How many bytes does a heartbeat take on the wire? Efficiency?** → [03 §2](03_NETWORK_ANALYSIS.md): ~250 B payload, ~665 B on Ethernet, ~38% (the bearer token is never compressed by HPACK); keep-alive saves 4–6 KB each time compared with opening a new connection.

5. **Why does DNS use UDP? When does it use TCP?** Small, 1 RTT, no handshake; if lost, ask again. TCP when the response is truncated (TC=1) or for zone transfers. DnsGuard must listen on both.

6. **200 agents connect to port 443 at once — how does the server tell them apart?** TCP demultiplexes by the 4-tuple. Each connection has its own socket on the server.

7. **Why set `TCP_NODELAY` for the WebSocket?** It turns off Nagle's algorithm so small command packets are not held back waiting to be coalesced (combined with delayed ACK this can add tens to hundreds of ms).

8. **What if the laptop switches from Wi-Fi to Ethernet?** The source IP changes → the old 4-tuple becomes invalid → the TCP connection dies silently. The agent listens for interface-change events and pings the WS to detect it, then reconnects with backoff.

9. **How does IPv6 affect DNS filtering?** The PC can receive IPv6 DNS via RA/DHCPv6 and bypass 127.0.0.1 → set `::1` on every adapter and block AAAA with `::`.

10. **Is the TCP checksum enough to protect the policy?** No: checksums guard against random errors; an attacker can recompute them. Integrity against attacks requires a MAC/signature (TLS AEAD on the wire, Ed25519 for data stored on the PC).

11. **Compare OGK with SNMP/NETCONF?** Heartbeat ~ status poll/trap; versioned, signed policy that the agent converges to on its own ~ NETCONF/YANG declarative configuration.

12. **Estimate the urgent-command latency on a LAN.** d_trans for 400 B @100 Mbps = 32 µs; d_prop ~ 0; mostly software processing + `LockWorkStation` → 0.1–0.4 s.

23. **What does switching languages have to do with the Networks course?** The Presentation layer (OSI 6: UTF-8 encoding, formatting) is handled by the application `[1-86]`; content negotiation with `Accept-Language`/`Content-Language`, caches need `Vary` `[2-42]`; sending codes instead of translated sentences → smaller, and each viewer translates for themselves.

### Security

13. **Why Ed25519 and not HMAC?** HMAC needs the secret key on the child's PC to verify → extracting the key allows forgery. Ed25519: the child's PC only has the public key.
14. **What does certificate pinning protect against? Risks?** It protects against MITM with certificates issued by another CA (school proxies, rogue Wi-Fi). Risk: rotating the server key leaves the agent "blind" → pin 2 keys (current + backup) or pin a private CA.
15. **What is IDOR, and where is it prevented?** Changing an ID in the URL to access someone else's data. Prevented at the **query layer** (the repository always filters by owner), not just by hiding buttons.
16. **What if the child turns the clock back?** Count with monotonic, the day follows server time, high-water mark; detect drift > 120 s and record it.
17. **Fail-open or fail-closed?** → ADR-0004 (hybrid: content fail-closed, time fail-soft after 7 days, night schedule kept).
18. **What if an attacker takes over the server?** With the signing key → policies can be forged. Mitigation: signing key in a separate 0600 file, optionally an offline key for signing policies (advanced), audit hash chain, backups; sensitive data encrypted per field.

### Software

19. **To add a "homework time only opens study apps" rule, what changes?** A `HomeworkRule` class + `HomeworkFilter` (DNS) + Registry registration + a dashboard form; the engine does not change (Open/Closed).
20. **How do you test the Windows agent on Linux CI?** Hexagonal: logic lives in `ogk_core` + modules use Ports; fake adapters in `platform/fake`.
21. **Does one dead module bring the agent down?** No: the Supervisor isolates and restarts each module with backoff; the SCM restarts the whole process.
22. **Why send events in batches of 500?** 500 events gzipped ≈ 8–10 KB < TCP initial window IW10 (~14.6 KB) → 1 RTT; fewer requests; easy for the server to process.

## 4. References

- Kurose & Ross, *Computer Networking: A Top-Down Approach*, 9th ed. — slides Ch.1–7 (provided with the course).
- RFC 1035 (DNS), RFC 6891 (EDNS0), RFC 2308 (negative caching), RFC 7766 (DNS over TCP), RFC 8484 (DoH), RFC 7858 (DoT).
- RFC 9110/9113 (HTTP semantics / HTTP/2), RFC 6455 (WebSocket), RFC 8446 (TLS 1.3), RFC 8785 (JCS), RFC 9457 (Problem Details), RFC 9562 (UUIDv7), RFC 2606/6761 (domains reserved for testing).
- OWASP ASVS 4.0, OWASP Password Storage Cheat Sheet.
- Microsoft Docs: Services (Session 0 isolation), `WTSRegisterSessionNotification`, `Win32_ProcessStartTrace`, Windows Filtering Platform, `Set-DnsClientServerAddress`, `CryptProtectData` (DPAPI).
- Personal Data Protection Law 91/2025/QH15 and Decree 356/2025/NĐ-CP (in force since 2026-01-01).
