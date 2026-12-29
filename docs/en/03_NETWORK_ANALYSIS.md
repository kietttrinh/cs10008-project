<!-- source: docs/03_NETWORK_ANALYSIS.md sha256: 0a50cfd4e406f1f036185f05abca24eb5c30b300fc0150e1b0bdf55da536dd80 — update this file whenever the source changes -->
# 03 — Analysing the project from a Computer Networks perspective

> This is the **main grading focus** ("systems and network programming techniques"). Each OGK feature is dissected along the layered model, with real byte counts and references to the lecture slides of **Kurose & Ross, *Computer Networking: A Top-Down Approach*, v9.0** in the form `[Ch-slide]`, e.g. `[2-76]` = Chapter 2, slide 76.
>
> How to study effectively: read a section → open the matching slide → capture packets with Wireshark following the labs in §11 → explain every field yourself.

---

## Table of contents

1. [The layered model and where OGK's components sit](#1-the-layered-model-and-where-ogks-components-sit)
2. [Encapsulation: one heartbeat through every layer](#2-encapsulation-one-heartbeat-through-every-layer)
3. [Application layer I — HTTP, HTTP/2, cookies, conditional GET](#3-application-layer-i--http-http2-cookies-conditional-get)
4. [Application layer II — WebSocket for urgent commands](#4-application-layer-ii--websocket-for-urgent-commands)
5. [Application layer III — DNS proxy for web filtering (the most important part)](#5-application-layer-iii--dns-proxy-for-web-filtering)
6. [Channel security — TLS 1.3 and certificate pinning](#6-channel-security--tls-13-and-certificate-pinning)
7. [Transport layer — UDP, TCP, sockets, demultiplexing](#7-transport-layer--udp-tcp-sockets-demultiplexing)
8. [Network layer — IP, NAT, DHCP, IPv6, firewall](#8-network-layer--ip-nat-dhcp-ipv6-firewall)
9. [Link and physical layers — Ethernet, ARP, Wi-Fi](#9-link-and-physical-layers--ethernet-arp-wi-fi)
10. ["A day in the life" of OGK + latency and bandwidth budgets](#10-a-day-in-the-life-of-ogk--latency-and-bandwidth-budgets)
11. [Wireshark labs](#11-wireshark-labs)
12. [Summary table of features ↔ layers ↔ slides](#12-summary-table)

---

## 1. The layered model and where OGK's components sit

The Internet uses a 5-layer protocol stack; the ISO/OSI reference model has 7 layers, adding **Presentation** and **Session**, which on the Internet are "left to the application" `[1-71]`, `[1-86]`. Layering lets us replace one layer without affecting the others `[1-70]` — exactly the spirit of the Hexagonal architecture in software.

| OSI | TCP/IP (5 layers) | OGK component / protocol | PDU |
|-----|-----------------|----------------------------------|-----|
| 7 Application | Application | REST API (HTTP), Dashboard (HTML/HTMX), urgent-command WebSocket, **DNS proxy**, named-pipe IPC protocol | message |
| 6 Presentation | *(inside Application)* | JSON + **JCS canonicalization**, gzip, base64 of the 7×48 schedule, UTF-8, **VI/EN translation + locale-aware date/number formatting**, **TLS** (encryption — usually placed here or "between" 4 and 7) | — |
| 5 Session | *(inside Application)* | Parent login session (cookie), WebSocket session, access/refresh tokens, TLS session resumption | — |
| 4 Transport | Transport | **TCP** (HTTPS/WSS to :443), **UDP** (DNS :53), TCP (DNS when TC=1) | segment / datagram |
| 3 Network | Network | IPv4/IPv6, NAT on the home router, ICMP, Windows Defender Firewall (filters by IP/port/program) | datagram (packet) |
| 2 Data link | Link | Ethernet II / IEEE 802.11 (Wi-Fi), ARP, VLAN (optional in the lab) | frame |
| 1 Physical | Physical | Cat5e/6 twisted pair, 2.4/5 GHz radio | bit |

**Good point for the oral defense:** OGK is a *layer 7* application but it **deliberately intervenes in another application's layer 7** (the browser's DNS) and **relies on layers 3–4** (the firewall blocks ports 53/853) so it cannot be bypassed. This is an example of a "middlebox" running right on the host `[4-88]`.

## 2. Encapsulation: one heartbeat through every layer

Slides `[1-72]`…`[1-76]` illustrate encapsulation like Matryoshka dolls: message → segment → datagram → frame. We do it **with real numbers** for 1 heartbeat (agent → server, connection already open, HTTP/2 over TLS 1.3, Wi-Fi WPA2).

```
 ┌──────────────────────────── 802.11 frame ─────────────────────────────────────────────┐
 │MAC hdr 24-30B│CCMP 8B│LLC/SNAP 8B│┌────────────── IPv4 datagram ──────────────────┐│MIC 8B│FCS 4B│
 │              │       │           ││IP hdr 20B│┌────────── TCP segment ──────────┐ ││      │      │
 │              │       │           ││          ││TCP hdr 20B│┌─ TLS record ──────┐│ ││      │      │
 │              │       │           ││          ││(Windows    ││hdr 5B│ ciphertext ││ ││      │      │
 │              │       │           ││          ││ does not   ││      │ = HTTP/2   ││ ││      │      │
 │              │       │           ││          ││ enable     ││      │ frames +1B ││ ││      │      │
 │              │       │           ││          ││ timestamps)││      │ +tag 16B   ││ ││      │      │
 └──────────────────────────────────────────────────────────────────────────────────────┘
```

| Layer | Component | Bytes | Notes |
|------|-----------|------|---------|
| Application | Heartbeat JSON body | ~250 | see the payload in [02 §6.1](02_ARCHITECTURE.md) |
| Application | HTTP/2 HEADERS frame (9 B header + HPACK) | ~9 + 316 | From the 2nd request on, HPACK uses the **dynamic table** → `:method POST`, `:path /api/v1/heartbeat` and the other fields shrink to ≈ 11 B of index bytes. **`authorization` never does:** the `h2` library under `httpx` sends it as a *never-indexed* literal, so the whole bearer token (≈ 367 characters, ≈ 301 B after Huffman coding) is repeated in every request (measured with `h2` 4.4.1, see below) |
| Application | HTTP/2 DATA frame header | 9 | |
| Security | TLS 1.3 record: header 5 + content-type 1 + AEAD tag 16 | 22 | AES-128-GCM / ChaCha20-Poly1305 |
| Transport | TCP header | 20 | Plus 12 B if timestamps are enabled (on by default on Linux, off by default on Windows) |
| Network | IPv4 header | 20 | Protocol = 6 (TCP), TTL = 128 (Windows) |
| Link | Ethernet II: 14 header + 4 FCS | 18 | Wi-Fi: ~24–30 MAC + 8 LLC/SNAP + 16 CCMP + 4 FCS ≈ 54 |
| **Total** | | **≈ 665 (Ethernet) / ≈ 700 (Wi-Fi)** | "Useful payload" efficiency ≈ 250/665 ≈ **38%** |

(Single-profile PC. On a PC shared by several children the heartbeat body grows by 42 B per profile in each direction, see §10.3.)

**Why the token is never compressed.** If a secret shared a compression context with data an attacker can influence, the size of the compressed headers would leak the secret one guess at a time (the CRIME attack on TLS compression, and the same idea against HPACK). HTTP/2 therefore lets a sender mark a field *never-indexed* (RFC 7541 §6.2.3), and `h2` does so by default for `authorization` and `proxy-authorization`. The cost is ≈ 290 B per authorized request (heartbeat, events, `GET /policy`); the token refresh sends no bearer token and is not affected. Measured: three heartbeats on one connection give HPACK blocks of 393, 316 and 316 B; with the token indexed they would be 392, 11 and 11 B. The access token changes every 15 minutes anyway, so indexing would save the bytes only between two renewals. Lab L11 checks the 316 B in a capture.

**Comparison with HTTP/1.1 without keep-alive** (the naive approach with `requests.post()` every minute):

| | HTTP/2 keep-alive (chosen) | HTTP/1.1 opening a new connection each time |
|--|--------------------------|--------------------------------|
| Handshake | 0 RTT (connection already exists) | TCP 3-way handshake **1 RTT** `[3-104]` + TLS 1.3 **1 RTT** `[2-56]` |
| Handshake bytes | 0 | SYN/SYN-ACK/ACK ~ 3 × 66 B + ClientHello ~ 300 B + ServerHello+Certificate+Verify+Finished ~ 1.5–4 KB + closing FIN ×4 |
| HTTP headers | ~316 B (HPACK: ≈ 11 B of indexes + the never-indexed token) | ~600–700 B of text repeated every time (the token alone is 374 B) |
| Per heartbeat | ≈ 1.2 KB (req + resp + ACK) | ≈ 4.3–6.3 KB |
| One day (1 440 times) | **≈ 1.7 MB** | ≈ 6–9 MB |
| CPU | Symmetric encryption only | Plus ECDHE + certificate signature verification every minute |
| TIME_WAIT on the server | None | 1 440 sockets/day/agent in TIME_WAIT `[3-106]` |

→ This is the technical reason behind the "fast, resource-frugal" requirement: **connection reuse** (persistent HTTP `[2-25]`).

## 3. Application layer I — HTTP, HTTP/2, cookies, conditional GET

### 3.1 Client–server architecture and who the "client" is

OGK follows the **client–server** model `[2-5]`. The key point: *the child's PC is always the client*, even when the server needs to "push" commands down. The reason lies in the network layer (NAT, §8.2): the server cannot open a connection into the child's PC.

### 3.2 HTTP messages and status codes

Requests/responses have a start line, headers and a body `[2-26]`…`[2-30]`. OGK uses meaningful status codes (does not return 200 for everything):

| Code | Used when | Agent behaviour |
|----|---------|---------------|
| 200 / 201 / 202 / 204 | Success | — |
| **304 Not Modified** | `GET /policy` with a matching `If-None-Match` | Keep the cached policy, do not download again |
| 401 | Access token expired | Call `/token/refresh` and retry once |
| 401 `invalid_refresh` | Refresh token unknown / expired / reused (S7) / device revoked | Do **not** retry: the device must re-pair |
| 403 `device_mismatch` | Heartbeat whose `device_id` differs from the token's device | Agent bug: log it, do not resend the same body |
| 404 | Resource not owned (instead of 403) | — (anti ID-probing) |
| 404 / 409 / 410 (pairing) | Code unknown / already used / expired (`enroll_code_not_found` / `enroll_code_used` / `enroll_code_expired`) | Show a message to the parent |
| 409 `profile_limit` (+ `limit`) / `device_idle` | Adding a child to a paired PC: it already serves 3 children / it has no child left (T-110). The code is not used up | Show a message; never retry automatically. `device_idle`: pair the PC again |
| 404 `no_policy` | `GET /policy` while the child has no policy | Does not happen if the agent follows the heartbeat (`latest_policy_version: 0` → no download) |
| 401 `not_authenticated` | Parent API with no, an unknown or an expired `__Host-ogk_sid` | Dashboard: go to the login page |
| 401 `invalid_credentials` | Login with a wrong password, an unknown email or a non-parent account (same body, same Argon2 time) | Dashboard: show the error |
| 403 `csrf_failed` | A parent write without the right `X-CSRF-Token`, or with `Origin` ≠ `OGK_PUBLIC_ORIGIN` | Dashboard: reload the page |
| 423 `account_locked` | 5 wrong passwords in a row → locked for 15 minutes, per account or per unknown email; 5 wrong TOTP or recovery codes in a row lock the code step the same way, with their own counter (T-099); the 5th failure already answers 423 | Wait `Retry-After`; never retry automatically |
| 401 `mfa_code_invalid` | The code step of a login: a wrong code or one already used (T-099) | Dashboard: show the error, type the next code |
| 401 `mfa_session_expired` | The code step with nothing waiting: past 5 minutes, already used, or the password was just reset or changed (T-099, T-114) | Dashboard: back to the password step |
| 403 `wrong_password` / `mfa_code_invalid` | Logged in, and the password or code repeated to change TOTP, or the current password given to change the password, is wrong; 403 because 401 means "logged out" (T-099, T-114) | Dashboard: show the error, keep the session |
| 400 `signup_link_invalid` / `reset_link_invalid` | A signup or reset link that is unknown, used, expired or malformed: one code for all of them (T-085) | Page: offer to ask for a new link; never retry |
| 503 `server_busy` (+ `Retry-After: 5`) | Login, a signup/reset confirm, a password change, or a TOTP change that asks for the password again, while 16 password hashes already wait (T-085 D6, T-099, T-114) | Wait `Retry-After` plus jitter; do not retry on your own |
| 409 `child_limit` / `consent_outdated` | 10 children already / the parent agreed to an older privacy notice | Dashboard: show the message / show the notice again |
| 409 `totp_already_enabled` / `totp_not_enabled` / `totp_setup_expired` | TOTP is already on / is off / no setup in this session in the last 10 minutes (T-099) | Dashboard: reload the security page / start the setup again; never resend by itself |
| 409 `policy_conflict` (+ `current_version`) | `PUT /children/{cid}/policy` whose `base_version` is not the latest and whose settings differ from those in force: another tab saved first; or `POST /children/{cid}/preset` with a stale `base_version` (T-032) | Dashboard: reload the settings (a retry whose 200 was lost is not a conflict: it gets 200 `changed:false`) |
| 422 `nt6_protected` | A parent rule `block`/`limit` for a domain on the NT6 allowlist or under one (T-032) | Dashboard: explain that this site is always allowed; never retry |
| 409 `rule_limit_reached` | A new own rule beyond 500 domains / 200 apps, or past the signed format's limits (T-032) | Dashboard: show the limit; never retry |
| 400 `invalid_gzip` | `POST /events:batch` with a broken gzip stream (bad CRC, truncated, trailing bytes) | Agent bug: do not resend the same bytes |
| 413 `batch_too_large` / `payload_too_large` | Event batch too large: more than 500 events, or a gzip body over 512 KiB once inflated (`batch_too_large`); or any request body over 256 KiB on the wire (Caddy and the app's `BodySizeLimit`, `payload_too_large`, answered before authentication). A plain batch reaches 256 KiB only in the worst case (500 events with 253-character subjects ≈ 270 KB); gzip removes it | Split the batch in half |
| 415 `unsupported_encoding` / `unsupported_media_type` | `POST /events:batch` with a `Content-Encoding` other than `gzip` / `identity`, or a `Content-Type` other than `application/json` | Agent bug: send plain JSON or gzip as `application/json` |
| 422 | Schema error (unknown field). For `POST /events:batch` the whole batch is refused and nothing is stored; `errors[].loc` (`["body", "events", <i>, …]`) points at the broken row | Log the error, drop the broken event. *Today the sync client retries the same batch (SV-Client follow-up, T-014)* |
| 429 | Rate limit exceeded (`/enroll`: 5/min/IP; `POST /devices/{did}/profiles`: 5/min/device; heartbeat: 12/min/device, burst 6; `GET /policy`: 6/min/device, burst 3; `POST /events:batch`: 10/min/device, burst 10, and code `event_quota_exceeded` once a batch would take a device past 60 000 events accepted in the UTC day (a batch of already-stored `eid`s still gets 200), with `Retry-After` up to midnight; `/auth/login`: 10/min/IP; parent API: 300/min/IP before the body is read, then 60/min per session; IPv6 clients count per /64) | Respect the `Retry-After` header (+ jitter); a 429 consumes no code or token, and does not use up the bucket. *Today only `/enroll`'s client does; the sync client turns any other 429 into `sync_offline` and uses its own backoff (about 1, 2, 4 s). Honouring `Retry-After` on `GET /policy`, heartbeat and `POST /events:batch` is an SV-Client follow-up (T-014): draining a long outbox hits 429 after 10 batches, and the backoff then grows to 50–60 s instead of the 6 s the server asks for.* |
| 5xx | Server error (OGK returns problem+json `internal_error`; Caddy's 502/504 bodies are not JSON) | Exponential backoff + jitter, keep the outbox |

### 3.3 Conditional GET for policies

Slide `[2-48]` describes *conditional GET*: the client sends `If-Modified-Since`, the server returns `304` if nothing changed. OGK uses the stronger variant, **ETag**:

```http
GET /api/v1/policy?child_id=0192aaa1-0000-7000-8000-00000000a001 HTTP/2
authorization: Bearer eyJ…
if-none-match: "0192aaa1-0000-7000-8000-00000000a001:v41"

HTTP/2 304
etag: "0192aaa1-0000-7000-8000-00000000a001:v41"
```

The `ETag` carries the child id when the request has `?child_id=`, because one PC can hold several children's policies (T-084): a bare `"v5"` of one child must never match another child's version 5. A single-profile agent still calls `GET /policy` without `child_id` and sends `If-None-Match: "v41"`; the server answers in that same form (`etag: "v41"`), so its 304 still matches (spec T-012, decision Q6). The two forms never match each other. The server checks that the child is bound to the device **before** it compares `If-None-Match`: an unbound child always gets 404 (`no_policy`), even with `If-None-Match: *` or a matching tag, so a 304 never reveals another child's version.

Combined with `policy_version` in the heartbeat, the agent almost **never downloads a policy unnecessarily** (a policy without lists ≈ 0.9 KB; since T-032 a 6–11 child's policy carries the catalog: ≈ 19 KB with 250 rows, ≈ 0.16 MB at the server's caps, see §10.6).

### 3.4 Cookies and the parent session state

HTTP is stateless; cookies create a "session" `[2-32]`…`[2-35]`. The OGK dashboard uses the session cookie **for authentication only**, never for tracking (quite unlike the third-party advertising cookies in `[2-36]`…`[2-40]` — related to GDPR `[2-41]`):

```
Set-Cookie: __Host-ogk_sid=<256-bit random>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200
```

| Attribute | Protects against |
|-----------|---------|
| `__Host-` prefix (T-124) | The browser accepts this cookie only with `Secure`, `Path=/`, no `Domain`, and over a secure channel → another subdomain or plain HTTP cannot plant a session |
| `HttpOnly` | JavaScript (XSS) cannot read the cookie |
| `Secure` | Never sent over plain HTTP |
| `SameSite=Lax` | The browser does not send the cookie on POSTs from other sites → reduces CSRF (a CSRF token is still used too) |
| `Max-Age=43200` | 12 hours; the server also stores `expires_at` and destroys it on logout |

The old name `ogk_sid` (before T-124) is no longer read; at login, at the end of registration and at logout the server also sends `Set-Cookie: ogk_sid=; …; Max-Age=0` so that the browser deletes it.

The server only stores the **hash** of the session id → a leaked DB still cannot be used to hijack sessions.

Before login there is no session (T-050): `GET /login` sets `__Host-ogk_pre` (random nonce, `Secure; HttpOnly; SameSite=Strict; Path=/`, `Max-Age=3600`), and the page sends a token bound to it in `X-CSRF-Token`; the `POST` must also carry `Origin` = `OGK_PUBLIC_ORIGIN`. Both are checked before the body is read. Login always issues a **fresh** `__Host-ogk_sid` (a cookie the browser already had is never reused, so no session fixation) and clears `__Host-ogk_pre`. After login, `GET /api/v1/auth/session` gives the dashboard its CSRF token for every write.

With TOTP on (T-099), HTTP being stateless `[2-32]`…`[2-35]`, the step "password right, code still missing" needs a cookie too: `__Host-ogk_mfa` (`Secure; HttpOnly; SameSite=Strict; Path=/`, `Max-Age=300`). The `__Host-` prefix requires `Secure`, `Path=/` and no `Domain`, so a subdomain cannot overwrite it. It is not a session: sending its value as `__Host-ogk_sid` still gets 401. After a right code the server issues `__Host-ogk_sid` with a **new** id and clears the waiting cookie.

### 3.4b Multilingual support from an HTTP perspective (content negotiation)

- The browser sends `Accept-Language: en-US,en;q=0.9,vi;q=0.8`; the server picks a language by `q` weight when the parent has not chosen one → **content negotiation** via request headers `[2-26]`, `[2-27]`.
- The response carries `Content-Language: en` and `Vary: Accept-Language, Cookie` → **web caches** `[2-42]`…`[2-48]` know the same URL has several variants and do not serve the Vietnamese version to an English user by mistake.
- Block notifications travel on the wire as **codes** (`"reason_code":"budget_exhausted"`, 18 B) instead of translated sentences (~100 B of UTF-8; accented characters such as "ữ" = `e1 bb af` take 3 bytes) → smaller, and each viewer translates into their own language.
- Character encoding and language-specific date/number formatting belong to the **Presentation layer (OSI 6)**, done by the application on the Internet `[1-86]`. Details: [`08_I18N.md`](08_I18N.md).

Measured figures from the server (`apps/server/tests/web/test_network_lab_t058.py`, T-058, run with `OGK_ENV=dev`, measured at `?lang=vi`):

| Measurement | Payload | UTF-8 size | Observation |
|-------------|---------|------------|-------------|
| Wire code (OSI 6) | `{"reason_code":"budget_exhausted"}` | 34 B (34 ASCII chars) | 2.26× smaller than the translated Vietnamese sentence |
| Translated EN / VI | `reason.budget_exhausted_no_minutes` | EN: 55 B (55 chars) · VI: 77 B (58 chars) | Vietnamese diacritics add 19 extra UTF-8 bytes |
| Partial HTML swap (HTMX style, done with `fetch`, demo pages only) — Schedule | `GET /web/demo/schedule?lang=vi` vs `POST` | 130 832 B vs 128 902 B (EN: 130 833 B vs 128 947 B) | Saves only ≈ 1.5% (−1 930 B) because the 7×48 grid is most of the page; no CSS/JS reload |
| Partial HTML swap (HTMX style, done with `fetch`, demo pages only) — Rules | `GET /web/demo/rules?lang=vi` vs `POST` | 18 449 B vs 16 507 B (EN: 17 670 B vs 15 793 B) | Saves ≈ 10.5% (−1 942 B) because the rules panel is most of the page; no CSS/JS reload |

On the real dashboard (since T-104), neither Schedule nor Rules swaps an HTML fragment: both send JSON to the API (`schedule_grid.js`, `rules_page.js`) — Schedule sends ≈ 211 B of JSON and gets 28 B back to show an inline "saved" message (§10.10), while Rules reloads the page after the API responds — far smaller on the wire than returning a multi-kilobyte HTML fragment.

### 3.5 HTTP/2 and why HTTP/3 is not used for the agent yet

- **HTTP/2** `[2-49]`…`[2-52]`: many streams over 1 TCP connection, framing, HPACK header compression, less HOL blocking at the HTTP layer. The agent sends heartbeats, events and token refreshes *in parallel* over 1 connection.
- **Limitation**: losing 1 TCP segment still blocks every stream (HOL at the TCP layer) `[2-53]`.
- **HTTP/3 / QUIC** `[2-54]`…`[2-57]`, `[3-143]`…`[3-145]`: runs over UDP, merges the transport + TLS handshake into 1 RTT (0-RTT on resumption), no HOL between streams.
  - **Dashboard** (phones on lossy 4G): enable HTTP/3 in Caddy — browsers upgrade automatically via the `Alt-Svc` header.
  - **Agent**: keep HTTP/2 because (1) school networks often block UDP/443, (2) the Python QUIC library (`aioquic`) is less mature, (3) agent traffic is tiny so HOL rarely happens. This is a "good enough" decision that can be changed later thanks to the `HttpTransport` Port.

## 4. Application layer II — WebSocket for urgent commands

### 4.1 The problem

Requirement: urgent commands take effect **≤ 5 s**. HTTP is *pull* (the client asks, the server answers). The options:

| Technique | Latency | Resource cost | Remarks |
|---------|--------|---------------|----------|
| Polling every 5 s | ≤ 5 s | 17 280 requests/day | Wasteful, and still right at the threshold |
| Long-polling | ~RTT | 1 pending request, reopened after every command/timeout | OK, complicated on the proxy side |
| Server-Sent Events | ~RTT | 1 open HTTP connection | One-way server→client only; fine if nothing needs to go back |
| **WebSocket** (chosen) | ~½ RTT | 1 TCP connection, ping ~10 B | Bidirectional, small frames, standard RFC 6455 |

### 4.2 The Upgrade handshake — over HTTP/1.1

```http
GET /ws/agent HTTP/1.1
Host: ogk.lan
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
Authorization: Bearer eyJ…

HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
```

`Accept = base64(SHA1(Key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))` — proves the server really understands WebSocket (and is not a cache replying by mistake). After the `101` line, **that same TCP connection** switches to WebSocket frames: a nice example of the application layer "changing protocols" without the transport layer knowing anything.

### 4.3 WebSocket frames

```
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
+-+-+-+-+-------+-+-------------+-------------------------------+
|F|R|R|R| opcode|M| Payload len |    Extended payload length    |
|I|S|S|S|  (4)  |A|     (7)     |      (16/64 bit if 126/127)   |
|N|V|V|V|       |S|             |                               |
+-+-+-+-+-------+-+-------------+-------------------------------+
|  Masking key (32 bit, client→server only) |  Payload ...       |
+-------------------------------------------+-------------------+
opcode: 0x1 text · 0x2 binary · 0x8 close · 0x9 ping · 0xA pong
```

- An `add_minutes` command ~ 300 B of JSON → 4 B header (len 126 + 16 bit) on the server side.
- A client→server **ping**: 2 B header + 4 B mask + 4 B payload (a random id) = **10 B** (+22 TLS +20 TCP +20 IP +18 Ethernet ≈ 90 B on the wire); the server's pong is 6 B (≈ 86 B). An `add_minutes` command is ≈ 430 B of JSON (measured: `lock` 412 B, ≤ 0.5 KB with a 64-character `actor_display`).
- Why must the client *mask*? So that an attacker cannot inject bytes that look like an HTTP request into an intermediate proxy (cache poisoning attack) — a lesson about *middleboxes* `[4-88]`.

### 4.4 Keeping the connection alive: 25 s ping

Windows TCP keepalive defaults to **2 hours** → far too slow to (a) detect a dead server, (b) keep the NAT mapping (home routers may drop idle TCP mappings after a few minutes; carrier CGNAT is even shorter). So an application-layer ping runs every **25 s**, with a **20 s** pong timeout → a broken connection is detected in ≤ 45 s, reconnect backoff 1→30 s.

Cost: 3 456 pings/day × (86 + 82 + ACK 54) B ≈ **0.75 MB/day**.

The server pings too: Uvicorn's default is every **20 s**, which adds about **0.95 MB/day** per PC and breaks G6. So the server runs with `--ws-ping-interval 120 --ws-ping-timeout 20` (about 0.15 MB/day): the agent already pings every 25 s to keep the NAT mapping, so the server's ping only detects a dead agent, within about 140 s. `--ws-max-size 16384` caps the frame size (a command is about 0.5 KB and the agent never sends data).

### 4.5 Application-layer acks

TCP guarantees the bytes reach the agent's *socket*, **not** that the agent has *executed* the command (the agent could crash right after receiving it). So every command has a `cmd_id`, and the agent sends `POST /commands/{id}/ack` after executing it; until it is acked, the command stays in the heartbeat's `pending_commands` → the **end-to-end argument**: reliability must be guaranteed at the endpoints, not only at lower layers (related to rdt `[3-40]`…`[3-67]`: the sender keeps a copy until it receives the ACK).

**`deprovision` (T-094)** is a system command that is not stored in the `command` table: the server signs it from its `device_removal` row with the same bytes until `not_after`, and the next heartbeat after that gives it a fresh `cmd_id`. The WS push after `DELETE …/profiles/{cid}`, the replay on connect and the heartbeat are three paths to one at-least-once delivery; a duplicate inside the 5 minutes is a harmless replay for the agent's used-id store, and a lost ack costs one more delivery. This is rdt again: the `cmd_id` is the sequence number and the expiry is the timeout `[3-40]`…`[3-67]`. The ack closes the removal; the last `done` of a PC with no child left revokes it and closes its socket with `4403`. A refusal other than `expired`, or a command that expires unanswered although a heartbeat carried it, makes the next try wait 1 hour (it rides the jittered heartbeat, so no burst); without that rule an agent that drops the command silently would get a fresh one every 5 minutes, ≈ 0.6 MB/day (WS up) to 3.4 MB/day (WS down). The `DELETE` itself is idempotent in effect: a retry after a lost `204` gets `404`, which the dashboard treats as "already removed" (T-095).

**`purge` (T-046)** uses the same delivery from its `history_purge` row: a WS push right after the first commit of `DELETE …/children/{cid}/data` (202 `{devices}`), the replay on connect, and the heartbeat, where it comes after `deprovision` and before the stored commands. Same bytes until `not_after`, a fresh `cmd_id` after that, and a 1-hour wait after a refusal. Unlike `deprovision`, a `purge` that expires unanswered is minted again at the next heartbeat: its row also closes that child's uploads from that PC, so a lost `done` must not hold them for an hour. The price is paid only by an agent that drops the command without answering: it then receives one on every heartbeat, ≈ 0.56 MB/day (WS up) to 3.3 MB/day (WS down). Until the PC acks `done`, its uploads for that child come back in `rejected` and the agent drops them, so there is no retry storm. The server deletes the child's events in batches of 5 000 rows after the push, one short transaction each, so other families' requests never wait behind one long delete (SQLite waits at most 5 s for its write lock).

## 5. Application layer III — DNS proxy for web filtering

### 5.1 What DNS is and where OGK sits

DNS is a distributed, hierarchical database: root → TLD → authoritative `[2-71]`…`[2-74]`. Hosts send queries to a **local DNS server** `[2-75]`, which queries recursively/iteratively `[2-76]`, `[2-77]` and caches results by TTL `[2-78]`.

OGK inserts a **filtering DNS forwarder** right on the child's PC:

```mermaid
flowchart LR
  B["Browser / app"] -->|"UDP 127.0.0.1:53"| W["Windows DNS Client<br/>(Dnscache, cached)"]
  W -->|"UDP 127.0.0.1:53 / [::1]:53"| P["OGK DnsGuard<br/>(forwarder + filter + cache)"]
  P -->|"allowed: UDP 53 / DoT 853"| R["Local DNS server<br/>(router or school resolver)"]
  R -->|"iterative"| Root["Root / TLD / Authoritative"]
  P -. "blocked: return 0.0.0.0 TTL 60<br/>+ tell the tray why" .-> W
```

### 5.2 DNS message format at the byte level

Query and reply messages share the same format `[2-80]`, `[2-81]`: 12-byte header + question + answer + authority + additional.

**Type A query for `www.example.com`** (33 bytes, verified with `dnslib`):

```
1a 2b             ID = 0x1a2b (random, to match query and reply)
01 00             Flags: QR=0 (query) OPCODE=0 RD=1 (recursion desired)
00 01             QDCOUNT = 1
00 00 00 00 00 00 ANCOUNT = NSCOUNT = ARCOUNT = 0
03 77 77 77       label "www"     (length 3)
07 65 78 61 6d 70 6c 65   label "example" (length 7)
03 63 6f 6d       label "com"
00                root label (end of name)
00 01             QTYPE  = A
00 01             QCLASS = IN
```

**"Blocked" reply with 0.0.0.0** (49 bytes):

```
1a 2b 81 80  00 01 00 01 00 00 00 00      QR=1 RD=1 RA=1 RCODE=0, ANCOUNT=1
…(same question as above)…
c0 0c             NAME = compression pointer → offset 12 (the name in the question)
00 01 00 01       TYPE A, CLASS IN
00 00 00 3c       TTL = 60 seconds
00 04 00 00 00 00 RDLENGTH = 4, RDATA = 0.0.0.0
```

The compression pointer `0xC00C` (first 2 bits = 11) saves bytes: instead of repeating the 17-byte domain name.

For **NXDOMAIN** the flags are `81 83` (RCODE = 3) and ANCOUNT = 0.

### 5.3 Choosing how to reply when blocking — a multi-layer analysis

| Approach | What the browser shows | Pros | Cons |
|------|--------------------|----|-------|
| NXDOMAIN | "Site not found" | Standards-compliant | Looks like a network error → **violates NT4** unless accompanied by a notification; Windows caches negative answers per the SOA |
| Return the IP of a local block page (e.g. 127.0.0.2 serving a "page blocked" site) | Over HTTP: an explanation page. Over **HTTPS**: certificate error (name mismatch); for **HSTS-preloaded** domains: cannot be bypassed | Nice for HTTP | >95% of the web is HTTPS → almost useless; making it "nice" requires installing a fake CA → **MITM, violates the forbidden-list item on reading content** |
| **0.0.0.0 / `::` TTL 60 + tray notification** (chosen) | The connection fails immediately (no waiting for a timeout) | Fast, no MITM needed; the tray shows *"example-game.test is blocked because it is in the Games group, set by Mom"* | The notification is in the tray, not in the browser tab |

**Why TTL = 60 s?** The Windows DNS Client caches records by TTL. If we returned a 1-day TTL, when the parent *unblocks*, the child's PC would keep using the old result all day → violates F4.2 (≤ 60 s). Moreover, when the policy changes the agent calls `DnsFlushResolverCache()` (dnsapi.dll) to clear the cache immediately.

**Notification anti-spam:** one web page calls dozens of subdomains → DnsGuard groups notifications by eTLD+1, at most 1 toast / domain / 5 minutes.

### 5.4 Matching a domain and all its subdomains

Requirement: blocking `example-game.test` also blocks `a.b.example-game.test`. Data structure: a **reversed-label trie** `test → example-game → *`.

```python
class SuffixTrie:
    """O(number of labels) ≈ O(1) lookup; 100 000 domains cost ~10–20 MB."""

    def __init__(self) -> None:
        self.root: dict = {}

    def add(self, domain: str, value: "DomainRule") -> None:
        node = self.root
        for label in reversed(domain.lower().rstrip(".").split(".")):
            node = node.setdefault(label, {})
        node["$"] = value

    def longest_match(self, qname: str) -> "DomainRule | None":
        node, best = self.root, None
        for label in reversed(qname.lower().rstrip(".").split(".")):
            node = node.get(label)
            if node is None:
                break
            best = node.get("$", best)
        return best  # the most specific rule wins: allow "school.example" beats block "example"
```

**Link to the lectures:** this is exactly the **longest prefix matching** of a router's forwarding table `[4-18]`…`[4-20]`, except that it matches *domain-name suffixes* (right to left) instead of *IP address prefixes* (left to right). Routers use TCAM to look up in 1 cycle; we use a trie in RAM.

**The `domain_query` event's `subject`** is the registrable domain (**eTLD+1**) according to the Public Suffix List — e.g. `bai-tap.hoc.edu.vn` → `hoc.edu.vn` (because `edu.vn` is a public suffix); `blocked_domain` events keep their existing matched rule suffix. The agent computes eTLD+1 entirely offline with its own matcher over a local public-suffix snapshot (`data/public_suffix_snapshot.dat` or a copy in the agent's data directory; Mozilla Public Suffix List, MPL-2.0, updated by hand, never downloaded at runtime).

### 5.5 SafeSearch via DNS

Search engines provide "safe" domain names — all it takes is returning a **CNAME**:

| Query | Synthesized answer |
|---------|-----------------|
| `www.google.com`, `www.google.com.vn` | `CNAME forcesafesearch.google.com` + its A/AAAA records |
| `www.bing.com` | `CNAME strict.bing.com` |
| `www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com` | `CNAME restrict.youtube.com` (or `restrictmoderate`) |
| `duckduckgo.com` | `CNAME safe.duckduckgo.com` |

DnsGuard resolves the target itself (no hard-coded IPs because they can change) and builds a response with **2 RRs** (CNAME + A) in the ANSWER section. Verification: `nslookup www.google.com 127.0.0.1` → shows `forcesafesearch.google.com`.

### 5.6 UDP, TCP, EDNS0 and fragmentation

- DNS uses **UDP** because queries are small, 1 RTT, no handshake needed `[2-14]`, `[3-28]`.
- Response > the UDP limit → the server sets the **TC=1** flag and the client asks again over **TCP** (framing = 2-byte length + message). **DnsGuard must listen on both UDP and TCP port 53**, and when the upstream returns TC it switches to TCP.
- **EDNS0**: advertise a UDP buffer of **1 232 bytes** (DNS Flag Day 2020 recommendation) to avoid **IP fragmentation** — IP fragments are often dropped by firewalls and are a cache-poisoning vector.
- Reliability at the application layer: UDP has no ACK, so DnsGuard does its own **timeout + retry** (800 ms → 1.6 s → switch to the backup resolver) — exactly the idea of rdt 3.0 with a timer `[3-67]`.

### 5.7 DNS security

| Threat | Layer | DnsGuard countermeasure |
|-----------|------|----------------------|
| Response spoofing/poisoning (guessing the 16-bit ID + port) | 7/4 | **Random ID** (`secrets.randbits(16)`) + **random source port** for every upstream query; check that the question in the reply matches the query |
| Leaking the child's queries on the wire (Confidentiality) | 7 | **DoT 853** is implemented as the local setting `dot_mode` (`off` by default, `opportunistic`, `strict`) with SPKI pins; it goes only to the resolver addresses the proxy already uses upstream. What each mode protects and its limits: §5.7.1 |
| Over DoT the "random source port" protection no longer exists | 4 | One TCP connection has one source port, so spoofing resistance comes from **TLS** (and the reply checks: ID, question), not from port randomness |
| DDoS against DNS `[2-83]` | — | The proxy listens only on loopback, not on the LAN → cannot become an open resolver/amplifier |
| The child changes DNS | 3 | A Standard account cannot change adapter configuration |
| DNS hard-coded in an app (e.g. `8.8.8.8`) | 3/4 | The firewall blocks outbound UDP/TCP 53 for listed programs and UDP/TCP 853 to non-loopback addresses. Strict DoT can exempt one resolver address on TCP (§5.7.1). |
| **DoH** (DNS inside HTTPS 443 — cannot be told apart by port) | 7 | (1) canary `use-application-dns.net` → NXDOMAIN (Firefox turns DoH off by itself); (2) registry policy Chrome/Edge `DnsOverHttpsMode=off`, Firefox `DNSOverHTTPS.Enabled=false`; (3) block known DoH endpoint domains via DNS (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`…); (4) the firewall blocks these endpoints' IPs on 443 |
| IPv6 bypasses filtering (DNS learned via RA/RDNSS, DHCPv6) | 3 | Set the IPv6 DNS of every adapter = `::1`; DnsGuard listens on `[::1]:53`; blocked AAAA answers return `::` |
| Windows "Smart multi-homed name resolution" queries every adapter in parallel | 7 | Set loopback DNS on **all** adapters; enable the `DisableSmartNameResolution` policy |
| VPN/proxy | 3/7 | AppGuard "VPN/Proxy" group; block VPN provider domains |
| Direct access by IP | 3 | Out of scope (stated clearly in the report); firewall rules by IP range can be added |

#### Known limits (measured)

Probes were run on a Windows 10 test machine on 2026-11-30 with the agent running (`doh-apply`, 20 firewall rules and 13 machine-wide registry policy values), both as Administrator and from a Standard child account. The port-53 rules for the `SysWOW64` copies of `nslookup.exe`, `curl.exe` and `powershell.exe` were added after this measurement (2026-12-08): the 20 rules do not include them, and they are not yet measured on the VM.

| Bypass | What OGK does | Measured result on Windows 10 |
|--------|---------------|-------------------------------|
| Browser DoH policy (Chrome, Edge, Brave, Firefox) | Machine-wide registry policies: `DnsOverHttpsMode="off"` and `BuiltInDnsClientEnabled=0` (Chrome/Edge/Brave); `DNSOverHTTPS\Enabled=0` and `Locked=1` (Firefox); `doh-restore` restores previous values | **Applied, effect in a browser not measured** (13 policy values written and read back; a Standard account cannot change the machine policy or create the `HKCU` policy key; `edge://policy` and browser behaviour not checked) |
| DoH by name and by listed address | Canary `use-application-dns.net` answers `NXDOMAIN`; `DohHostFilter` sinkholes the 5 bundled provider host names and their subdomains to `0.0.0.0` / `::` with `reason="domain_blocked"` and `set_by="OGK"` (NT4); 10 outbound firewall rules (`OGK block DoH <host> <TCP\|UDP> 443`) block the listed IPv4/IPv6 addresses | **Blocked** (`curl` DoH via Cloudflare fails while plain HTTPS works; a Standard account cannot remove the `OGK block ...` firewall rules) |
| DoT (port 853) | Two outbound firewall rules (`OGK block DoT TCP 853`, `OGK block DoT UDP 853`) block remote port 853 for all programs to all non-loopback addresses in the measured configuration | **Blocked** (TCP probes to `1.1.1.1:853` and `9.9.9.9:853` blocked) |
| Hard-coded DNS (`:53`) from known programs | Per-program outbound UDP/TCP 53 block rules (`OGK block DNS <exe> <TCP\|UDP> 53`) for installed Chrome, Edge, Firefox, Brave, and for `nslookup.exe`, `curl.exe` and `powershell.exe` from `System32` and `SysWOW64`, with loopback (`127.0.0.0/8` and `::1`) excluded explicitly | **Blocked** (`nslookup 8.8.8.8` and `Resolve-DnsName -Server 8.8.8.8` blocked; `nslookup` via `127.0.0.1` and `::1` succeed; the `SysWOW64` copies are not yet measured) |
| Hard-coded DNS (`:53`) from the same tool run from another path (a copy, a rename, a WinSxS path, `powershell_ise.exe`, PowerShell 7) | Not blocked by P1 per-program rules; global port-53 rule (rule 4b, all destinations except loopback and the current upstream) is not built yet | **Not blocked** (measured with a copy: a copied `nslookup.exe` still reaches `8.8.8.8:53`; the other paths are not measured, and no rule names them) |
| Browser proxy policy | Machine-wide policies set `ProxySettings` to `{"ProxyMode":"direct"}` (Chrome/Edge/Brave) and `Proxy\Mode="none"` with `Locked=1` (Firefox) by default; `allow_proxy = true` in `config.toml` puts the 5 proxy settings back to what was there before OGK (removed if they did not exist); OGK's DNS values remain | **Not measured in a browser UI** (registry write, removal with `allow_proxy = true` and full restoration with `doh-restore` verified on Windows 10; browser UI pages not verified) |
| Windows' own DoH | System adapters are pointed to `127.0.0.1` and `::1`; Windows `DnsClient` registry policy is not handled yet (P2) | **Not measured** (not handled) |
| VPN and proxy applications | AppGuard `vpn_proxy` group and `vpn` DNS category are planned for P2; not handled yet | **Not blocked** (not handled yet) |
| Virtual adapters | New adapters are pointed to loopback (`127.0.0.1` / `::1`) by `DnsConfigModule` within 30 s; tray notice flag `virtual_adapter` is not built yet (P2) | **Not measured** |
| Admin account, safe mode, live USB, another network, direct IP / custom resolver, Tor, ECH | Out of scope for a user-space parental companion on a Standard child account without a kernel driver or TLS decryption (forbidden list items 2 and 4) | **Not blocked** (out of scope; on the Standard child account, changing adapter DNS and `sc query`/`stop`/`config`/`delete` on the development service were blocked with "Access is denied") |

### 5.7.1 DNS-over-TLS upstream (T-064)

DoT (RFC 7858) wraps the proxy's upstream DNS query in TLS on TCP port 853. It protects **only the hop agent → resolver**: the resolver still sees every question. The setting lives in the local `config.toml` (`dot_mode`, `dot_server`, `dot_pin_sha256`), so there is no change to the signed policy or to the protocol with the server. DoT hides the DNS question text only. Destination IPs, the SNI of the child's own TLS connections, timing, volume and the existence of a DoT session to the resolver remain visible. `strict` and an invalid DoT setting can cut **all** ordinary DNS for the child (see the limits below); both are an opt-in choice made by the parent or administrator in `config.toml`, never a default.

| Mode | What it protects | On failure | What an attacker can still do |
|---|---|---|---|
| `off` (default) | nothing new; today's UDP/53 (with TCP/53 on `TC=1`) | — | read and forge upstream queries on the path |
| `opportunistic` | the questions against a **passive observer** (DoT first, per address) | falls back to UDP/53 for the same address, remembers "no DoT" for 10 minutes, counts `dot_fallback` | does not authenticate the resolver: blocking port 853 forces clear text (a downgrade), and an active man-in-the-middle can terminate TLS with any certificate and forge answers |
| `strict` | the questions and the answers against an **active attacker**, but only for the one resolver (`dot_server`) whose key the parent pinned through a trusted channel (SHA-256 of the SPKI, one or two pins so the key can be rotated); the pin is checked **before the first DNS byte** | `SERVFAIL` for ordinary names; **never port 53** | cannot read or forge the traffic to the pinned resolver; can still block it (the child's names then fail, which is a denial, not a leak) |

NT6 names in `strict` (the OGK server and the emergency domains) try the pinned DoT first and, on **any** DoT failure (absent, unreachable, handshake error, pin mismatch), fall back to clear text through the current upstream list; the fallback is counted as `dot_nt6_fallback`. Reasons: (a) a mismatch is the normal signature of roaming (two home networks can both use a router at `192.168.1.1` with different keys) and the child must not lose the server or emergency access; (b) the list holds only the OGK server host, the emergency domains and any school portal that the installation supplies in its own list, so the clear-text lookup exposes no ordinary name of the child; it does still tell an on-path observer that this family runs OGK, at which server host, and which school portal, at that time, even though no connection follows, so this is a stated cost and not "nothing"; (c) a forged clear answer should not be able to impersonate the server, because the agent's own connection to the server is meant to be authenticated by the pinned server key (T-053). That pinned agent-to-server link is a **dependency, not yet verified protection**: the sync client is not implemented in this checkout, so reason (c) holds only once T-053 and the client exist and have been tested. Ordinary names never take this path. "The family's own resolver" is a **deployment rule** (the parent points the PC at a resolver they control and pins it); the code only guarantees that DoT goes to the addresses already in the upstream list (T-031), never to a built-in public resolver.

Cost of DoT (RFC 7766, 8310, 8467):

| Layer | Item | Cost |
|---|---|---|
| 7 | DNS message | the same message plus a 2-byte length prefix (RFC 7766) |
| 7 | Padding | EDNS(0) padding of the query to a multiple of 128 bytes (RFC 8467): the exact name length is hidden only **within one 128-byte bucket**; queries in the same bucket have the same size, queries in different buckets still differ, so sizes are not made indistinguishable. This covers the **query** only: the reply echoes the question, and padding the response (RFC 8467 §4.1, 468-byte blocks) is the resolver's job (the lab server does not pad), so an observer who reads record sizes can still estimate the name length from the replies |
| 6/5 | TLS records | per record a 5-byte header and a 16-byte AEAD tag; TLS 1.3 adds one inner content-type byte, TLS 1.2 AES-GCM an 8-byte explicit nonce; a few tens of bytes per message |
| 4 | New connection (measured path) | every new connection runs a full TLS handshake (no session is reused): 1 TCP RTT `[3-104]`, then one TLS RTT `[2-56]` before the first DNS byte; no 0-RTT data is sent |
| 4 | Protocol options (not the measured path) | a TLS 1.2 full handshake needs 2 TLS RTT, and TLS 1.2 abbreviated resumption brings that to 1; TLS 1.3 PSK resumption without 0-RTT still costs 1 RTT (it saves only the certificate transfer and the signature); 0-RTT early data could send the query in the first flight, but it is not enabled |
| 4 | Persistent connection | one connection per address, one query at a time; each later query costs 1 RTT; an idle connection is closed between **30 s and 37.5 s** after its last use (an application rule, not TCP keep-alive: the reaper wakes every idle/4 = 7.5 s; teardown `[3-106]`). The lab server drops idle clients at 30 s first by aborting the connection (no `close_notify`), so a capture shows the server's FIN/RST and the next query reconnects through the one stale-connection retry, without port 53 |
| 4 | First query after idle | pays the setup; on a LAN resolver about 1 ms per RTT |

Firewall interaction and limits

- T-081 blocks TCP and UDP 853 to non-loopback destinations. With valid `strict` settings, T-082 removes exactly one `dot_server` address from the TCP 853 block. UDP 853 stays blocked. The port 443 DoH rules still apply if the resolver is listed in `doh_endpoints`. Opportunistic mode still falls back to clear-text DNS when its DoT connection is blocked.
- Chrome, Edge, Firefox, Brave, nslookup, curl, and PowerShell are blocked from reaching the resolver on TCP 853 at the same executable paths T-081 uses for port 53. Unlisted executables can connect directly. The pin authenticates the agent's own connection, so the family must select a resolver it trusts to filter DNS.
- Re-run elevated `doh-apply` after changing `dot_mode` or `dot_server`. If the device roams to another network that reuses the same private address, the exemption persists until re-apply. Link-local resolvers are ineligible. Applying with invalid DoT settings or a refused address keeps the full non-loopback 853 block.
- `diagnose` reads the effective port 853 rules (the global TCP rule, the global UDP rule and the per-program TCP rules) and changes nothing. `dot_exemption=ok` means the rules are what `doh-apply` would build for the current settings, `mismatch` means they differ or could not be verified, `missing` means there is no enabled rule, `not_strict` means the mode is outside strict, and `refused` means the settings or address were rejected. For `not_strict` and `refused`, `diagnose` still reads the rules back and prints `mismatch` if an exemption from an earlier strict apply is still installed; if no rule is enabled at all, the `not_strict` or `refused` label stays.
- No negative cache in `strict`: with port 853 blackholed, every ordinary query waits up to 0.8 s for the connection (serialised behind the lock) before `SERVFAIL`, which is at or above the Windows stub resolver's retry of about 1 s. A refused connection (an instant RST, as in the lab with `--no-dot`) never shows this.
- Head-of-line blocking: queries share one connection and are answered one at a time. A slow resolver, or a page load of about 100 queries over a resolver with a WAN-sized RTT, can exceed the queueing budget (4.0 s); a query that only waited and never reached the wire then gets `SERVFAIL` (`dot_busy`) in both modes and is never sent in clear text, so a burst costs availability, not privacy; the Windows stub's own retry usually succeeds once the queue drains. Pipelining several queries on one connection (RFC 7766 §6.2.1.1) is the remedy and is out of scope.
- Roaming limit of `strict`: on another network (no `dot_server` in the upstream list, or another key behind the same address) ordinary names get `SERVFAIL` until the parent changes the setting; use `opportunistic` or `off` if the PC roams a lot.

Full design, acceptance criteria and test plan: `docs/specs/T-064.md`.

### 5.7b What if DnsGuard dies?

Windows points DNS at 127.0.0.1 with nobody listening → every query fails → no Internet (fail-closed). The Supervisor restarts the module in < 5 s; the SCM restarts the whole service if the process dies. On **uninstall**, the installer restores the previous DNS (DHCP) — otherwise the PC "loses the network" after uninstalling: a classic bug of DNS filtering software.

### 5.8 Aggregating `domain_query` events (frugal + data-minimal)

Opening one news page can generate 50–150 DNS queries. Sending each one is wasteful and exposes more than necessary (NT2). In the DNS module, a **read-only observer** runs **after** the DNS reply has been sent (it never changes a filter verdict) and groups eligible allowed queries by `(eTLD+1, hourly bucket)`:

```
domain_query  subject=news.example  ts=02:00Z (09:00 local)  duration_sec=1260  (= 21 minutes with ≥1 allowed query × 60)
```

- **`subject` is the registrable domain (eTLD+1) only** (for example `news.example`, `hoc.edu.vn`), computed offline from a local public-suffix snapshot (`data/public_suffix_snapshot.dat` or a copy in the agent's data directory; Mozilla Public Suffix List, MPL-2.0, updated by hand, never downloaded at runtime); the OGK server receives only the registrable domain (eTLD+1) in `domain_query`, with no host name, URL, path or query string (the upstream DNS resolver still receives the full queried name when forwarded, and `blocked_domain` events keep their existing matched rule suffix). The agent records `domain_query` only when it can load a valid public-suffix snapshot; a PC without the snapshot silently records no site usage.
- **`duration_sec`** is the number of distinct trusted-time minutes in the hourly bucket with at least one eligible allowed query for that site multiplied by 60. The unfinished minute at a flush is dropped. Several sites queried in the same minute each count that minute: it is an **estimate of query activity**, not exclusive time — its meaning is stated in `PRIVACY.md`. This reduces thousands of queries per day to typically a few dozen rows per hour (each flush keeps at most 200 distinct sites per bucket and context; later new sites in that bucket before the flush are dropped and counted only in a fixed log code, never named; extra flushes such as suspend, policy change or restart can emit additional rows with the same `ts`).
- **Eligible queries and exclusions:** after sending the DNS reply, the observer counts only well-formed `A`, `AAAA` or `CNAME` queries of class `IN` that were let through the filter (counted even if the DNS answer is `NXDOMAIN` or `SERVFAIL`). Not recorded: other query types (such as `HTTPS`/`SVCB`, `PTR`/`*.arpa`, `SRV`, `TXT`), malformed questions (`FORMERR`, multi-question, non-query opcodes, dot inside a wire label), `*.local`, single-label names, IP literals, NT6 allowlist names, blocked names (policy and DoH-host blocks emit `blocked_domain`; the synthetic DoH canary block emits no `blocked_domain`), and every query while the reporting gate is closed (session locked, tray gate closed, or no user input for 300 s).
- **Limits stated honestly:** DNS queries seen by the agent are not page views (apps or web pages may generate DNS queries while running in the background; browsers may use DoH which Stage 2 does not see unless T-052/T-081 block it; cached answers hide repeat lookups). T-084 is approved but not yet implemented: in Stage 2, all eligible queries on the PC (including from a parent's console session or on a shared PC) are credited to the single child linked to that PC.

**On a PC shared by several children (approved design in T-084, not yet implemented).** DNS runs at layer 7 over loopback, so the proxy sees a question, not the Windows user, and `Dnscache` (svchost) caches answers for the whole machine. Once T-084 is implemented, OGK will apply the **active console profile's** rules to new queries (an immutable snapshot swapped, with the proxy cache cleared and the Windows resolver cache flushed, at every profile or rule change) and record `domain_query` only while a mapped child is active, the session is unlocked, the tray gate is open and input was seen in the last 300 s; queries outside well-formed class-`IN` `A`/`AAAA`/`CNAME` (such as `HTTPS`/`SVCB`, `PTR`/`*.arpa`, `SRV`, `TXT`, malformed questions), `*.local`, single-label names, IP literals, NT6 names and blocked names are not recorded. While the parent's account (or an unresolved identity) is on the console, queries will be forwarded unfiltered and unrecorded (today in Stage 2, multi-profile attribution is not yet implemented, so eligible queries still count toward the single child linked to the PC). Limits we state openly: without a kernel callout driver a `domain_query` is an **approximation** (a service or a program left running by another user can be attributed to the active child); a flush does not clear a browser's own cache or an open HTTP/2 or QUIC connection; machine-wide firewall and browser DoH settings still apply to the parent's account. Per-process attribution (ETW, `GetExtendedUdpTable`) and per-user DNS (WFP `ALE_USER_ID`, NRPT) were evaluated and rejected: spec `docs/specs/T-084.md` D2.

### 5.9 `app_stop`, `domain_query` and the bucket rule (producer contract, T-103)

Both `app_stop` (foreground time per program) and `domain_query` (§5.8, query-active minutes per eTLD+1 site) share the same **bucket contract**: `ts` is the start of a window `[start, end)` in UTC that ends at the next full UTC hour **or** at the next local midnight of the policy time zone, whichever comes first. Both keep open state **in RAM only** with a frozen context (child, policy, time zone), flush to the outbox on bucket end, graceful stop, suspend or policy/context change (`app_stop` also every 5 minutes, so the parent's page trails the PC by minutes; `ts` stays the bucket start), and discard open state on `purge` or a clock step-back. Once the server side (T-040, T-041) is integrated, the server puts a whole row on the local day of its `ts` (`local_day(ts, tz)`), so a row must never span two days: in Asia/Kathmandu (UTC+5:45) local midnight is 18:15 UTC, which cuts a UTC hour in two.

```
app_stop      subject=minecraft.exe  ts=02:00Z (09:00 local)  duration_sec=2400
domain_query  subject=news.example   ts=02:00Z (09:00 local)  duration_sec=420
```

| Rule | Why |
|---|---|
| `duration_sec`: for `app_stop`, whole seconds the meter counted for that program in the bucket (the fraction is carried to the next bucket); for `domain_query`, distinct trusted-time minutes with ≥ 1 allowed query × 60 (the unfinished minute at a flush is dropped; several sites in the same minute each count it) | The report adds rows up; `app_stop` avoids rounding drift, and `domain_query` never counts a minute twice across a flush or restart |
| For `app_stop`, a tick that crosses a bucket end is split at the end; if there is no previous tick baseline or the gap between ticks is shorter than the counted delta by more than 50 ms, the whole tick goes to the bucket of `now`. For both types, if the clock went back, open buckets (and carried fractions) are discarded | A row must not claim time that did not happen, nor carry a `ts` in the future (once T-040 is integrated, the server rejects `ts` more than 10 minutes ahead) |
| Before the first server time, or without an active policy, the PC records neither `app_stop` nor `domain_query` (it can still count local time) | The first sync may set the clock back, and every `UsageEvent` requires a `policy_id` |
| Cardinality cap per flush per bucket and context: `app_stop` at most 30 rows per flush (up to 29 distinct labels including `unknown`, plus at most one `other` row); `domain_query` at most 200 distinct sites per flush (later new sites before the flush are dropped and counted only in a fixed log code, not named). Extra flushes (the 5-minute `app_stop` flush, policy change, suspend, restart) can emit additional rows with the same `ts` | A fake tray or a burst of DNS lookups cannot flood RAM or the outbox |
| One transaction writes all rows of a flush | Stopping the service must finish inside the supervisor's 3 s |
| Traffic: each row (`app_stop` and `domain_query`) is roughly the same size, ≈ 250 B as JSON. With one flush per bucket over a 24-bucket day: `app_stop` is typically 3 to 10 rows/hour, up to 30 rows/flush (30 × 24 = 720 rows ≈ 180 KB JSON); `domain_query` is typically a few dozen sites/hour, up to 200 sites/flush (200 × 24 = 4 800 rows ≈ 1.2 MB JSON). **The sum of both types** under this one-flush-per-bucket estimate is 720 + 4 800 = **5 520 rows/day** (≈ 1.4 MB JSON, ≈ 140 KB assuming 10:1 gzip compression). The 5-minute flush multiplies the `app_stop` part by at most 13 (12 flushes and the bucket end): a typical day (5 programs, 6 hours) grows from 30 rows (≈ 7.5 KB) to at most 390 (≈ 98 KB), and the worst case to 9 360 + 4 800 = **14 160 rows/day** (≈ 3.5 MB JSON), so the 50 000-row outbox holds about 3.5 worst-case days offline instead of 9. Extra flushes (suspend, policy change, restart), local days with more than 24 buckets (DST fall-back or non-whole-hour zones) and other event types can increase the total | Inside the 60 000 events per device per day limit (T-040), also in the worst case |

Once the server side (T-040, T-041) is integrated, the report on the parent's dashboard lags by the flush interval (5 minutes for `app_stop`, the bucket window for `domain_query`) plus sync and rollup timing, and offline periods can delay delivery further; the child's tray shows only today's local count and never reads server events. A policy time-zone change flushes the open buckets; rows already uploaded keep their `ts` and once T-041 is integrated the server reads old rows in the latest zone, so a bucket captured in the old zone can straddle a boundary of the new one (accepted).

## 6. Channel security — TLS 1.3 and certificate pinning

"Bare" TCP/UDP is not encrypted — passwords travel in clear text `[2-16]`. TLS provides **confidentiality (C), integrity (I) and server authentication** on top of TCP.

### 6.1 The TLS 1.3 handshake (1-RTT)

```mermaid
sequenceDiagram
  participant A as Agent
  participant S as Caddy (server)
  Note over A,S: After the TCP 3-way handshake (1 RTT)
  A->>S: ClientHello (SNI=ogk.lan, ALPN=h2,http/1.1, key_share X25519, cipher suites)
  S->>A: ServerHello (key_share) + {EncryptedExtensions, Certificate, CertificateVerify, Finished}
  Note over A: Verify the certificate chain + SPKI pin
  A->>S: {Finished} + {HTTP/2 preface + first request}
  Note over A,S: Total: 1 RTT TCP + 1 RTT TLS before the first data byte — versus only 1 RTT for QUIC [2-56]
```

- **ALPN** selects `h2` for REST; the WebSocket connection selects `http/1.1`.
- **SNI** travels in clear text → an eavesdropper still knows the agent is talking to `ogk.lan` (but not the content) — ECH is the future direction.
- **0-RTT (early data)**: disabled for the agent because 0-RTT data can be **replayed** — dangerous for `POST /commands/...`.

### 6.2 Certificate pinning

The lab uses a self-signed CA (Caddy `tls internal` or `mkcert`). The agent:

1. Trusts **only** the OGK CA (does not use the system CA store) — the CA key is embedded in the installer.
2. **Pins the SPKI**: compares `SHA256(SubjectPublicKeyInfo)` of the leaf certificate against a list of 2 values (current key + backup key for rotation). Pinning the *public key* rather than the whole certificate → renewing the certificate with the same key does not "kill" the agent.
3. Mismatch → **reject**, set the `tls_pin_mismatch` flag in the next heartbeat, continue in offline mode.

Protects against: ARP spoofing / rogue Wi-Fi / school proxies injecting certificates (MITM) — see §9.2.

## 7. Transport layer — UDP, TCP, sockets, demultiplexing

### 7.1 The system's sockets

Applications communicate via **sockets** — the "door" between the process and the transport layer `[2-9]`, `[2-100]`…`[2-116]`.

| Process | Socket | Type | Demux identifier |
|-----------|--------|------|-----------------|
| ogk-service (DnsGuard) | `127.0.0.1:53`, `[::1]:53` | UDP listen | 2-tuple (dest IP, dest port) `[3-21]` |
| ogk-service (DnsGuard) | `127.0.0.1:53`, `[::1]:53` | TCP listen | 4-tuple per connection `[3-23]` |
| ogk-service (DnsGuard → upstream) | `0.0.0.0:<random>` → `192.168.1.1:53` | UDP, new socket per query | random source port = anti-spoofing |
| ogk-service (REST) | `192.168.1.23:5xxxx` → `192.168.1.10:443` | TCP (HTTP/2) | 4-tuple |
| ogk-service (WS) | `192.168.1.23:5yyyy` → `192.168.1.10:443` | TCP (HTTP/1.1→WS) | 4-tuple with a different source port |
| Caddy | `*:443` | TCP listen (+ UDP 443 for HTTP/3) | One listening socket, **many connection sockets** — 2 sockets per agent |
| Uvicorn | `127.0.0.1:8000` | TCP listen | Only Caddy can connect |
| ogk-tray ↔ service | `\\.\pipe\ogk` | Named pipe (not over TCP/IP) | Cheap, protected by Windows ACLs |

Oral-defense question: *"The server has 200 agents on the same port 443 — how does it tell them apart?"* → TCP demultiplexes by the **4-tuple** (source IP, source port, dest IP, dest port) `[3-23]`, `[3-24]`.

### 7.2 Why DNS uses UDP while the API uses TCP

| Criterion `[2-12]`…`[2-14]` | DNS (UDP) | API/WS (TCP) |
|---------------------------|-----------|--------------|
| Size | 30–500 B | 0.3 KB – 0.2 MB (a policy with the full catalog) |
| Reliability needed | Lost → ask again, cheap | A lost lock command/event is a business error |
| Ordering | Unimportant | Important (HTTP/2 streams) |
| Latency | 1 RTT, no handshake | One handshake, then reused |
| Checksum | 16-bit UDP checksum `[3-33]`…`[3-37]` (weak) | TCP checksum + **TLS AEAD tag** (strong) |

### 7.3 TCP details applied to OGK

- **3-way handshake** `[3-104]` + **connection teardown** `[3-106]`: only happen at startup/after network loss thanks to keep-alive.
- **Flow control** `[3-93]`…`[3-98]`: if the server is slow, `rwnd` shrinks and the agent slows down by itself — nothing extra to do. But the **application** also needs "flow control": a 500-event batch limit, split in half on 413.
- **Congestion control** `[3-119]`…`[3-122]`: a 500-record event batch ≈ 150 KB of JSON (≈ 300 B per event, measured with microsecond `ts`: four UUIDs alone are 152 B) → gzip ≈ 17.6 KB (the UUIDs repeat) = 13 segments at MSS 1 460, **more than the initial window** IW10 (10 segments = 14.6 KB) → **2 RTT** (a flight of 10, then 3); the full receipt for that batch ≈ 19.5 KB = 14 segments, which adds one RTT on the way back. Plain, the same batch needs 10 + 20 + 40 + 80 segments, i.e. **4 RTT**. *The agent does not gzip yet (SV-Client follow-up, T-014), so today a full batch takes the 4 RTT path.* A smaller batch (≈ 400 events or fewer, gzip ≤ 14 KB) fits IW10 and costs 1 RTT. This is why the 500 threshold and gzip were chosen.
- **Nagle + delayed ACK**: consecutive small writes can be delayed ~40–200 ms. For the urgent-command WS, set `TCP_NODELAY` (websockets/uvicorn already enable it by default).
- **RTT and timeout** `[3-86]`: `TimeoutInterval = EstimatedRTT + 4·DevRTT`. OGK sets fixed, generous application timeouts: connect 5 s, read 10 s, and a *heartbeat is considered late* if > 3 × average RTT → recorded as a metric.
- **Fairness** `[3-138]`…: the agent uses standard TCP with tiny traffic → no impact on the home network.

### 7.4 Retrying correctly — exponential backoff with jitter

```python
def backoff(attempt: int, base: float = 1.0, cap: float = 30.0) -> float:
    """Full jitter: keeps every agent from reconnecting at once after a server incident (thundering herd)."""
    return random.uniform(0, min(cap, base * 2**attempt))
```

Connection: same spirit as **AIMD**/congestion avoidance `[3-122]` and the random backoff of CSMA `[7-62]` — reduce collisions through randomization.

## 8. Network layer — IP, NAT, DHCP, IPv6, firewall

### 8.1 Addressing in the lab

```
Home/lab network: 192.168.1.0/24   (RFC 1918 private addresses) [4-44]…[4-50]
  192.168.1.1    Router (gateway, DHCP server, DNS forwarder, NAT)
  192.168.1.10   OGK server (DHCP reservation by MAC → fixed IP)
  192.168.1.23   Child's laptop (DHCP)
  192.168.1.40   Parent's phone (Wi-Fi) — or over 4G from the Internet if the server is on a VPS
```

`/24` subnet: the 3 devices are on **the same subnet** `[4-47]` → agent→server packets **do not go through the router** (sent directly to the server's MAC after ARP). If the server is on a VPS: through the home router → ISP → several ASes (inter-domain BGP routing, intra-domain OSPF — Chapter 5), RTT 20–80 ms.

### 8.2 NAT — why the agent must initiate the connection

The home router uses **NAT** `[4-64]`…`[4-68]`: every device in the house reaches the Internet through 1 public IP.

```
NAT translation table (when the server is on a VPS at 203.0.113.50)
WAN side                          LAN side
113.161.x.y : 62001   ←→   192.168.1.23 : 51544   (REST connection)
113.161.x.y : 62002   ←→   192.168.1.23 : 51545   (WebSocket connection)
```

- Inbound packets only get through if **a mapping already exists** (created from inside). The server cannot "call" into the laptop → **the agent must open the connection first and keep it** (WebSocket) → the server pushes commands over that connection. This "outbound-only" pattern is used by every real device-management system (MDM, push notifications).
- Mappings expire when idle → **25 s ping** (§4.4).
- NAT is controversial because it touches port numbers (layer 4) despite being a layer-3 device `[4-68]` — a real-world example of a "layering violation".

### 8.3 DHCP and DNS configuration

When the laptop joins the network, **DHCP DORA** (Discover → Offer → Request → ACK) `[4-52]`…`[4-57]` hands out: IP, mask, gateway **and DNS server** (option 6). By default DNS = the router → the child goes straight out. OGK:

- Sets **static** DNS = `127.0.0.1` / `::1` on every adapter (keeping the dynamic IP from DHCP): `Set-DnsClientServerAddress -InterfaceIndex N -ServerAddresses 127.0.0.1,::1`.
- Reads back the DNS handed out by DHCP (`GetAdaptersAddresses`) as the **upstream** for DnsGuard → no manual configuration, works both at home and at school.
- The server should have a **DHCP reservation** so its IP does not change; the agent reaches it by name (`ogk.lan`) — DnsGuard always allows the server name (an NT6-like allowlist).

### 8.4 IPv6

Many Vietnamese ISPs already hand out IPv6. A dual-stack machine learns IPv6 DNS via RA (RDNSS) or DHCPv6 → **completely bypasses** the filter if only IPv4 is configured. Handled in §5.7. On the server, rate limits key an IPv6 client by its /64, because one home can pick any address inside its prefix (T-050). The IPv6 datagram `[4-70]` has a fixed 40 B header and no fragmentation at routers → PMTUD matters even more.

### 8.5 The IPv4 format and relevant fields

`[4-43]`: OGK cares about **Protocol** (6 = TCP, 17 = UDP — the firewall relies on it), **TTL** (traceroute to diagnose the path to the VPS), **Total length / DF** (avoid DNS fragmentation), **Header checksum** (protects only the header; the data is handled by TCP/TLS).

### 8.6 Host firewall — "match + action"

Windows Defender Firewall (built on the Windows Filtering Platform) works on a **match + action** model similar to *generalized forwarding* `[4-80]`…`[4-87]` (OpenFlow: match header fields → action, with statistics counters). OGK needs these rules:

| # | Match | Action | Purpose |
|---|-------|--------|---------|
| 1 | Outbound, UDP/TCP remote port 53 + 853, **app ≠ ogk-service.exe** | Block | Block apps with hard-coded DNS (`8.8.8.8`) and DNS-over-TLS |
| 2 | Outbound, TCP 443 to known DoH endpoint IPs | Block | Block DoH |
| 3 | Inbound, every port to ogk-service | Block | The service listens on nothing towards the LAN (loopback only) |

**Common trap:** in Windows Defender Firewall, when a packet matches both an *Allow* and a *Block* rule, **Block wins** (unlike a router's "first match" ACL or OpenFlow's "highest priority wins" `[4-81]`). So you cannot write "Allow for the service + Block for everything" with 2 ordinary rules. Two correct approaches:

- **WFP (Windows Filtering Platform) directly**: create an OGK sub-layer with 2 *weighted* filters — `PERMIT` when `FWPM_CONDITION_ALE_APP_ID = ogk-service.exe` (high weight) and `BLOCK` when remote port ∈ {53, 853} (low weight). This is exactly match+action with priorities.
- **Simpler for the project**: Block rules with `-Program` for each common browser/app (chrome.exe, msedge.exe, firefox.exe, nslookup.exe…) — less complete, and the limitation must be stated clearly in the report.

Verification on the VM: `nslookup example.com 8.8.8.8` must fail, while `nslookup example.com 127.0.0.1` succeeds.

### 8.7 ICMP and diagnostics

`ping`, `tracert`, `Test-NetConnection ogk.lan -Port 443` are the first tools to reach for when the agent reports offline. The report should include a `tracert` screenshot to the VPS with an explanation of every hop (TTL expired → ICMP Time Exceeded).

### 8.8 Network management

Chapter 5 covers SNMP/NETCONF `[5-107]`…`[5-109]` — network device management protocols. OGK has an "application version" of the idea: **heartbeat** ≈ SNMP *trap/poll* of status, `/metrics` ≈ a MIB of readable counters, **versioned signed policy** ≈ NETCONF/YANG-style declarative configuration (push the desired configuration, the device converges by itself). This comparison scores very well in the oral defense.

## 9. Link and physical layers — Ethernet, ARP, Wi-Fi

### 9.1 Ethernet and ARP

The Ethernet frame `[6-57]`, `[6-58]`: preamble 8 B, destination MAC 6, source MAC 6, EtherType 2 (0x0800 IPv4, 0x86DD IPv6, 0x0806 ARP), payload 46–1 500, CRC 4.

The first time the agent sends to `192.168.1.10`, it needs the server's MAC → **ARP** `[6-44]`…`[6-47]`:

```
Who has 192.168.1.10? Tell 192.168.1.23     (broadcast ff:ff:ff:ff:ff:ff)
192.168.1.10 is at 3c:52:82:aa:bb:cc        (unicast)
```

If the server is on a VPS: the agent ARPs for the **gateway** 192.168.1.1, not the server — because the destination is outside the subnet.

Switches self-learn MAC → port, no configuration needed `[6-66]`…`[6-68]`. In the lab, the child's PC can be put on its own **VLAN** `[6-75]`…`[6-80]` to simulate a school network.

### 9.2 ARP spoofing and why TLS pinning matters

ARP has no authentication → another machine on the LAN (e.g. an older brother's laptop) can "poison ARP", claim to be 192.168.1.10 and sit in the middle (MITM) — exactly the "packet interception/sniffing" and "IP spoofing" of `[1-62]`, `[1-63]`. Layer 2 cannot protect itself; **TLS + SPKI pinning at the upper layer** means the attacker can neither read (C) nor modify (I) anything; at worst they only break the connection (A) → the agent switches to controlled offline mode.

### 9.3 Wi-Fi 802.11

- **CSMA/CA** `[7-59]`…`[7-62]`: collisions cannot be detected as on Ethernet, so it uses random backoff + link-layer ACKs; RTS/CTS addresses the "hidden terminal". Consequence for OGK: Wi-Fi latency **fluctuates** (jitter) by a few to a few dozen ms; still far below the 5 s threshold.
- **802.11 frames have 3–4 addresses** `[7-71]`, `[7-72]`: the AP converts wireless frames into Ethernet frames towards the router.
- **Association / scanning** `[7-100]`: when the laptop changes AP or wakes up, it may get a new IP → the old TCP connection "dies" without a FIN → only the application-layer ping detects it → reconnect. The agent listens for network-change events (`NotifyIpInterfaceChange`) to reconnect immediately instead of waiting for a timeout.
- **WPA2/WPA3** encrypts *per hop* (laptop ↔ AP). Beyond the AP it is clear text → *end-to-end* TLS is still needed. Two independent layers of protection — "defense in depth".

### 9.4 Error detection at each layer

| Layer | Mechanism | Detects | Does not protect against |
|------|--------|---------------|------------------|
| Link | CRC-32 (FCS) | Random bit errors on 1 hop | Deliberate modification (an attacker recomputes the CRC) |
| Network | IPv4 header checksum | Header errors | Payload |
| Transport | 16-bit Internet checksum `[3-36]` | Some errors | Multiple errors cancelling each other out `[3-37]` — "weak protection!" |
| TLS | 128-bit AEAD tag (GCM/Poly1305) | **Any change**, including deliberate ones | — |
| Application | **Ed25519 signature** on policies/commands | Modification on a server with a compromised DB, cache files on the child's PC | — |

→ Lesson: *checksums* protect against **errors**, *MACs/signatures* protect against **attackers**. This is the bridge between the Networks course and the **I** in CIA.

## 10. "A day in the life" of OGK + latency and bandwidth budgets

Inspired by `[6-100]`…`[6-107]` and `[7-74]`.

```mermaid
sequenceDiagram
  autonumber
  participant L as Child's laptop
  participant R as Router 192.168.1.1
  participant S as Server 192.168.1.10
  L->>R: DHCP Discover/Request (UDP 68→67, broadcast)
  R-->>L: DHCP Offer/ACK: IP .23, GW .1, DNS .1
  Note over L: ogk-service starts: adapter DNS = 127.0.0.1, upstream = .1
  L->>L: Resolve "ogk.lan" via DnsGuard (loopback, never on the wire)
  L->>R: DnsGuard → UDP 53 query ogk.lan
  R-->>L: A 192.168.1.10
  L->>S: ARP who-has .10 (broadcast) → reply MAC
  L->>S: TCP SYN :443 → SYN-ACK → ACK (1 RTT)
  L->>S: TLS 1.3 ClientHello → ServerHello… Finished (1 RTT), pin SPKI OK
  L->>S: HTTP/2 POST /heartbeat
  S-->>L: 200 {latest_policy_version}
  L->>S: TCP + TLS (ALPN http/1.1) + GET /ws/agent Upgrade
  S-->>L: 101 Switching Protocols
  loop every 25 s
    L->>S: WS ping (10 B)
    S-->>L: WS pong
  end
  Note over S: The parent taps "Lock now"
  S-->>L: WS text frame {kind: lock, sig}
  L->>L: verify Ed25519 → IPC → tray LockWorkStation()
  L->>S: HTTP/2 POST /commands/{id}/ack
```

### 10.1 Urgent-command latency budget (requirement ≤ 5 s)

Nodal delay = processing + queuing + transmission + propagation `[1-47]`…`[1-49]`.

| Leg | LAN estimate | VPS estimate | Notes |
|-------|-------------|--------------|---------|
| Phone → server (POST, existing connection) | 5–30 ms (Wi-Fi) | 30–100 ms (4G) | |
| Server processing: auth, CSRF, DB write + audit, Ed25519 signing | 2–10 ms | 2–10 ms | Ed25519 signing ~ 50 µs |
| Server → agent over WS | ½ RTT ≈ 1–5 ms | 10–40 ms | No handshake, existing connection |
| Agent: signature verification, named-pipe IPC | < 2 ms | < 2 ms | |
| Tray: `LockWorkStation()` | 50–300 ms | 50–300 ms | Windows animation |
| **Typical total** | **≈ 0.1–0.4 s** | **≈ 0.2–0.5 s** | ≪ 5 s |
| Bad case: WS currently broken | ≤ 10 s (fast 10 s heartbeat) | | Reported honestly in the report; probability reduced by the 25 s ping + fast reconnect on network change |
| Bad case: half-open WS (NAT mapping dropped, Wi-Fi roam, PC resumed from sleep) | ≤ 45 s for the agent's ping to notice, plus 1–2 s reconnect; on reconnect the server sends the pending commands at once | | Does not meet 5 s in this case; `pushed: true` only means queued, the dashboard must rely on the status route |
| Unbind → `deprovision` reaches the PC (T-094) | ≈ 1 RTT + 2–10 ms server (WS up) | ≈ 50–150 ms | WS down: ≤ 10 s + RTT (fast beat); half-open WS, or the command expired while the PC was offline: ≤ 60 s after the PC is back, the first heartbeat mints a fresh one. Clean-up, not an urgent command, so the ≤ 60 s class applies |
| Clear history → `purge` reaches the PC (T-046) | ≈ 1 RTT + one short transaction (WS up); the events are deleted in batches after the push | ≈ 50–150 ms | WS down: ≤ 10 s + RTT (fast beat); PC offline: the first heartbeat after it is back; a lost `done`: a fresh `purge` at the next heartbeat after `not_after`. Clean-up, so the ≤ 60 s class applies |

**Worked example (for the oral defense):** a 400 B packet on 100 Mbps Wi-Fi: d_trans = 400 × 8 / 10⁸ = **32 µs**; over 10 m: d_prop = 10 / (2×10⁸) = **0.05 µs** → on a LAN, **software processing** accounts for almost all the delay, not the link.

### 10.2 Policy budget (≤ 60 s)

1. The parent saves (`PUT /api/v1/children/{cid}/policy`: 1 RTT on the dashboard's open connection; the server writes version + 1, signs it and audits it in one SQLite transaction, about 1 ms plus the commit). After the commit the server pushes WS `refresh_policy` (nudge, T-044) → the agent does `GET /policy` immediately → **usually < 1 s**. The nudge is a signed `refresh_policy` command, not stored in the database and merged to at most one per 15 s per child, so three saves within 15 s send two nudges; the third is delayed by at most 15 s, still ≪ 60 s. The rule routes of T-032 (`PUT|DELETE …/domains/{suffix}`, `…/apps/by-hash/{sha256}`, `…/apps/by-name/{exe}`, `PUT …/categories/{category}`, `PUT …/safesearch`, `POST …/preset`) take the same path: 1 RTT and one transaction (≈ 1.5 ms of CPU with a 250-row catalog, ≈ 30 ms at the caps, inside the SQLite write lock) that stores one whole new version.
2. Fallback when the WS is broken: the agent beats every **10 s** (`SyncClient`: fast beat while the command channel is down) → mean wait ≈ 5 s, worst case ≈ 10 s + 1.5 RTT + transmission time. With the WS up and a lost nudge the beat is 50–60 s (or the server's `next_heartbeat_sec`, 10–300 s), so mean wait ≈ 28 s and worst case ≈ 60 s + 1.5 RTT + transmission time. Transmission: a policy without lists (≈ 1 KB) fits the initial window (IW10, `[3-119]`…`[3-122]`) and adds well under 1 ms. Since T-032 a 6–11 child's policy carries the catalog: with 250 rows the envelope is ≈ 19 KB = 13 segments at MSS 1 460, more than IW10, so the download takes 2 RTT instead of 1 (the server restarts from IW10 after each idle gap between beats, `tcp_slow_start_after_idle`), ≈ 10.2 s worst case after the 10 s beat. At the server's caps (catalog 1 000 domains + 200 apps, own rules 500 + 200) the envelope is ≈ 0.16 MB ≈ 115 segments: 4 RTT of slow start plus 0.13 s at 10 Mb/s, 1.3 s at 1 Mb/s or 5 s at 256 kb/s. The agent gives a request 30 s in total, body included (`sync_api.py`), so below ≈ 40 kb/s such a policy never arrives (a follow-up for SV-Client). The `PolicyBody` limit of 20 000 domains (≈ 1.7 MB) can no longer be reached through the server.
3. If `GET /policy` fails (429, timeout, 5xx), the agent retries with its own backoff (1, 2, 4 … 50 s, jittered; it does **not** read `Retry-After`); on every heartbeat it compares `latest_policy_version` with the version it has applied (not with the previous heartbeat), so a failed download is retried until it succeeds. A correct agent rarely reaches the limits (heartbeat at most 1 per 10 s, policy only when the version changes). Until the SV-Client follow-up (T-014) makes the agent honour `Retry-After`, a `GET /policy` that keeps failing is retried with the agent's own backoff (about 1, 2, 4 s), so its 4th request within about 8 s gets a 429; the bucket then refills and the next attempt succeeds. Downloads are level-triggered: however many saves happen between two heartbeats, the agent downloads only the newest version, once.
4. The parent API allows 300 requests/min per client IP before the body is read, then 60/min per session (T-050). Behind one NAT (family, school, CGNAT) every device shares the per-IP bucket, and it is checked first, so heavy traffic from a neighbour can still delay a logged-in parent by `Retry-After` seconds. `PUT` is idempotent: a retry whose 200 was lost gets 200 `changed:false`, not an error. `POST /children`, `POST /enroll-codes` and `POST /devices/{did}/commands` are not (resending `add_minutes` adds the time twice): the dashboard must not retry them automatically. The T-032 rule routes carry no `base_version` and are idempotent too (the same `PUT` or `DELETE` twice → `changed:false`); `POST …/preset` keeps `base_version`, and a retry whose 200 was lost also gets `changed:false`. 422 `nt6_protected` and 409 `rule_limit_reached` must not be retried. `DELETE …/children/{cid}/data` (T-046) is idempotent in effect but sends a new `purge` to every PC each time: the dashboard must not retry it automatically.

### 10.3 Daily bandwidth budget (PC used 24 h, worst case)

| Item | Calculation | MB/day |
|---------|------|---------|
| Heartbeat (WS up, 50–60 s beat) | 1 440–1 570 × ~1.18 KB (≈ 0.29 KB of it is the never-indexed token, §2) | 1.7–1.85 |
| Agent WS ping/pong (25 s) | 3 456 × ~0.22 KB | 0.75 |
| Server ping (120 s) | 720 × ~0.2 KB | 0.15 |
| Events | ~300 events × ~290 B = 90 KB plain, ≈ 11 KB gzip, plus a receipt of ≈ 12 KB, if they go up in a few large batches. Today's agent flushes on every sync round that has events (≈ 150–300 requests a day × ≈ 1.2 KB of headers and framing + ≈ 330 B per event) | < 0.1 batched; 0.28–0.46 today |
| Policy (when changed) | per download, per device and profile: ≈ 1 KB without lists; ≈ 20 KB for a 6–11 child with a 250-row catalog (T-032); ≈ 0.16 MB at the server's caps; saves between two beats coalesce into one download; a renewal (~every 4 days) is a full download | < 0.05 (typical); ≈ 0.4 (20 separate edits, 250 rows) |
| `deprovision` (T-094, per removal) | 393 B JSON once (WS frame 477 B on Ethernet, 82 % payload), plus ≈ 0.35 KB ack; an agent without the kind refuses with `unknown_kind` and gets it once an hour: 24 × (393 B + ack) ≈ 18 KB/day; an agent that drops it without answering gets it on the ≈ 6 beats of its 5-minute life once an hour: 24 × 6 × 393 B ≈ 57 KB/day | < 0.06 |
| `purge` (T-046, per PC and clear) | 387 B JSON once (WS frame 471 B on Ethernet, 82 % payload), plus ≈ 0.35 KB ack; a refusal is retried once an hour: 24 × (471 B + ack) ≈ 20 KB/day; an agent that drops it without answering gets it on every heartbeat, ≈ 0.56 MB/day (WS up) to 3.3 MB/day (WS down) | < 0.03 (≈ 3.3 when dropped silently) |
| Token refresh | 96 × ~0.93 KB (on the existing HTTP/2 connection) | ≈ 0.09 |
| Upstream DNS | Same with or without OGK (the cache even reduces it) | — |
| **Total, WS up** | | **≈ 2.94 MB** with batched events (1 570 beats + pings + events + token refresh, the same figure as the 1-profile row below; < 3 MB, goal G6, with little margin: a day with a policy change or a removal adds up to ≈ 0.1 MB); **≈ 3.1–3.3 MB** with today's per-round flushes (above G6) |

**WS down.** The agent beats every 10 s, so 8 640 × 1.18 KB ≈ **10.2 MB/day** of heartbeats; with events, policy and token refresh (no WS ping/pong) the total is ≈ **10.4 MB/day**. The G6 total of 2.94 MB therefore holds only with the WS up; with the WS down for long it is exceeded by design, and the demo must say so. (The heartbeat limit, 12/min/device with burst 6, is not reached: 6 beats a minute.)

Large lists change the Policy row: about 15 downloads of a policy at the server's caps (≈ 0.16 MB each) in one day already push the WS-up total past G6, so few saves matter there. Caddy's `encode` does not help the agent, which sends `Accept-Encoding: identity`, so the whole body crosses the wire (T-020 measurement: a signature covers the whole body, so a delta is not possible without a protocol change).

To reduce further: a shorter access token (every authorized request carries it in full: its claims hold `iss` and `iat`, which the agent does not need, plus two 36-character UUIDs), the heartbeat sent as one WebSocket frame while the WS is up (no HTTP headers at all), the ping raised to 45 s if the router allows it, or the WS opened only while someone is using the PC.

**Several profiles on one PC (T-084).** A PC with one profile sends the heartbeat above unchanged. With several profiles the request adds `active_child_id` and `policy_versions` and the response adds `latest_policy_versions`; each extra profile costs 42 B in each direction. Measured on the example payloads of [02 §6.1](02_ARCHITECTURE.md) (compact JSON, 826 B of transport overhead per beat including the never-indexed token of §2, 1 570 beats and 1.09 MB of other traffic a day (including the 0.15 MB server ping), 24 h on Ethernet):

| Profiles on the PC | Request | Response | Per beat | MB/day |
|---|---|---|---|---|
| 1 | 239 B | 111 B | 1.18 KB | 2.94 |
| 2 | 399 B | 221 B | 1.45 KB | 3.36 (above G6) |
| 3 | 441 B | 263 B | 1.53 KB | 3.49 (above G6) |
| 4 | 483 B | 305 B | 1.61 KB | 3.62 (above G6) |
| 8 | 651 B | 473 B | 1.95 KB | 4.15 (above G6) |

These are normal-operation figures (1 570 beats a day; the 826 B covers HTTP/2 including the token, TLS, TCP, IP, Ethernet framing and the ACK). At the fastest allowed beat (50 s, 1 728 a day) 1 profile gives 3.12 MB/day and 2 profiles 3.59 MB/day. So G6 holds only for a PC with 1 profile in normal operation (2.94 MB, little margin), and only if events go up in batches; it does not hold at the fastest beat or with 2 profiles or more. With today's per-round event flushes add 0.23–0.41 MB/day to every row: 1 profile then gives ≈ 3.2–3.35 MB (above G6). Getting back under G6 needs the agent to batch its flushes (SV-Client follow-up, T-014) and at least one of: a shorter access token, the heartbeat over the WS while it is up, a 300 s server ping (`--ws-ping-interval 300`, about 0.06 MB/day instead of 0.15, a dead agent found within ≤ 320 s), the 45 s agent ping, or a heartbeat that sends `policy_versions` only when it changed (spec `docs/specs/T-084.md` D9).

### 10.4 Child PC resources

| Technique | Savings |
|---------|-----------|
| WMI events instead of scanning processes every second | Idle CPU ≈ 0 |
| SHA-256 cache keyed by `(path, size, mtime)` | No rehashing a 100 MB file every time a game starts |
| TTL DNS cache in DnsGuard | 60–80% fewer upstream queries |
| asyncio on one main thread + 1 WMI thread | Few threads, little RAM |
| SQLite WAL, batched writes every 5 s | Little disk I/O |
| 1 Hz time-counting tick using `monotonic()` | No CPU cost, immune to clock changes |

### 10.5 Parent login budget (T-050)

On an open HTTP/2 connection a login costs 1 RTT plus Argon2id (100–300 ms, at most 2 run in parallel) ≈ **0.15–0.4 s**. A cold start adds TCP + TLS + `GET /login` ≈ 3 RTT. Bytes on Ethernet: request ≈ 366 B (68 B JSON, the rest HPACK headers with the cookie and `X-CSRF-Token`, HTTP/2 frame headers, TLS record, TCP, IP), response ≈ 280 B (`{}` plus two `Set-Cookie`), ≈ 0.8 KB per login with the ACKs; a typical parent day (one handshake, login, about 20 API calls) ≈ 25–30 KB, negligible next to the agent's traffic (§10.3). Worst case: a flood of logins from many /64s fills the Argon2 queue; once 16 calls wait, login answers 503 `server_busy` with `Retry-After: 5` instead of queueing without bound (T-085 D6, §10.9). A 423 means waiting up to 900 s; a login 429 carries `Retry-After` ≤ 6 s.

**With TOTP (T-099).** A login becomes three exchanges on the same connection: `POST /auth/login` (1 RTT + Argon2id), a reload of `/login` for the code step's token (1 RTT) and `POST /auth/login/code` (1 RTT, no Argon2id). That adds **2 RTT**, about 2 ms on a LAN or 60 ms at a 30 ms RTT; typing the code takes far longer. The code step's body is 17 bytes (`{"code":"123456"}`), 30 bytes with a recovery code; its answer has three `Set-Cookie` headers, about 240 bytes before header compression. The largest answer is `POST /auth/totp/setup`: ≈ 6.1 KB of JSON between Uvicorn and Caddy, of which the QR code's SVG path is ≈ 5.9 KB (measured with a 14-character name). Caddy compresses it (`encode zstd gzip`) to ≈ 1.5 KB, so 2 segments to the browser. A 32-character name with accents gives ≈ 20 KB, ≈ 4.2 KB compressed, still within the ≈ 14 KB initial window and 1 RTT; this happens only when TOTP is turned on. Per login, TOTP adds ≈ 2.7 KB on Ethernet, mostly the reloaded page. Both `POST`s take a token from the same 10/min/IP bucket, so one public address gets about 5 two-step logins a minute. Between the server and the phone there is **no packet at all**: both compute the code from the shared secret and the current time, so the phone needs no network, only a clock within about 30 s. If the 200 of the code step is lost, a retry gets 401 `mfa_session_expired` and the parent logs in again with the next code. If the 200 of `POST /auth/totp/enable` or `/auth/totp/recovery-codes` is lost, the new recovery codes were never shown: do not resend; ask for new ones with the password and the next code.

### 10.6 Rule lists and the age preset (T-032)

Nine parent routes (`POST …/preset`; `PUT …/categories/{category}`; `PUT|DELETE …/domains/{suffix}`, `…/apps/by-hash/{sha256}`, `…/apps/by-name/{exe}`; `PUT …/safesearch`) each store a **whole new signed version**. Nothing new travels to the PC: the next heartbeat shows the higher `latest_policy_version` and the agent fetches it with `GET /policy` (§3.3). A child created at age 6–11 already gets the preset in v1, so the first download after pairing carries the catalog.

| Message (Ethernet, warm HTTP/2 connection, estimate) | Payload | On the wire | Efficiency |
|---|---|---|---|
| `PUT …/domains/kidsgame.example` `{"category":"games","verdict":"block"}` → `{"version":42,"changed":true}` | 38 + 29 B JSON | 211 B + 162 B + 2 ACKs ≈ **0.5 KB** | ≈ 13 % |
| `GET /policy` 200, 250-row catalog (envelope 18 770 B, measured) | 18.8 KB | 2 TLS records, 13 segments + 7 ACKs ≈ **20.2 KB** | ≈ 93 % |
| `GET /policy` 200 at the server's caps (≈ 0.16 MB, estimate) | 0.16 MB | ≈ 115 segments ≈ **0.17 MB** | ≈ 96 % |

- **Segments matter more than bytes:** IW10 = 14 600 B. 13 segments need a second flight (2 RTT); about 115 need 4 (10+20+40+80) `[3-119]`…`[3-122]`. Linux restarts the window from IW10 after each idle gap, and beats are 10–60 s apart: reuse saves the handshake `[3-104]`, not slow start.
- **Groups, not lists:** blocking "social" is one ≈ 20 B entry in `category_verdicts`; catalog rules only *label* domains (`verdict: limit` = follow the group).
- **Coalescing:** the ETag is the version, so ten saves between two beats cost one download of the newest version `[2-48]`.
- **No compression:** the agent sends `Accept-Encoding: identity` and refuses any `Content-Encoding` (decompression-bomb guard). gzip would bring 18.8 KB to ≈ 3–5 KB (inside IW10) (estimate); the signature covers JCS(body), not the transfer bytes. It needs a protocol change (SV-Client + SV-Server).
- **Why the caps:** the catalog is limited to 1 000 domains + 200 apps and a parent's own rules to 500 + 200, so a body stays near 0.16 MB, one account cannot fill the shared disk with versions, and the agent's 30 s budget (body included) is met above ≈ 40 kb/s. At 5 000 + 500 the body would be ≈ 0.4 MB = 5 RTT and the budget would need ≈ 130 kb/s.
- **Bytes/day:** a parent's 20 edits ≈ 10 KB. Per device: 20 separate downloads × 20 KB ≈ 0.4 MB (250 rows).
- **Server:** one edit ≈ 1.4 ms of CPU with 250 rows (copy, strict `PolicyBody`, JCS + Ed25519, audit diff), inside the SQLite write transaction; each version stores the whole body.

### 10.7 Parent report budget (T-041)

`GET /children/{cid}/report/today` and `/report/week` are two parent reads, usually sent together as two HTTP/2 streams on the dashboard's open connection `[2-49]`. Measured bodies (spec T-041): today ≈ 2.3 KB (10 apps, 10 sites, 3 requests, 1 PC; at most ≈ 5.7 KB with 20 requests and 3 PCs), week ≈ 0.35 KB; gzip gives ≈ 0.74 / 1.3 / 0.23 KB **if** Caddy `encode` is enabled (the repo has no Caddyfile yet). On Ethernet the today response is ≈ 2.5 KB in 2 TCP segments (payload efficiency ≈ 91 %); one page view (both reports, request headers and ACKs) ≈ 3.5 KB, so ≈ 80 KB a day for a typical parent. Every body fits the initial window (IW10) `[3-119]`…`[3-122]`, so a report costs 1 RTT plus ≈ 10 ms of server time (a few indexed reads of `daily_rollup`, through read-only WAL sessions that never wait for the write lock): ≈ 0.2 s on simulated mobile 4G and ≤ 0.45 s on 3G with an open connection; a cold start adds DNS + TCP + TLS (3 RTT) and can pass 1 s on a 300 ms 3G link (HTTP/3 saves one RTT, `[2-54]`…`[2-57]`).

`Cache-Control: no-store` keeps a child's activity out of a shared phone's cache, so there is no ETag/304 `[2-48]`: each view downloads the report again, and the dashboard should not auto-refresh faster than one rollup round.

The worker that fills `daily_rollup` sends nothing on the network while the database is a local SQLite file; with PostgreSQL on another host its reads become app ↔ database traffic (about 100 B per event row). It shares SQLite's single write lock with heartbeats and event uploads: a first version that read and grouped events inside its write transaction delayed a concurrent write by up to 1.7 s with 20 children after a restart (measured), so the rollup now reads through a read-only session, groups in a thread, pauses 20 ms between children, and only the final DELETE + INSERT holds the lock `[3-138]`. The thread does not cover the read itself: turning rows into Python objects runs on the event loop, and 270 k rows of one child read in one go stalled it 0.69 s (measured, review of PR #121), which every heartbeat and report waiting on that process would feel. The rows are now read in chunks of 1 000 with a yield after each, and the worst stall is ≈ 60 ms (measured, same data). After a restart the first round waits 45 s, so the 90-day catch-up does not meet the agents that come back from backoff at the same moment, and the rounds keep the 90-day window until one finishes with no failure. The report is updated about every 5 minutes: application time appears only after the agent flushes its `app_stop` rows, every 5 minutes (T-103), so it trails the child's PC by up to 5 minutes + the upload with the next heartbeat (≤ 60 s) + one rollup round (≤ 5 min).

### 10.8 Child request budget (T-048)

The tray's "more time" or "blocked by mistake" becomes one `POST /api/v1/requests` from the agent on its pooled HTTP/2 connection `[2-25]`, `[2-49]`. The JSON body is 148 B for `more_time` (151–383 B for `wrong_block`). The HEADERS frame is ≈ 320 B, because the h2 library sends `authorization` as never-indexed, so the device token goes literal every time. That makes ≈ 567 B per request on Ethernet (payload efficiency ≈ 26 %), plus a 20 B reply. The `eid` makes a resend safe: the first copy gets 201, a resend after a lost reply gets 200 with the current state, so the agent's retries (2–60 s backoff with jitter, honouring `Retry-After`) never create a second request `[3-86]`.

The parent's dashboard polls `GET /children/{cid}/requests` every 3 s while the page is visible: ≈ 290 B both ways per 304, ≈ 6 KB/min (§10.11). The route answers `no-store`, so a 304 happens because the dashboard script keeps the `ETag` and sends `If-None-Match` itself (T-104, §10.11) `[2-48]`; the usual answer is an empty list (12 B), so the tag saves little. A request is visible ≤ 3 s + 2 RTT after the click (≈ 3.2 s on 4G), within NT3's 5 s; a cold agent connection adds 2 RTT (TCP + TLS 1.3, `[3-104]`). Each poll takes one token of the parent's session bucket (60/min), so several open tabs could leave the decision POST with a 429: the dashboard polls only while the page is visible.

The answer goes back as a signed command on the agent's WebSocket, pushed right after the commit `[4-64]`…`[4-68]`: 474 B for `add_minutes`, 481 B for a system `request_decided`, 513 B with a parent's name, ≈ 597 B on Ethernet. Tap → tray takes ≈ 0.1–0.5 s. With the socket down, the command waits for the next heartbeat (≤ 10 s + 1.5 RTT); a half-open socket is noticed after ≤ 45 s (ping 25 s + timeout 20 s). Both miss 5 s but stay well inside the 5-minute life of `add_minutes` and the 12-hour life of `request_decided`. An approved report also publishes a new policy: the `refresh_policy` nudge delivers it in < 1 s, the heartbeat in ≤ 60 s + 1.5 RTT (§10.2).

An unanswered request ends after 30 minutes (a report after 24 hours) plus at most one 60 s sweep; an approval that never reached the PC is followed by one `not_delivered` about 8 minutes later (5-minute life + 2-minute grace + the sweep). A typical child (3 time requests and 2 reports a day) costs ≈ 12 KB/day, plus ≈ 20 KB for the policy download of each approved report: far below the daily budget of §10.3. The sweep is one write transaction of at most 500 + 500 rows and shares SQLite's write lock with heartbeats, like the rollup `[3-138]`.

### 10.9 Signup and password-reset mail (T-085)

T-085 adds the server's only outbound application flow: SMTP submission (RFC 6409) from Uvicorn to a mail server, a **push** protocol in which the OGK server is the *client* `[2-58]`…`[2-67]`. The demo uses `smtp.gmail.com:587` with STARTTLS, production uses the organization's relay, and the lab fallback is a sink on `127.0.0.1` in clear text. The parent never waits for it: `POST /auth/register` and `POST /auth/password-reset/request` answer **202** after one RTT whatever the email (≈ 0.37 KB request, 0.2 KB response on a warm HTTP/2 connection). A background job writes the link row and posts the mail to an outbox: one task per mail, at most 2 SMTP sessions at once, so no job waits for SMTP and the arrival time of a mail does not reveal which email has an account.

**One mail = one session** (no reuse, no pipelining; estimate, Ethernet, TCP timestamps):

| Step | RTT | Bytes |
|---|---|---|
| TCP handshake `[3-104]` + `220` greeting (sent once the server has accepted, half an RTT after our ACK) | 2 | ≈ 0.35 KB |
| `EHLO`, `STARTTLS` in clear text | 2 | ≈ 0.5 KB |
| TLS 1.3 handshake `[2-56]` (certificate chain ≈ 3 KB) | 1 | ≈ 4.3 KB |
| `EHLO`, `AUTH PLAIN` (initial response), `MAIL FROM`, `RCPT TO`, `DATA`, message (measured: 0.69–0.71 KB EN / 0.95–0.97 KB VI), `QUIT` | 7 | ≈ 2.6 KB |
| ACKs, teardown `[3-106]` | — | ≈ 0.9 KB |
| **Total** | **≈ 12** | **≈ 9 KB** |

Payload efficiency ≈ 7 %: the link itself is under 1 % and the TLS handshake is half of the bytes. At RTT 40 ms a session takes ≈ 0.5 s of network plus the server's processing, ≈ 1–1.5 s in total. Implicit TLS on port 465 saves the two clear-text round trips; reusing one session for a burst would save ≈ 8 RTT (TCP + greeting 2, `EHLO`, `STARTTLS`, TLS, `EHLO`, `AUTH`, `QUIT`) and 5.5 KB per mail, the same idea as persistent HTTP `[2-25]`. At the quotas (50 signup + 100 reset + at most 100 "password changed" mails after a reset a day) the server sends ≈ **2.3 MB/day**, about two agents' heartbeat days (§10.3). A password change while logged in (T-114) adds one ≈ 9 KB mail each, outside these quotas (10 an hour per account) and never through Gmail.

**Timeouts and retries.** Every socket operation (the connect to each resolved address, each wait for a reply) has a 10 s timeout `[3-86]`; the DNS lookup of the SMTP host has none of its own and uses the system resolver's (glibc: 5 s per try, 2 tries per name server). A temporary failure (4xx reply, disconnect, timeout, a TLS connection closed mid-handshake) is retried after about 1, 5 and 25 s with ±20 % jitter (§7.4), never once the link has expired, also checked after waiting for a free session. A permanent failure (5xx, a TLS error such as a bad certificate) is not retried. `AUTH` uses one mechanism (PLAIN). A login refused with a 5xx (535) pauses all sending for 15 minutes with one ERROR log; a `454` is temporary (RFC 4954 §6) and follows the normal retries. A revoked App Password therefore costs Google at most two failed logins per 15 minutes (both sessions can be in `AUTH` before the pause is set), not one per mail. `QUIT` is best effort and follows an accepted mail only (a failed session is just closed): a lost `221` neither resends an accepted mail nor hides the real error. Delivery is **at least once**: a `250` lost after the final dot (a disconnect, or a reply later than 10 s where RFC 5321 §4.5.3.2.6 allows 10 minutes) looks like a temporary failure, so the same message (same `Message-ID` and link) can arrive up to four times; the link is single-use, so that is harmless. There is no hard bound per mail: a server that never answers costs 4 connect timeouts per resolved address plus ≈ 31 s of waits (≈ 71 s for one address), but one that answers each of the ≈ 12 steps just under 10 s could hold a session for about 2 minutes, plus DNS. What matters holds anyway: no attempt starts after the link has expired. A mail can still arrive after the expiry when its last attempt started just before it, or when the provider delays it. The recipient's provider then adds seconds to minutes (greylisting, the phone app's fetch interval) `[1-47]`…`[1-49]`. A lost mail is not resent; the parent asks again once the link has expired.

**`503 server_busy`.** Login and both confirms hash a password with Argon2id, 2 at a time. When 16 calls are already waiting (≈ 1.2 s of queue), these routes answer **503** `server_busy` with `Retry-After: 5` before hashing; every hash call checks again just before it queues, so a burst that passed the route's check together still cannot queue more than 16. A 429 means "you sent too much"; a 503 means "the server is overloaded right now" `[2-26]`…`[2-30]`. The page waits 5 s plus jitter and never retries on its own.

**Third party (demo only).** Gmail sees the recipient's address, the link and the language of the mail; no child data and no parent IP. The server's own IP and its EHLO name (the host of `OGK_PUBLIC_ORIGIN`, never the machine's name) appear in the `Received` header. A capture shows only `220`, `EHLO` and `STARTTLS` in clear text, then TLS records.

### 10.10 Adding a child to a paired PC (T-110)

The agent sends one `POST /devices/{did}/profiles` on its open HTTP/2 connection `[2-25]`, `[2-49]`. The body is 19 B and the answer 51 B. On Ethernet the request is ≈ 662 B (≈ 3 % payload) and the answer ≈ 169 B, ≈ 1 KB with ACKs (TLS records measured, lower layers calculated). `httpx` writes the request as 3 TLS records in 3 segments; they leave together, so it still costs 1 RTT. A cold connection adds 2 RTT (TCP + TLS 1.3, `[3-104]`).

**Lost answer.** The code works like a sequence number in rdt 3.0 `[3-67]`: a retry with the same code gets 200 and writes nothing, even after the code has expired.

**Delivery.** After the commit the server adds the child to the PC's open WebSocket, so that child's policy changes normally arrive in < 1 s. With the socket down they wait for the next beat (≤ 10 s + 1.5 RTT); if a nudge is lost, ≈ 60 s + 1.5 RTT. This needs an agent that supports several profiles (T-084).

**Daily cost.** The bind happens once. The second child adds 160 B to each heartbeat request and 110 B to each response (≈ 0.42 MB/day); the third adds 42 B each way (≈ 0.13 MB/day), see §10.3.

### 10.11 Dashboard page budget (T-104)

A dashboard page is HTML rendered on the server and loaded with a `GET` on one HTTP/2 connection `[2-49]`. Body sizes measured on the real app with sample data (10 apps × 7 days, 1 request), gzip level 6:

| Page | Raw | gzip |
|---|---|---|
| Today (90 days to choose from) | ≈ 37 KB | ≈ 4 KB |
| Week | ≈ 10 KB | ≈ 2.1 KB |
| Quota & Schedule (7×48 grid) | ≈ 159 KB | ≈ 7.8 KB |
| Rules | ≈ 15 KB | ≈ 2.7 KB |
| Requests panel (empty / 1 request) | ≈ 0.9 / 1.7 KB | ≈ 0.5 / 0.8 KB |

- **Compression decides the latency of the Schedule page:** raw it is ≈ 110 TCP segments, about 4 RTT of slow start; gzipped it is 6 segments, inside IW10, 1 RTT `[3-119]`…`[3-122]`. The app does not compress, so Caddy needs `encode` (the repo has no Caddyfile yet).
- **Saving a schedule** sends 211 B of JSON and gets 28 B back, without a page reload: ≈ 600 B on Ethernet including ACKs (computed per layer from measured HPACK headers).
- **One poll answered 304** is ≈ 290 B on Ethernet both ways: the HPACK headers are only 18 B and 30 B, since most fields are already in the dynamic table. An open page costs at most 1,200 polls/hour ≈ 350 KB/hour; a hidden tab sends nothing.
- **A request shows** at worst ≈ 3 s + 3 RTT after the server stored it (poll + panel), ≈ 3.3 s at 100 ms RTT (estimate), inside NT3's 5 s. The script sends `If-None-Match` only when the list on screen is the one its `ETag` describes; otherwise the 304s after a failed panel load would hide the request `[2-48]`. In that case the next poll loads it again, one round later (≈ 6 s, measured in Firefox).
- **Timeouts:** 5 s for reads, 10 s for writes. Without one, a connection that dies when a phone moves from Wi-Fi to 4G stops the polling for good `[3-86]`. Saving and deciding are idempotent and can be repeated; "+15 minutes" is not, so when that POST times out the page says "not known" instead of "try again".
- **Commands:** after the 202 the page reads the status every 2 s, at most 5 times (≈ 195 B each). "The PC has received the command" shows after ≈ 2 s + 2 RTT with the WebSocket up, although the PC acts after ≈ 0.1–0.5 s.
- **The child picker's badges (T-127)** come from `GET /children/{cid}/picker` every 30 s while the page is visible, and once after each change of the open child's list (a decision or a new request): 1.3 KB raw, ≈ 0.43 KB gzip (measured, 2 children). That is 2 of the bucket's 60 tokens a minute. A request of another child normally shows after at most 30 s + 1.5 RTT; one timed-out round makes it ≈ 65 s, and an open menu waits for the next round. Polling every 3 s as for the open child would cost 20 tokens for something the parent is not looking at.
- **Session bucket (60/min):** one visible Today window uses 22 (20 polls + 2 for the picker), two use 44; three need 66 and get 429s. The child's other pages use 2. One command costs 2–6, one decision 3 (POST + panel + picker).

### 10.12 The server's notices for the child (T-108)

The agent (its part: #143) sends `GET /notices` on its open HTTP/2 connection `[2-25]`, `[2-49]`. Measured response bodies: 14 B with nothing to report, 89–95 B with one notice, 252 B with one of each kind, at most 4 113 B with 50. On Ethernet, with one notice, the request is ≈ 416 B and the answer ≈ 228 B (TLS records measured, lower layers calculated). Even the maximum fits the initial window of 10 segments (≈ 14 KB, `[3-119]`…`[3-122]`), so the answer costs 1 RTT; a cold connection adds 2 RTT (TCP + TLS 1.3, `[3-104]`).

**Frequency.** The agent asks once after it starts, then only when the child opens the tab and its copy is over 5 minutes old. There is no polling: 10 calls a day cost ≈ 8 KB, under 0.5 % of the heartbeat traffic (≈ 1.7 MB).

**Reliability.** The GET writes nothing, so a retry after a lost answer is safe. Over the limit, 429 carries `Retry-After` in seconds. There is no `ETag`: the agent asks rarely and the answer is usually small, so a 304 would save little (at most ≈ 4 KB a call).

### 10.13 Deleting an account and downloading a child's data (T-125)

**The download** (`GET /children/{cid}/export`) is the largest response of the API. An event takes about 150–160 B of JSON before compression (159 B measured with microseconds in `ts`), so 200 000 events are about 30 MB. In a test with 200 000 events, the Python memory used to produce the file stays below 8 MB (socket buffers not included).

- **The length is not known in advance.** The server sends while it still reads the database, so there is no `Content-Length`: HTTP/1.1 between Uvicorn and Caddy uses `Transfer-Encoding: chunked`; HTTP/2 between Caddy and the browser uses DATA frames, the last one with `END_STREAM` `[2-49]`. If the browser uses HTTP/3 (§3.5), there are DATA frames too, but the end is the closing of the QUIC stream. So the browser cannot show a percentage.
- **Knowing that a file is whole.** The last key is `"complete": true`. If the connection breaks midway, the JSON is not closed and cannot be parsed, so a partial file never passes as a whole one. A download cannot be resumed (`Range`); it starts again.
- **A slow client.** Flow control works over two hops: when the browser's receive window is full (TCP, and HTTP/2 per stream and per connection), Caddy stops reading, the TCP window on the loopback fills too, and the server stops reading the next page `[3-93]`…`[3-98]`. This happens only once the socket buffers are full: measured directly against Uvicorn, the server stops after about 2–3 MB, so a smaller file is read in full at once. Each page of 1 000 rows is its own short read transaction, so a slow download holds no SQLite snapshot and does not block heartbeats or uploads. A client that takes no data for 120 s is cut off, which gives the slot back.
- **Time.** 200 000 events (≈ 32 MB) uncompressed over a 10 Mbps link take ≈ 27 s (calculated); bandwidth decides then. The team's Caddyfile has `encode zstd gzip` on: the JSON repeats its keys, so gzip leaves about 1/11 (measured on synthetic data), ≈ 2.3 s on the same link (calculated). The server is then the slow part: it produces ≈ 4.6 MB/s (measured on loopback, on a busy machine), so ≈ 7 s for 32 MB. In both cases the RTT hardly matters.
- **Limits:** 5 an hour and 1 at a time per account; a second one at the same time gets 429 with `Retry-After: 60`.

**Deleting the account** (`POST /auth/delete-account`) sends a body of about 40–60 B (43 B measured, 59 B with a TOTP code) and gets a 202 without a body: 1 RTT plus the Argon2id password check. The server answers as soon as the account is closed and erases the data afterwards, so the wait does not depend on the number of events. 202 means "accepted, not finished" `[2-26]`…`[2-30]`. Each (child, PC) pair gets one signed `deprovision`: over the WebSocket if the PC is connected, otherwise at its next heartbeat, for up to 30 days. If the 202 is lost and the request is sent again, the answer is 401, because the session is gone: after a timed-out attempt a page should read a 401 as "the account may already be deleted".

## 11. Wireshark labs

> Only perform these on the team's own machines in the lab. Do not capture packets on other people's networks.

| Lab | Capture on | Filter | Questions to answer |
|-----|-----------|--------|----------------------|
| L1 DNS loopback | Npcap Loopback Adapter | `udp.port == 53 && ip.addr == 127.0.0.1` | Point out the ID, RD/RA flags, the `c0 0c` compression pointer, the TTL 60 of the block reply |
| L2 DNS upstream | Wi-Fi/Ethernet | `dns && !(ip.addr == 127.0.0.1)` | Is the source port random? Can you see the child's queries leaving in clear text (→ the reason for DoT) |
| L3 SafeSearch | Loopback | `dns.qry.name contains "google"` | Do you see the CNAME `forcesafesearch.google.com`? |
| L4 TCP + TLS | Ethernet | `tcp.port == 443 && ip.addr == 192.168.1.10` | Measure the SYN/SYN-ACK RTT; find the ClientHello: SNI, ALPN, key_share |
| L5 TLS decryption (lab only) | Ethernet | same as L4 | Set `SSLKEYLOGFILE` for the dev build of the agent → Wireshark *(Preferences → TLS → (Pre)-Master-Secret log)* → see HTTP/2 HEADERS/DATA, HPACK |
| L6 WebSocket | Ethernet | `websocket` (after decryption) | Find the `101` frame, ping opcode 0x9/pong 0xA, the MASK bit. Send a lock from the dashboard: find the text frame (opcode 0x1, server → agent, unmasked, about 0.45 KB) and measure the time from the POST to the frame (T-044). Revoke the device with the CLI or reconnect to see the close frame carrying `4403` / `4000` |
| L7 Keep-alive vs not | Ethernet | `tcp.flags.syn == 1` | Run 10 minutes in both modes, compare the number of SYNs and total bytes (Statistics → Conversations) |
| L8 ARP | Ethernet | `arp` | Clear the ARP cache (`arp -d *`), observe the broadcast request/reply |
| L9 DoH blocked | Ethernet | `tls.handshake.extensions_server_name contains "dns"` | Does any ClientHello to `cloudflare-dns.com` get through? |
| L10 Offline/online (T-040) | Server loopback (Caddy → Uvicorn, plain HTTP/1.1, no decryption) | `tcp.port == 8000 && (http.request.uri contains "events:batch" \|\| http.response_for.uri contains "events:batch")` | Unplug the network for 5 minutes, plug back in: how many `POST /api/v1/events:batch` follow, with which `Content-Length` and `Content-Encoding`, how big is each receipt, any `duplicate` or 429 (`Retry-After`, and the real gap before the next try)? On the agent's NIC (`tcp.port == 443`) only sizes and timing are visible: the HTTP/2 frames are encrypted, and `frame contains` cannot see a Huffman-coded `:path` |
| L11 Heartbeat + 304 (lab only) | Ethernet | `tcp.port == 443 && http2.type in {0, 1}` | HPACK size of the 2nd heartbeat; does the 304 have a DATA frame; is the ETag still `"v1"` after Caddy compression; which request gets 429 and what is `retry-after` |
| L12 Save → delivery (T-020, lab only) | Server loopback (Caddy → Uvicorn, plain HTTP/1.1, no decryption) | `tcp.port == 8000 && http && (http.request.uri contains "/api/v1/" \|\| http.response)` | Publish with `OGK_ENV=dev uv run python tools/dev_enroll_code.py --publish --quota 3 3` and note the time T0. (1) Find the first heartbeat response with the new `latest_policy_version` and the `GET /policy` 200 that follows it: how long after T0 (before T-044 the WS is down, so expect ≈ 5 s on average and ≤ 10 s + 1.5 RTT, not 28 s or 60 s), and how much of the delay is waiting for the heartbeat, RTT and transmission time (`Content-Length` / link rate)? Why can the server not push it at T0 (NAT, no nudge before T-044)? (2) Compare `If-None-Match` with `ETag` and this 200 with an earlier 304: the parent changed about 10 bytes, how many bytes and TCP segments crossed the wire, does the body fit in IW10, why no delta (the signature covers the whole body)? (3) Publish 3 3, 4 4 and 5 5 within 10 s, then 5 5 again: how many `GET /policy` does the agent send and which version arrives, what does the 4th run print, is there a SYN between publish and delivery, why is there no 429? |
| L13 Parent login (T-050, lab only) | Ethernet/Wi-Fi of the parent's browser; Caddy `tls internal` on `ogk.test` (`/etc/hosts`), `OGK_PUBLIC_ORIGIN=https://ogk.test`, demo account from `tools/dev_enroll_code.py`; start the browser with `SSLKEYLOGFILE` and load the key log in Wireshark | `tcp.port == 443 && (tls.handshake.type in {1, 2} \|\| http2.headers.path contains "/auth/" \|\| http2.headers.set_cookie)` | (1) Frame sizes of the login POST's HEADERS and DATA and of the 200 response: which header fields are HPACK literals and which are indexed, how big is the next `GET /auth/session` HEADERS, what is the payload efficiency (compare with §10.5)? (2) Time from the POST's DATA frame to the response HEADERS (≈ Argon2) against the SYN→SYN-ACK RTT; send 5 wrong passwords: which attempt gets 423 and what is `retry-after`; is an unknown email answered faster (it must not be)? (3) Send 11 logins within 60 s from two browsers on the same host: what `retry-after` does the 429 carry? While logged in, send more than 300 requests/min with `curl` and no cookie from the same host: does the logged-in browser get 429 too? Explain with NAT (§10.2 item 4). |
| L14 Rule edit → coalesced download (T-032, lab only) | Server loopback (Caddy → Uvicorn, plain HTTP/1.1) and the server's Ethernet; start the server with `OGK_CATEGORIES_FILE` pointing at a 250-row CSV of `*.test` / `*.example` names only (the 3-row file fits IW10 and hides the effect) | loopback: `tcp.port == 8000 && (http.request.uri matches "/api/v1/(heartbeat\|policy\|children/)" \|\| http.response)`; Ethernet: `ip.addr == <agent> && tcp.srcport == 443 && tcp.len > 0` | Note T0 and run `OGK_ENV=dev uv run python tools/dev_enroll_code.py --preset 6-11`. (1) Find the heartbeat with the new `latest_policy_version` and the `GET /policy` 200 after it: `Content-Length` (estimate 18.8 KB), server segments in the burst (estimate 13), flights in Statistics → TCP Stream Graphs → Stevens (estimate 2)? What does `sysctl net.ipv4.tcp_slow_start_after_idle` say; set it to 0 and repeat: what changes? (2) Within 10 s run `--domain kidsgame.test games block`, `--domain chat.test social block`, `--domain kidsgame.test games allow`, then the last command again: how many versions exist, how many `GET /policy` did the agent send with which `If-None-Match` and `ETag`, why does the 4th command create no version and no download, is there a SYN between edit and delivery? (3) Compare a child created at 8 (preset in v1) with one created at 16: `Content-Length` and segments; confirm `accept-encoding: identity` and no `content-encoding`; save the body and run `gzip -c \| wc -c`: would it fit IW10? Then add `tc qdisc add dev eth0 root tbf rate 256kbit burst 32kbit latency 400ms` and time the download at the caps. |
| L15 Parent report (T-041, lab only) | Server loopback (Caddy → Uvicorn, plain HTTP/1.1) and, for the bytes, the parent's Wi-Fi with the browser started with `SSLKEYLOGFILE` | Loopback: `tcp.port == 8000 && http && (http.request.uri contains "/report/" \|\| http.request.uri contains "/heartbeat" \|\| http.response)`; browser: `tcp.port == 443 && (http2.headers.path contains "/report/" \|\| http2.type == 0)` | (1) Length of the DATA frame of `/report/today` against `Content-Length` on the loopback (≈ 2.3 KB): how many TLS records and TCP segments carry it, what is the payload efficiency (compare with §10.7), is there a `content-encoding` header (is Caddy `encode` on) and how big is the body then, does the response fit in IW10 or is there a one-RTT pause inside it? (2) Are today and week on the same `tcp.stream` with different HTTP/2 stream ids? Split the time from the request HEADERS to the response HEADERS into network (SYN→SYN-ACK RTT) and server (`http.time` on the loopback); check `cache-control: no-store` and no `etag`, then press Back or reload: does the browser send the request again? (3) Seed about 20 children with 90 days of events (`*.example` subjects) and restart the server; the first round starts ≈ 45 s later. From 45 s to 50 s send `POST /heartbeat` from a dev agent while you reload the report: which one slows down and by how much, and is it more than one chunk (≈ 60 ms)? Explain with `BEGIN IMMEDIATE` against WAL reads, then repeat with `OGK_ROLLUP_SEC=0`. |
| L16 Unbind → `deprovision` → revoke (T-094, lab only) | The agent's NIC with the dev agent's `SSLKEYLOGFILE` loaded (as L5), or the server loopback for plain HTTP (as L10/L12) | `websocket \|\| (tcp.port == 443 && http2.type in {0, 1})` | (1) Time from the `DELETE`'s HEADERS to the WS text frame: how much is RTT and how much is server time? Frame length (≈ 397 B with the WS header) and payload efficiency (compare with §10.3)? (2) Block the WS port and unbind again: which heartbeat response carries the command, after how many seconds, and is `cmd_id` the same in every response until `not_after`, then a new one? (3) After the last ack, how long until the `4403` close frame and the FINs, and what does the agent do next? |
| L17 Child request round trip (T-048, lab only) | Server loopback (Caddy → Uvicorn, plain HTTP/1.1, no decryption) | `tcp.port == 8000 && (http.request.uri contains "/requests" \|\| http.request.uri contains "/ack" \|\| http.request.uri contains "/heartbeat" \|\| websocket)` | (1) Click "more time", then send the same body again with `curl`: compare the 201 and the 200 and their bodies. How long from the POST to the first poll 200 that lists the request? Does the browser ever send `If-None-Match`? (2) Approve: measure the time from the decision POST to the WebSocket frame; check the frame length against 474 B and the FIN, opcode and MASK bits; find the ack POST. (3) Block the agent's WebSocket (firewall the port) and approve: in which heartbeat's `pending_commands` does the command arrive, after how long, and is ≤ 5 s met? Explain with NAT and the 10 s beat. |
| L18 Signup mail over SMTP (T-085, lab only) | Server loopback `lo` with Mailpit on `127.0.0.1:1025`, `OGK_SMTP_SECURITY=none`, `OGK_SMTP_HOST=127.0.0.1`, `OGK_SMTP_PORT=1025` (Decode As → SMTP); then the server's NIC with Gmail on 587 and 465 | Capture `tcp port 1025 or tcp port 8000` / `tcp port 587 or tcp port 465 or port 53`; display `smtp \|\| imf \|\| http \|\| tls.handshake.type in {1, 2} \|\| dns.qry.name == "smtp.gmail.com"` | (1) List each command/reply pair from SYN to `221`: how many RTTs, and why no pipelined commands although the server offers PIPELINING? (2) Follow the TCP stream: why does the EN link show `#t=3D…` and the VI body look unreadable; with the `http` filter on port 8000 (Caddy → Uvicorn), check that `GET /complete-signup` carries no token. (3) Send 3 mails on 587, then on 465: count SYNs, clear-text bytes and total bytes (Statistics → Conversations); which EHLO name was sent? **Do not decrypt the Gmail session:** it carries the App Password in `AUTH PLAIN`. The server never writes its SMTP keys to `SSLKEYLOGFILE` (exported for L5 and L15), so its TLS stays encrypted even when started from such a shell. |
| L19 Add a child to a paired PC (T-110, lab only) | Server loopback (Caddy → Uvicorn, plain HTTP/1.1); a test device driven by `curl`, not a live agent | `tcp.port == 8000 && (http.request.uri contains "/profiles" \|\| http.response_for.uri contains "/profiles" \|\| http.request.uri contains "/policy" \|\| websocket)` | (1) Send the same code twice: compare 201 and 200; which field acts as the sequence number? (2) With the WebSocket open, bind, then save a rule for the new child: time from the `PUT` to the frame, and its length (≈ 396 B)? Repeat with the socket closed. (3) Send 6 wrong codes: which one gets 429, what is `Retry-After`, and why is the limit per device? |
| L20 Idle dashboard (T-104, lab only) | Ethernet/Wi-Fi of the parent, browser started with `SSLKEYLOGFILE` | `tcp.port == 443 && (http2.type in {0 1} \|\| tcp.flags.syn == 1)` | Keep Today open for 2 minutes, send one child request, then hide the tab for 30 s. (1) Compare the first poll with the third: how long is the HEADERS block (expect ≈ 18 B), does the 304 have a DATA frame? (2) How many SYNs appear during the polls; what would a new connection per poll add (`[3-104]`, `[2-56]`)? (3) How long from the poll that returns 200 to the `requests-panel` answer, and is anything sent while the tab is hidden? |
| L21 Content negotiation & partial HTML swap (T-058, lab only) | Server loopback (`127.0.0.1:8000`, started with `OGK_ENV=dev`, plain HTTP/1.1, no decryption) | `tcp.port == 8000 && http && (http.request.uri contains "/web/" \|\| http.response)` | (1) Send `GET /web/demo/schedule` with `Accept-Language: en-US,en;q=0.9,vi;q=0.8`, then `vi,en;q=0.5`, then `fr-FR,fr;q=0.9`: verify `Content-Language` (`en`/`vi`/`vi`) and `Vary: Accept-Language, Cookie`. (2) Extract the CSRF cookie and `csrf_token` from `GET`, send `POST /web/prefs/locale` with `X-CSRF-Token` setting `locale=en`: find `Set-Cookie: ogk_lang=en; HttpOnly; SameSite=Lax`, then send `GET` with `Accept-Language: vi` plus that cookie (cookie wins) and test `?lang=vi` (one-request override). (3) Compare `Content-Length` on the demo pages (`?lang=vi`): `GET /web/demo/rules` (18 449 B, full `<!DOCTYPE html>`) against `POST /web/demo/rules` with `X-CSRF-Token` (16 507 B, HTML fragment — saves ≈ 10.5%; EN is 17 670 B / 15 793 B; the server ignores `HX-Request`); omit `X-CSRF-Token` to confirm 403. Contrast with how the real dashboard saves via JSON API (§3.4b, §10.10). Exact `curl` commands: `docs/specs/T-058.md`; automated check: `pytest apps/server/tests/web/test_network_lab_t058.py`. |
| L22 Two-step login (T-099, lab only) | Server loopback (Caddy → Uvicorn, plain HTTP/1.1), a demo account with TOTP on; for (3) the server's LAN card, with the phone on the same network. Until the login page has the code step, send the requests with `curl` | `tcp.port == 8000 && (http.request.uri contains "/auth/" \|\| http.request.uri contains "/login" \|\| http.response_for.uri contains "/auth/" \|\| http.response_for.uri contains "/login")`; for (3): `eth.addr == <phone MAC>` | (1) Log in once: find the two `POST`s and the reload of `/login` between them. Which cookie does each response set or clear, and with which `Max-Age`? Compare `http.time` of the two `POST`s: why is the code step much faster? (2) Repeat the successful code request unchanged, old cookies included: which error? Do the password step again and send the same code within 30 s: which error now, and why is it different? Put the value of `__Host-ogk_mfa` into `__Host-ogk_sid` and call `GET /api/v1/auth/session`: what comes back? (3) Log in with the phone on Wi-Fi: does it send any packet to the server's IP address? Repeat in airplane mode: is the code still right? Explain with RFC 6238. |

Procedure, traffic script and capture checker for labs L1–L3, L8 and L9: `docs/guides/WIRESHARK_LABS.md`.

Code that enables the keylog **only when** the environment variable `OGK_DEV=1` is set (and is stripped from release builds):

```python
ctx = ssl.create_default_context(cafile=OGK_CA_PATH)
if settings.dev and (path := os.getenv("SSLKEYLOGFILE")):
    ctx.keylog_filename = path
```

## 12. Summary table

| Feature | Main layer | Protocol / mechanism | Slide references |
|-----------|-----------|--------------------|------------------|
| F1 Time counting, schedule | Application (host) | Monotonic clock, server time via heartbeat | `[1-47]` (delay), `[3-86]` (timeout) |
| F2.1–2 App blocking | Host (no network) | WMI, SHA-256 | — |
| F2.3 Web filtering | 7 + 4 + 3 | DNS forwarder, UDP/TCP 53, firewall | `[2-68]`…`[2-83]`, `[3-21]`, `[3-27]`…`[3-37]` |
| F2.5 SafeSearch | 7 | Synthesized CNAME | `[2-79]` (RR types) |
| F2.6 Anti-DoH | 7 + 3 | Canary, policy, firewall | `[2-16]`, `[4-88]` |
| F3 Events | 7 + 4 | HTTP/2 POST gzip batch, idempotency | `[2-49]`, `[3-119]` (IW) |
| F4 Heartbeat | 7 + 4 | Persistent HTTP, ETag/304 | `[2-25]`, `[2-48]` |
| F4 Urgent commands | 7 + 4 + 3 | WebSocket, ping, NAT traversal | `[4-64]`…`[4-68]`, `[3-104]` |
| F4 Pairing | 7 | REST + token, status codes 404/409/410/429 | `[2-26]`…`[2-30]`, `[2-32]` |
| F1.1–F1.2 Rule editing | 7 | `PUT` + optimistic concurrency (`base_version`, 409), new signed version, delivered by heartbeat + ETag | `[2-26]`…`[2-30]`, `[2-48]`, `[1-47]`…`[1-49]` |
| F2.1, F2.3–F2.5 Rule lists, preset | 7 + 4 | single-rule `PUT`/`DELETE` without `base_version` (idempotent), preset `POST` with `base_version`; a whole new signed version per change, delivered by heartbeat + ETag; large body → slow start | `[2-26]`…`[2-30]`, `[2-48]`, `[3-119]`…`[3-122]`, `[1-47]`…`[1-49]` |
| F5 Transport channel | 5/6 (TLS) | TLS 1.3, ALPN, SNI, pinning | `[2-16]`, `[2-56]`, `[1-60]`…`[1-64]` |
| F5 Session | 7 | Cookie HttpOnly/Secure/SameSite | `[2-32]`…`[2-41]` |
| F3.2 Parent report | 7 + 4 | Two HTTP/2 GETs, JSON, `no-store`, IW10; server-side rollup (no network traffic) | `[2-25]`, `[2-42]`…`[2-52]`, `[3-119]`…`[3-122]`, `[1-47]`…`[1-49]` |
| NT3 Child requests | 7 + 4 | `POST` idempotent by `eid` (201/200), polling with ETag, signed WS push with heartbeat fallback, expiry sweep | `[2-25]`, `[2-48]`, `[2-49]`, `[3-86]`, `[3-104]`, `[4-64]`…`[4-68]` |
| F5 Signup / password reset mail | 7 + 4 | SMTP submission + STARTTLS (push, server is the client), one session per mail, retries with jitter; 202 before any mail; 503 `server_busy` | `[2-58]`…`[2-67]`, `[2-56]`, `[2-26]`…`[2-30]`, `[3-86]`, `[3-104]`, `[3-106]` |
| F3.4 Account deletion / child data download | 7 + 4 | `POST` answers 202 and erases afterwards; a large JSON file streamed without `Content-Length` (chunked, DATA frames), flow control with a slow client | `[2-26]`…`[2-30]`, `[2-49]`, `[3-93]`…`[3-98]` |
| Lab network | 3 + 2 | DHCP, ARP, subnet, IPv6 | `[4-44]`…`[4-57]`, `[4-70]`, `[6-44]`…`[6-47]` |
| Wi-Fi | 2 + 1 | CSMA/CA, association | `[7-59]`…`[7-74]`, `[7-100]` |
| Management | 7 | heartbeat/metrics ~ SNMP | `[5-107]`…`[5-109]` |
