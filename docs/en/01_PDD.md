<!-- source: docs/01_PDD.md sha256: ad00654ffd9226b1d641745e6d67402b22e9bb7762749c57aae1e5278619fa3b — update this file whenever the source changes -->
# 01 — Product Design Document (PDD)

**Product:** OGK (Oversight-Guided Kids) — an application that helps manage children's computer use
**Document version:** 1.0 · **Status:** Approved for build · **Team:** 3 students · **Duration:** 7 weeks
**Platform:** Windows 10/11 x64 agent · Linux/Windows server (LAN or lab VPS) · Web dashboard (mobile-first)

> The PDD answers **"what are we building and why"**. **"How we build it"** lives in [`02_ARCHITECTURE.md`](02_ARCHITECTURE.md). Any scope change must update this document before coding (the coding agent is configured to check this).

---

## 1. Context and problem

Parents need a tool that helps their children use the computer within limits (time, age-appropriate content), but popular "parental control" software often:

- **Monitors covertly** (hidden processes, screenshots, keyloggers) → violates the child's privacy and the Personal Data Protection Law 91/2025/QH15 (data may be collected only after consent, Article 11; the legal representative acts for the child, Article 24; data tracking online behaviour is sensitive, Decree 356/2025/NĐ-CP Article 4).
- **Sends data to a third-party cloud** → loss of control over the data.
- **Blocks "silently"** (fakes a network error) → the child doesn't understand, looks for workarounds, and loses trust.

**OGK** solves this by: controlling at the level of **minimal metadata**, **two-way transparency**, giving the child **a voice**, and keeping data on a **server run by the family/school itself**.

## 2. Goals and Non-goals

### 2.1 Measurable goals

| ID | Goal | Metric | Acceptance threshold |
|----|----------|--------|-------------------|
| G1 | Accurate time limits | Usage clock error | ≤ ±30 s / hour |
| G2 | Fast configuration response | Policy change → in effect on the child's PC | ≤ 60 s (p99) |
| G3 | Near-instant urgent commands | Lock now / add time → in effect | ≤ 5 s (p99), in practice on LAN < 500 ms |
| G4 | Effective web filtering | Block rate on the 30 domains to block in the 60-domain set / false positives on the 20 education domains | ≥ 95% / 0 |
| G5 | Lightweight | Average agent CPU when idle / service RAM | < 1% / < 60 MB |
| G6 | Network-frugal | Background agent ↔ server traffic | < 3 MB/day |
| G7 | Secure | No High-severity vulnerability in review (IDOR, CSRF, MITM, policy forgery) | 0 |
| G8 | Transparent | Every block shows a reason + who set the rule | 100% |

### 2.2 Non-goals (not doing — and say so clearly in the oral defense)

- Do not read the content of messages, emails, documents; no screenshots; no keystroke logging; do not store full URLs or window titles.
- Do not hide processes/services, no rootkits, no malware-style uninstall protection.
- Do not send data to third parties (no analytics, no cloud crash reporter). Only exception (decided by the whole team on 2026-12-13): in the demo, the parent's signup and password-reset mails are sent through Gmail SMTP; the reason and the data are in `PRIVACY.md`. Children's data is never in these mails.
- No macOS/Android/iOS support within the project scope.
- Do not decrypt HTTPS (no MITM proxy) — filtering at the DNS layer is enough for the goals and respects privacy.
- Do not test on real children or other people's machines without consent; do not use real adult domains in test data.

## 3. Users (Personas)

| Persona | Description | Main needs | Device |
|---------|-------|---------------|----------|
| **Parent – Ms. Lan, 38** | Busy, not tech-savvy | 5-minute setup, view reports on her phone, approve "more time" with one tap | Android phone, Chrome browser |
| **Child – An, 9** | 4th grader, uses the computer for online learning and games | Knows how many minutes are left, understands why something was blocked, asks for more time while doing homework | Windows 11 laptop, Standard account |
| **Child – Minh, 13** | Computer-savvy, tries to get around the rules | Wants to be respected, has the right to dispute a "wrong block" | Windows 10 PC |
| **Admin – Mr. Hùng** | Administers the lab/school server | Install the server, back up, view the audit log, revoke devices (through the server CLI; no dashboard account) | Linux VPS |

## 4. Mandatory design principles (NT1–NT6) → How they show up in the product

| NT | Principle | Concrete manifestation (UX + technical) | Verification |
|----|-----------|----------------------------------|-----------|
| NT1 | The child knows they are being supported | Tray icon always visible; toast "OGK is on — your parents set 90 minutes/day" at login; **if the tray cannot be shown, the service stops enforcing** and notifies the parent | Kill tray → service restarts the tray; 3 failures → `SUSPENDED_NO_UI` mode |
| NT2 | Data minimization | Fixed 7-field event schema; `subject` is the app name or **eTLD+1** (e.g. `youtube.com`, not `m.youtube.com/watch?v=...`) | Unit test rejects every extra field (Pydantic `extra="forbid"`) |
| NT3 | The child has a voice | "Ask for more time" and "I think this page was blocked by mistake" buttons; every request has a status and a response | Request → dashboard ≤ 5 s; response → tray ≤ 5 s |
| NT4 | Every action is explainable | Block window: *"The app Game.exe is paused because the **Games** group has used all 45 minutes today. Rule set by **Mom** on 12/10."* | 100% of `blocked_*` events have a notification |
| NT5 | Two-way transparency | "What I used today" screen + "What my parents changed" tab (reads the audit log) | The `child-view` role can see its own audit log |
| NT6 | Safety always comes first | Permanent exemption list, **hard-coded + signed**: school portal, 111, emergency services. When the PC is locked, the tray shows a full-screen lock with the reason, who set the rule, an "Ask for more time" button and emergency numbers. An administrator can select the Windows lock screen instead (`lock_mode = "windows"`), which does not show these. Ctrl+Alt+Del and emergency features stay available in every mode. | Test: a policy trying to block a `111.gov.vn`-style exempt entry → ignored |

## 5. Functional scope

Priority notation: **[M]** Must · **[S]** Should · **[C]** Could. Each requirement has an ID for traceability to code, tests and the backlog.

### F1 — Screen-time management

| ID | Priority | User story | Acceptance criteria (Given/When/Then) |
|----|-----|-----------|----------------------------------------|
| F1.1 | M | As a parent, I set daily quotas separately for weekdays and weekends | Given a 3-minute quota; When the child uses the PC continuously; Then the PC locks at minute 3 ± 5 s (after the 60 s grace period) |
| F1.2 | M | As a parent, I set a weekly allow/lock schedule with 30-minute resolution (7×48 matrix) | Given the current slot = locked; Then the PC locks within ≤ 5 s of the start of the slot |
| F1.3 | M | The system only counts actual usage time | Not counted when the screen is locked, the session is disconnected, or there is no input for > 5 minutes; error ≤ ±30 s/hour versus a hand-held stopwatch |
| F1.4 | M | As a child, I get warnings 10, 5 and 1 minute before, and a 60 s grace period to save my work | Observe toasts at the 3 marks; an always-on-top 60 s countdown card (collapsible and draggable so it never hides the save dialog) with an "I've saved my work" button |
| F1.5 | M | The system resists clock tampering | Set the clock back 3 hours: quota does not increase; record an event (via `type=locked`/audit `clock_tamper` in the heartbeat status) |
| F1.6 | S | Per-app-group budgets (learning unlimited, games 45 minutes) | Two independent counters; playing games does not consume the learning quota |
| F1.7 | C | Bonus time for completing tasks | Parent creates a task → marks it done → +N minutes |

### F2 — Age-based filtering and control of apps/websites

| ID | Priority | User story | Acceptance criteria |
|----|-----|-----------|---------------------|
| F2.1 | M | Allow/block lists for apps by process name **and SHA-256** of the executable | Renaming `notepad.exe` → `game.exe` is still correctly identified as Notepad |
| F2.2 | M | When blocking: terminate the process and show an explanation window | Observed in the demo; `blocked_app` event |
| F2.3 | M | Web filtering via a local DNS proxy on 127.0.0.1:53 (and `[::1]:53`), blocking a domain and all its subdomains | ≥ 95% of the 30 domains to block in the 60-domain set (10 simulated + 8 social + 7 games + 5 DoH, under the signed demo policy; strict: ≥ 29/30); 0/20 education domains blocked |
| F2.4 | M | 6 categories: education, entertainment, social media, games, not age-appropriate, uncategorized; preset for ages 6–11 | Table of ≥ 200 entries submitted (`data/categories.csv`) |
| F2.5 | M | Enforce SafeSearch via DNS (CNAME to `forcesafesearch.google.com`, `strict.bing.com`, `restrict.youtube.com`, `safe.duckduckgo.com`) | `nslookup www.google.com 127.0.0.1` returns the forcesafesearch CNAME; the browser shows "SafeSearch on" |
| F2.6 | S | Detect and disable DNS-over-HTTPS (DoH) / DNS-over-TLS (DoT) | The 5 DoH endpoints in the test set are blocked; canary `use-application-dns.net` → NXDOMAIN; browser policy disables DoH |
| F2.7 | S | The child reports a "wrong block" from the block notification | The request contains `subject` (domain), not a URL |

### F3 — Activity logging and reporting (transparency)

| ID | Priority | Requirement | Acceptance |
|----|-----|---------|-----------|
| F3.1 | M | The event schema **consists only of** `ts, device_id, child_id, type, subject, duration_sec, policy_id`; `type ∈ {app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted}` | Schema validation `extra=forbid`; test sending an unknown field → 422 |
| F3.2 | M | Parent dashboard: daily/weekly charts, top 10 apps, top 10 domains, number of blocks, list of requests | Renders < 1 s with 90 days of data (pre-aggregated) |
| F3.3 | M | Child screen "What I used today" — same data, simple language, illustrations | UX review with the child-language checklist |
| F3.4 | M | Keep 90 days, automatic deletion job; "Delete all my child's data" button deletes on the server + the agent buffer | After deletion: DB query = 0 rows; the agent receives the `purge` command and clears the outbox |
| F3.5 | M | `PRIVACY.md` as a table | Every field has a purpose; a field that cannot be justified → removed |

> **Note on `domain_query`:** to save resources (NT2 + resources), the agent does **not** send every DNS query. The agent aggregates by `(subject, hour)` and sends one `domain_query` event with `duration_sec` = the estimated number of active seconds in that hour. See [`03_NETWORK_ANALYSIS.md §5.6`](03_NETWORK_ANALYSIS.md).

### F4 — Agent, dashboard and remote configuration

| ID | Priority | Requirement | Acceptance |
|----|-----|---------|-----------|
| F4.1 | M | Model of 1 parent : n children : m devices; a PC can be shared by several children (one Windows account per child) and a child can use several PCs (T-084) | ERD + tests: 2 children × 2 PCs, one PC bound to 2 children, one child bound to 2 PCs |
| F4.2 | M | Policy changes take effect ≤ 60 s; urgent commands ≤ 5 s | Measured with the `tools/latency_probe.py` script |
| F4.3 | M | Policies have an increasing `version` and an integrity signature; the agent rejects tampered or older policies | Change 1 byte → agent rejects it, keeps the old policy, reports the error in the heartbeat |
| F4.4 | M | Audit log of every change: who, when, from which IP, old/new value; the child can view it | Append-only audit with a hash chain |
| F4.5 | M | Pairing with an 8-character code valid for 10 minutes (records parental consent — Law 91/2025/QH15, Decree 356/2025/NĐ-CP); the same kind of code also adds another child profile to a paired PC (T-084) | Single-use code; expired → 410 Gone |
| F4.6 | M | 60 s heartbeat; urgent commands over WebSocket; offline mode + idempotent batch sync | Unplug the network for 10 minutes → plug back in → no duplicate, no lost events |
| F4.7 | M | Policy expires after N days without connectivity: the team chose **Degraded-safe** (see §7) | Simulate 8 days offline → switches mode as designed |

### F6 — Multilingual Vietnamese / English

| ID | Priority | Requirement | Acceptance |
|----|-----|---------|-----------|
| F6.1 | M | Tray, block/warning windows, child screens and dashboard available in Vietnamese and English | 100% of strings from the catalog; `check_i18n.py` green |
| F6.2 | M | Switch language at runtime, without restarting and without losing state | Open windows switch ≤ 1 s; dashboard keeps URL/filters |
| F6.3 | M | Child and parent choose their language independently | Parent EN + child VI at the same time |
| F6.4 | M | Block reasons are shown in the viewer's language (the server only sends a code + parameters) | Switch the tray to EN → the next block reason is in EN |
| F6.5 | M | Plurals, dates/times and numbers follow each language's rules (CLDR) | "1 minute"/"5 minutes", "1,234.5" / "1.234,5" |
| F6.6 | M | Missing translation → fall back to Vietnamese, no error | Fallback test |
| F6.7 | S | Guess the language on first run (Windows UI language / `Accept-Language`) | Windows EN → tray EN |
| F6.8 | C | Add a third language with just one catalog file | — |

Detailed design: [`08_I18N.md`](08_I18N.md).

### F5 — Security and privacy

Details in [`04_SECURITY_CIA.md`](04_SECURITY_CIA.md). Summary of minimum requirements:

| Area | Requirement |
|----------|---------|
| Parent authentication | Self-registration with email + password, after the email is proven through an emailed link (15 minutes, single use; open; the organization running the server can close it; needs SMTP; T-085); password reset through an emailed link (5 minutes, single use; T-085); Argon2id; password ≥ 10 characters; 15-minute lockout after 5 failures; per-IP rate limit; TOTP (bonus) |
| Session | Cookie `HttpOnly; Secure; SameSite=Lax`; 12 h lifetime; logout destroys the session server-side; CSRF for every write request |
| Transport | TLS 1.2+ (1.3 recommended); the agent **pins the server's SPKI**, mismatch → reject |
| Device identity | 15-minute access token + rotating refresh token; bound to `device_id`; revocation list |
| Storage | AES-GCM for sensitive fields; keys from environment variables (server) / DPAPI (agent); hash device secrets |
| Authorization | `parent`, `child-view`; ownership checked **at the query layer** (anti-IDOR). No admin account: the operator uses a server CLI run as the `ogk` system user through `sudo`, and the application gives the operator no children's data (T-085) |
| Local privileges | Child uses a Standard account; `C:\ProgramData\OGK` ACL allows only SYSTEM + Administrators to write |
| Anti-abuse | No hidden mode; no icon → the agent stops enforcing on its own |

## 6. Main user journeys

### 6.1 Installation and pairing (≤ 5 minutes)

```mermaid
sequenceDiagram
    autonumber
    actor P as Parent
    participant D as Dashboard
    participant S as Server
    participant A as Agent (child's PC)
    actor C as Child
    P->>D: First time: enter the email, open the link in the mail (15 minutes), choose the name the child sees and a password — T-085
    P->>D: Log in, "Add a device for An"
    D->>S: POST /api/v1/enroll-codes {child_id}
    S-->>D: code = "K7QM-2XPA" (valid 10 minutes, single use)
    P->>A: Run the installer (Admin rights), enter the code
    A->>S: POST /api/v1/enroll {code, fingerprint, agent_pubkey}
    S-->>A: {device_id, child_id, access_token, refresh_token, server_pubkey, kid, server_time}
    A->>S: GET /api/v1/policy
    S-->>A: policy (signed)
    A->>C: Toast: "OGK is on. Your parents set 90 minutes/day. Click to see the rules."
    S->>S: audit: "consent_recorded" (who, IP, when)
```

### 6.2 A normal day for the child

1. Log in to Windows → the tray shows "90 minutes left today".
2. Open the browser to study → DNS for `olm.vn` is allowed (education group, does not consume the games budget).
3. Open a game → AppGuard identifies the SHA-256 as belonging to the "Games" group → the group counter runs.
4. 10/5/1 minutes left → toast. Time's up → 60 s countdown → lock: the tray shows a full-screen lock with the reason, who set the rule, an "Ask for more time" button and emergency numbers. An administrator can select the Windows lock screen instead (`lock_mode = "windows"`), which does not show these. Ctrl+Alt+Del and emergency features stay available in every mode.
5. Click "Ask for more time (15 minutes) — reason: finishing homework" → the parent gets a notification → Approve → WebSocket → unlocked in < 5 s.

### 6.3 The child reports a wrong block

`thuvien.example.edu.vn` is blocked → notification: *"This page is in the **Uncategorized** group, which your parents have blocked."* → click "I think this page was blocked by mistake" → the parent approves → the domain is added to the allowlist → new policy version → the agent applies it ≤ 60 s.

## 7. Product decision: policy during long disconnection (fail-open or fail-closed?)

The team chose **"Degraded-safe" — fail-closed for content, fail-soft for time**, with `N = 7 days` (the `expires_at` field in the signed policy):

| Time offline | Web/app filtering | Weekly schedule & quota | Rationale |
|-------------------|------------------|-------------------|-------|
| 0 – 7 days | Apply the full cached policy | Apply fully, count time, buffer events | Short outages are normal (travel, broken router) |
| > 7 days | **Keep as is** (fail-closed) | Switch to **soft**: still warn, no hard lock; the night schedule (22:00–06:00) still locks | Content filtering hardly hurts learning; a permanent hard lock could stop the child from doing homework when the server is broken. The night schedule protects sleep. |
| Always | NT6 allowlist always open | — | Safety always comes first |

Argument for the oral defense: *Full fail-open* turns "unplug the network cable" into the easiest way around the rules. *Full fail-closed* turns a server incident into a learning incident for the child and violates the "companion" spirit. The hybrid preserves the **Integrity** of content rules and the **Availability** of the PC for learning. The child is notified when the mode changes (NT4).

## 8. Non-functional requirements (NFR)

| Group | Requirement | How it is achieved (reference) |
|------|---------|----------------------|
| Performance | Heartbeat ≤ 2 KB each; DNS proxy adds ≤ 2 ms on a cache hit | Keep-alive + HTTP/2; TTL cache in the proxy ([03 §5](03_NETWORK_ANALYSIS.md)) |
| Stability | Service restarts itself (SCM Recovery: restart after 5 s, 3 times); DNS proxy failure → internal watchdog restarts it in < 5 s (fail-closed meanwhile, never silently falls back to the original upstream DNS) | [05 §4](05_IMPLEMENTATION.md) |
| Resources | Service < 60 MB RAM, < 1% CPU when idle; tray < 80 MB | Event-driven (WMI), no tight polling |
| Server availability | 1 instance; SQLite WAL; daily backup | `sqlite3 .backup` via cron |
| Maintainability | Coverage ≥ 70% of the domain + application layers; ruff + mypy clean | CI on GitHub Actions |
| Extensibility | Add a new rule type without modifying the engine (Open/Closed) | Strategy + Registry ([02 §4](02_ARCHITECTURE.md)) |
| UX | Dashboard usable on a 360 px screen; child-facing language readable by a 3rd grader | UX checklist [06 §7](06_TEST_PLAN.md) |
| Multilingual | Vietnamese + English for every interactive UI, switchable at runtime; catalog `ogk_core/locales/{vi,en}.json` | Requirement group F6 above, details in [08_I18N.md](08_I18N.md) |

## 9. Forbidden list (mandatory — a violation means failing)

1. Reading the content of messages, emails, documents.
2. Hiding processes, hiding services, rootkits, malware-style uninstall protection.
3. Sending data to third-party services. Only exception: the signup and password-reset mails of the demo through Gmail SMTP (`PRIVACY.md`).
4. Testing on real children or other people's machines without consent.
5. Using real adult-content domains in the test set (use `*.example`, `*.test`, `*.invalid` per RFC 2606/6761, or a domain the team registers itself).

The coding agent is configured in [`CLAUDE.md`](../../CLAUDE.md) to **refuse** writing code in this list.

## 10. Risks and mitigation

| Risk | Likelihood | Impact | Mitigation |
|--------|----------|-----------|-----------|
| The child changes DNS / uses DoH to bypass filtering | High | High | A Standard account cannot change DNS; the firewall blocks outbound 53/853 except for the service; browser policy disables DoH; known DoH endpoints are blocked |
| The child uses a VPN / proxy | Medium | High | "VPN/Proxy" group in AppGuard; block VPN provider domains |
| Session 0 isolation prevents the service from reading user state | Certain | High | The tray reports idle time via the named pipe; the service receives `SESSION_CHANGE` from the SCM |
| Clock skew, sleep/hibernate | High | Medium | Monotonic clock + server time anchor; handle `PBT_APMRESUMEAUTOMATIC` |
| Server IP changes (DHCP) | Medium | Medium | DHCP reservation or an internal domain name; SPKI pinning does not depend on the IP |
| Scope too broad for 7 weeks | High | High | Prioritize [M] in weeks 1–5, [S] in week 6, [C] only if there is time left |

## 11. Requirement traceability

Each ID (F1.1 …) appears in: `tasks/BACKLOG.md` (work items), test names (`test_f1_1_quota_locks_on_time`), commit messages (`feat(F1.1): ...`), and the demo results table in the report. The coding agent uses the `/feature F1.1` command to generate spec → plan → tests following the ID.
