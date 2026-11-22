<!-- source: docs/10_ASSIGNMENTS.md sha256: e78109cf8582d50856dbc00b46273cfff809cbc40b33d8ba542f9c478d421e1d — update this file whenever the source changes -->
# 10 — Assignments: Client · Server · UI

| Role | Responsible for | Runs on | Main assignment requirements |
|-----|-----------|-----------|----------------------|
| **SV-Client** | Agent service on the child's PC + business core | Windows, SYSTEM account | F1 (time), F2 (app/web filtering), the agent part of F4 |
| **SV-Server** | Backend, database, security, infrastructure, CI | Linux server/VPS | F3 (events, reports, storage), F4 (policy, commands, audit), F5 (security) |
| **SV-UI** | Child's tray + parent web dashboard + bilingual support | Windows user session · browser | F3.2–F3.3, NT1/NT3/NT4/NT5 (transparent UI), F6 (VI/EN) |

---

## 1. Who owns which folder

### SV-Client

```
packages/ogk_core/ogk_core/domain/
├── policy.py               Policy, AppRule, DomainRule, Decision
├── schedule.py             7×48 schedule                                ✅ code + tests
├── screen_time.py          Time counter (Idle/Active/Warning/Grace/Locked) ✅
├── clock.py                Trusted time, clock-tamper protection        ✅
├── domain_matcher.py       Matches a domain and all its subdomains      ✅
└── events.py               7-field event (whole team approves)          ✅

apps/agent/ogk_agent/
├── service/                Windows service, Supervisor, EventBus ✅
├── modules/
│   ├── policy_engine.py    Verify signatures, apply rules
│   ├── screen_time.py      Time counting, warnings, locking
│   ├── app_guard.py        Block applications by SHA-256
│   ├── dns_guard/          Web-filtering DNS proxy, SafeSearch, DoH blocking ✅ pipeline
│   ├── sync_client.py      Heartbeat, policy download, event upload
│   └── command_channel.py  Receive urgent commands over WebSocket
├── platform/windows/       WMI/ETW, firewall/WFP, DPAPI, WTS, DNS configuration
├── platform/fake/          Fakes for testing on Linux/macOS             ✅ FakeClock
├── ipc/                    Service-side named pipe (UI approves)
└── store/                  Local SQLite: policy cache, event queue
apps/agent/installer/       Installer: service, firewall, folder permissions
apps/agent/tests/service/
data/doh_endpoints.csv
```

### SV-Server

```
packages/ogk_core/ogk_core/
├── protocol/messages.py    Heartbeat, event batch, commands (Client approves) ✅ first draft
├── protocol/canonical.py   JSON canonicalization (JCS) before signing   ✅
└── crypto/signing.py       Ed25519 sign and verify                      ✅

apps/server/
├── ogk_server/
│   ├── api/                API for the agent (REST + WebSocket)
│   ├── application/        Use cases: publish policy, send commands, approve requests, reports
│   ├── auth/               Argon2 passwords, sessions, CSRF, TOTP, device tokens
│   ├── infra/              DB models, repositories (anti-IDOR), WS hub, rate limit, audit
│   ├── workers/            Report rollups, deleting data older than 90 days
│   ├── web/routes.py       Dashboard routes (UI approves)
│   └── main.py             Application assembly                         ✅ /healthz
├── migrations/             Alembic (only SV-Server creates migrations)
└── tests/api/
tools/                      dev.py, guards, github, latency_probe.py
.github/                    CI, issue/PR templates, CODEOWNERS
```

### SV-UI

```
packages/ogk_core/ogk_core/
├── i18n/                   VI/EN translation, block-reason rendering    ✅
└── locales/vi.json, en.json                                            ✅

apps/agent/tray/            Tray application for the child (PySide6)
├── app.py                  Icon, tooltip, menu, language switching
├── windows/                Grace period, block reason, "What I used today", ask for time, "What my parents changed"
├── bridge.py               Named-pipe client (Client approves)
├── fake_bridge.py          Fake message script to build the tray first  ✅
└── assets/                 Icons, illustrations for the 6 categories
apps/agent/tests/tray/

apps/server/ogk_server/web/ Parent dashboard
├── templates/              HTML pages + HTMX partials (skeleton files exist)
├── static/                 Self-hosted CSS, JS (HTMX, Alpine, Chart.js)
└── fixtures/               Fake JSON to build the UI first              ✅ child_today.json
apps/server/tests/web/

data/categories.csv         ≥ 200 classification entries (Client approves)
data/test_domains.csv       70 test domains (Client approves)
```

### Boundaries: both sides work on them, both approve

| File | Who | Content |
|------|----|---------|
| `ogk_core/protocol/ipc.py` ✅ | Client + UI | **Contract A**: tray ↔ service messages |
| `apps/server/ogk_server/web/viewmodels.py` ✅ | Server + UI | **Contract B**: data the server hands to each page |
| `apps/agent/ogk_agent/ipc/` ↔ `apps/agent/tray/bridge.py` | Client ↔ UI | The two ends of the named pipe |
| `ogk_core/domain/events.py` ✅ | Client writes, whole team approves | Mandatory 7-field schema |
| `PRIVACY.md`, `CLAUDE.md`, `.claude/`, `data/nt6_allowlist.json` | Whole team | Shared rules |

GitHub automatically requests the right reviewers from `.github/CODEOWNERS`; the `owner:client|server|ui` and `contract` labels are applied automatically based on the changed folders.

---

## 2. Each person's work

### SV-Client

1. **Business core:** complete `Policy` (AppRule, DomainRule, evaluate), refactor `UsageMeter` into the State pattern, per-category budgets, the offline strategy after 7 days.
2. **Windows service:** service host, Supervisor, the modules, registering for session lock/unlock and sleep/wake events.
3. **Networking on the child's PC:** DnsGuard on port 53 on Windows, DNS configuration on every network adapter (IPv4 + IPv6), firewall/WFP, DoH blocking; SyncClient (HTTP/2, CA pinning), CommandChannel (WebSocket), outbox.
4. **Local protection:** DPAPI, `ProgramData\OGK` permissions, named-pipe ACL, relaunching the tray when it is killed (NT1).
5. **Packaging:** PyInstaller onedir, Inno Setup, clean uninstall (restore DNS).
6. **Verification:** tests with fakes, tests on the VM, `dns_suite.py` (block rate ≥ 95%), measuring time-counting accuracy.
7. **Report:** `03_NETWORK_ANALYSIS` §5 DNS, §8 IP/NAT/DHCP/firewall, §9 Ethernet/ARP/Wi-Fi; labs L1–L3, L8, L9.

### SV-Server

1. **Contracts and cryptography:** complete `protocol/messages.py` + test vectors; Ed25519 sign/verify; AES-GCM.
2. **Database:** models, migrations, constraints, indexes, WAL.
3. **Agent API:** pairing, device tokens, heartbeat, policy (ETag), event ingest (deduplication), commands + ack, child requests, WebSocket hub.
4. **Dashboard logic:** use cases for publishing policies, sending commands, approving requests, reports, audit, data deletion; routes return the right view models from `viewmodels.py`.
5. **Security:** Argon2id, temporary lockout, rate limiting, cookie sessions, CSRF, TOTP, anti-IDOR; Caddy TLS 1.3.
6. **Infrastructure:** GitHub (repo, ruleset, CI), systemd, backups.
7. **Verification:** API tests, pen-test S1–S12, `latency_probe.py` (commands ≤ 5 s, policy ≤ 60 s).
8. **Report:** `03` §2 encapsulation, §3 HTTP, §4 WebSocket, §6 TLS, §7 TCP, §10 latency; `04_SECURITY_CIA`; labs L4–L7, L10.

### SV-UI

1. **Bilingual support:** keep `vi.json`/`en.json` in sync, proofread the tone for the child, `check_i18n.py` green.
2. **Tray:** icon always visible, tooltip "X minutes left", menu; toasts at 10/5/1 minutes; 60 s grace-period window; block-reason window (what, why, who set it, what you can do); "What I used today"; "What my parents changed"; asking for time and reporting wrong blocks; switching language at runtime.
3. **Tray side of the IPC:** `bridge.py`; measure idle time, report the open exe name, call `LockWorkStation` when the service asks.
4. **Dashboard:** login, add children/devices, quota form, **7×48 schedule grid**, app/domain lists, Lock now/Add 15 minutes buttons, request approval, charts, audit, data deletion, VI/EN button. Prioritize 360 px screens.
5. **Data:** `categories.csv` (≥ 200 entries), `test_domains.csv` (70 domains, no real adult domains).
6. **QA and demo:** UX + accessibility checklist, VI/EN screenshots, running the test plan, staging D1–D5, recording backup videos.
7. **Report:** `06_TEST_PLAN`, `08_I18N`, `PRIVACY.md`; `03` §3.4b content negotiation.

**Important rules:**
- The tray **decides nothing**: it never locks by itself and never adds time by itself. Every decision comes from the service.
- The dashboard **writes no SQL**; it only displays view models and submits forms to routes.

---

## 3. Working in parallel without waiting on each other

```
SV-UI ──needs tray data──▶ SV-Client    solved by: Contract A + tray/fake_bridge.py
SV-UI ──needs web data───▶ SV-Server    solved by: Contract B + web/fixtures/*.json
SV-Client ──needs API────▶ SV-Server    solved by: protocol/messages.py + test vectors + respx mock
```

- **Week 1 settles both contracts** (T-007, T-008). Drafts already exist in the repo, with tests.
- Changing a contract after that: a separate PR, `contract` label, both sides approve.
- Each person works against **fakes** of the other side, then integrates for real on the VM at the end of the week.
- If blocked, put the `status:blocked` label on the issue and tag the people involved.

---

## 4. The 7-week plan

| Week | SV-Client | SV-Server | SV-UI | End-of-week demo |
|------|-----------|-----------|-------|----------------|
| 1 | State pattern, schedule property tests, DnsGuard as a Module | GitHub + CI, DB models + Alembic | **Settle Contracts A, B** with the other two; wireframes | Contracts merged; `dev.py check` green on 3 machines |
| 2 | Service host, Supervisor, SyncClient, outbox; service-side pipe | Pairing, tokens, heartbeat, signed policy | Tray skeleton with FakeServiceBridge; i18n integration; `bridge.py` | **Pairing + heartbeat** on the VM |
| 3 | Session events, idle, clock-tamper protection | PublishPolicy, quota/schedule API | Dashboard: login, quota, **7×48 grid**; tray: toasts, grace period, lock; language switching | **F1**: a 3-minute quota locks correctly |
| 4 | AppGuard, DnsGuard on Windows, DNS configuration, SafeSearch | Categories, app/domain list API | Block-reason window; app/domain list page; `categories.csv`, `test_domains.csv` | **F2**: a renamed exe is still caught; ≥ 95% blocked |
| 5 | CommandChannel, purge | Ingest, rollup, reports, WS hub, commands, audit, retention, child requests | Charts, Lock/Add time, end-to-end time request, "What I used today", audit page | **Commands ≤ 5 s**; time request works end to end |
| 6 | DoH, DPAPI, certificate pinning, category budgets, offline; DNS/ARP labs | Argon2, rate limit, CSRF, TOTP, AES-GCM, `Accept-Language`; TLS/WS labs | Full EN version, VI/EN button, UX + accessibility; content negotiation lab | **F5 + F6**; internal pen-test |
| 7 | Installer, clean uninstall, CPU/RAM measurement | Pen-test S1–S12, backups, latency measurement | Run the test plan, VI/EN screenshots, record demos D1–D5, slides | Submission |

Detailed task list with IDs: [`tasks/BACKLOG.md`](../../tasks/BACKLOG.md).

**Balancing the workload:**
- **SV-Client has the heaviest load.** If it falls behind, SV-Server takes over the installer and the DNS lab.
- **SV-UI is lighter in weeks 1–2**, so it also handles test data, `PRIVACY.md` and coordinating the Project board.
- **SV-Server reviews the security part** of every PR.

---

## 5. Individual oral-defense preparation

Each person reviews **at least one PR per week** from each of the other two, and "re-teaches" their own module for 10 minutes at the end of the week.

| Role | Questions you will definitely be asked |
|-----|--------------------------|
| Client | Why filter at DNS rather than HTTP? The DNS packet format? Why must the agent initiate the connection (NAT)? How is clock tampering prevented? |
| Server | TLS 1.3 and certificate pinning? Why Ed25519 and not HMAC? Event deduplication? Anti-IDOR? |
| UI | Why does the tray have no decision rights? Why send codes instead of translated sentences (layer 6, `Vary`)? How does HTMX send requests? What is CSRF? |
