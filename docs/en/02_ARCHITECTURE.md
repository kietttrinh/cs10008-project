<!-- source: docs/02_ARCHITECTURE.md sha256: 61167b1813c17d4cffc8bfb2162f5089b303601b332480452440412f0e4c8f68 — update this file whenever the source changes -->
# 02 — Software architecture

> This document answers **"how do we build it"**. Every major choice has an ADR in [`adr/`](adr/). Guiding principle: **Hexagonal Architecture (Ports & Adapters) + OOP + SOLID** so that we can (1) test all logic on Linux/CI without Windows, (2) swap modules (DB, UI, blocking mechanism) without touching business logic, (3) add features by *adding new classes* instead of *modifying old ones*.

---

## 1. Big picture (C4 – Container level)

```mermaid
flowchart LR
  subgraph Child["Child's PC — Windows 10/11"]
    direction TB
    SVC["ogk-service<br/>(Windows Service, LocalSystem, Session 0)<br/>Python 3.12 + asyncio"]
    TRAY["ogk-tray<br/>(PySide6, user session)"]
    DB1[("agent.db<br/>SQLite WAL<br/>C:\ProgramData\OGK")]
    SVC <-- "Named pipe \\.\pipe\ogk<br/>JSON + length-prefix" --> TRAY
    SVC --- DB1
  end
  subgraph Server["Server — LAN/VPS"]
    direction TB
    CADDY["Caddy :443<br/>TLS 1.3, HTTP/2, HSTS"]
    API["ogk-server<br/>FastAPI + Uvicorn :8000 (127.0.0.1)"]
    WRK["Workers (asyncio tasks)<br/>retention, rollup, policy renewal"]
    DB2[("ogk.db SQLite WAL<br/>→ PostgreSQL when scaling")]
    CADDY --> API --> DB2
    WRK --> DB2
  end
  Parent["Parent's browser<br/>(HTMX dashboard)"] -- "HTTPS" --> CADDY
  SVC -- "HTTPS (REST) keep-alive<br/>heartbeat 60 s, events batch" --> CADDY
  SVC -- "WSS /ws/agent<br/>urgent commands, ping 25 s" --> CADDY
  SVC -- "DNS UDP/TCP 53<br/>(only the service is allowed)" --> UP["Upstream DNS resolver<br/>(router / ISP)"]
```

**Why split the child's PC into 2 processes?** Windows isolates services in **Session 0** (Session 0 Isolation since Vista): a service *cannot* show windows, cannot call the user's `GetLastInputInfo`, and cannot call `LockWorkStation` on behalf of the user. Therefore:

| Task | Who does it | Reason |
|------|--------|-------|
| Count time, decide to lock, block apps, DNS, sync with the server | **Service** (SYSTEM) | The child cannot kill it (not an Admin) |
| Show the clock, toasts, reason windows, the "ask for time" button, measure idle, call `LockWorkStation` | **Tray** (user rights) | Only a process in the user session can do this |
| The child kills the tray? | The service detects the lost pipe connection → restarts the tray with `CreateProcessAsUser` (token from `WTSQueryUserToken`) → 3 failures → `SUSPENDED_NO_UI` (NT1: no icon means no enforcement) and notifies the parent | Transparent, nothing "hidden" |

**Several children on one PC (T-084).** The service is still one process per PC. It keeps a local mapping `Windows account (SID) → child profile` in `C:\ProgramData\OGK\profiles.json` (never sent to the server). The tray is one process **per interactive session**; the service accepts a tray only after it has derived the tray's session from the operating system (`GetNamedPipeClientProcessId` → `ProcessIdToSessionId`), never from a number the tray reports. When an account with no mapping is active (the parent's Administrator account) the service neither counts nor filters, and does not require a tray. One child can also use several PCs: the relation child ↔ PC is many-to-many (§5).

## 2. Technology choices (keep, replace, rationale)

| Component | Original | **Chosen** | Alternative | Rationale |
|-----------|---------|----------|---------------|-----------|
| Language | Python 3.11+ | **Python 3.12** | 3.13 | 3.12 is stable with pywin32/PySide6/PyInstaller; asyncio TaskGroup |
| Package management | pip | **uv** (workspace) | Poetry | Fast, lockfile, monorepo with several packages |
| Web framework | FastAPI | **FastAPI** + Pydantic v2 | Litestar | Standard OpenAPI, built-in WebSocket, async |
| ASGI server | Uvicorn | **Uvicorn** (`--workers 1`, `uvloop`, `httptools`) | Granian | Simple; 1 worker because the WebSocket registry lives in RAM (see §6.4) |
| TLS / reverse proxy | Uvicorn TLS | **Caddy 2** | nginx | TLS 1.3 by default, HTTP/2 + HTTP/3, internal CA `tls internal`, 10-line config |
| ORM | SQLAlchemy | **SQLAlchemy 2.0 (async) + Alembic** | SQLModel | Migrations; switching to PostgreSQL only changes the URL |
| Database | SQLite | **SQLite WAL** (lab) → PostgreSQL (prod) | — | WAL allows concurrent reads while writing |
| Password hashing | passlib | **argon2-cffi** (Argon2id) | pwdlib | passlib is unmaintained and breaks with bcrypt ≥ 4.1 / Python 3.13 |
| Policy signing | HMAC | **Ed25519** (`cryptography`) | HMAC-SHA256 | The agent only has the public key → cannot forge ([ADR-0002](adr/0002-ed25519-policy-signing.md)) |
| Token | JWT | **PASETO v4.local** or JWT EdDSA (`pyjwt`) | — | Use JWT EdDSA for familiarity; `aud`, `exp`, `jti` mandatory |
| Field encryption | AES-GCM | **AES-256-GCM** (`cryptography`) | — | AEAD: confidentiality and integrity together |
| Rate limit | — | **Hand-written token bucket** in middleware (or `slowapi`) | Caddy rate-limit plugin | No Redis dependency |
| TOTP | — | **pyotp**; QR code: **segno** (pure Python, drawn on the server) | — | F5 bonus |
| HTTP client (agent) | requests | **httpx** (HTTP/2, keep-alive, pinning via `ssl.SSLContext`) | aiohttp | Async, HTTP/2, fine-grained timeouts |
| WebSocket client | — | **websockets** ≥ 13 | — | Automatic ping/pong, backoff |
| DNS | — | **dnslib** (parse/build) + asyncio UDP/TCP server | dnspython | dnslib is light and has RR structures ready for building responses |
| Process monitoring | psutil | **WMI `Win32_ProcessStartTrace`** (pywin32 COM) + psutil fallback | ETW (`pywintrace`) | Event-driven, CPU ≈ 0; ETW is more powerful but complex |
| Windows service | pywin32 | **pywin32** `win32serviceutil` | NSSM | Receives `SESSIONCHANGE`, `POWEREVENT` from the SCM |
| Tray UI | — | **PySide6** (`QSystemTrayIcon`, light QML) | pystray + Tk (~50 MB lighter) | Child-friendly UI, animation, i18n |
| Dashboard | Jinja2 + HTMX | **Jinja2 + HTMX + Alpine.js + Chart.js**, CSS Pico/Tailwind CDN | React | No build step, light on phones |
| Logging | logging | **structlog** (JSON) | loguru | Structured logs, centralized PII filtering |
| Multilingual | — | **Shared JSON catalog + Babel (CLDR)** | gettext `.po` + Qt `.ts` | One string source for tray + dashboard, switchable at runtime ([ADR-0005](adr/0005-i18n-json-catalog-babel.md), [08](08_I18N.md)) |
| Agent packaging | — | **PyInstaller** onedir + **Inno Setup** installer | Nuitka | The installer creates the service, ACLs, firewall rules |
| Testing | — | **pytest, pytest-asyncio, hypothesis, respx, dnspython (test client)** | — | Property-based tests for the 7×48 schedule |
| Quality | — | **ruff, mypy --strict (domain), pre-commit, GitHub Actions** | — | CI runs on both `ubuntu-latest` and `windows-latest` |

## 3. Repository structure (monorepo, uv workspace)

```
ogk/
├── pyproject.toml                  # [tool.uv.workspace] members = ["packages/*", "apps/*"]
├── CLAUDE.md, .claude/             # Claude Code configuration
├── packages/
│   └── ogk_core/                   # ★ Pure Python, does NOT import Windows/FastAPI
│       ├── domain/                 # Entities, Value Objects, business rules
│       │   ├── policy.py           # Policy, AppRule, DomainRule, Schedule(7x48), Budget
│       │   ├── events.py           # UsageEvent (7 fields), EventType (enum)
│       │   ├── screen_time.py      # UsageMeter, SessionState (State pattern)
│       │   ├── domain_matcher.py   # Suffix trie for *.example.com
│       │   └── clock.py            # Clock port (monotonic + trusted wall time)
│       ├── protocol/               # DTOs shared by agent ↔ server (Pydantic, extra="forbid")
│       │   ├── messages.py         # Heartbeat, EventBatch, Command, Ack
│       │   └── canonical.py        # RFC 8785 JSON canonicalization
│       ├── crypto/                 # sign/verify Ed25519, AES-GCM helpers
│       ├── i18n/                   # Translator (Observer), negotiate(), render_decision(), Babel formatting
│       └── locales/                # vi.json (canonical source), en.json
├── apps/
│   ├── server/
│   │   ├── ogk_server/
│   │   │   ├── api/                # FastAPI routers ("driving" adapter)
│   │   │   ├── web/                # Dashboard (Jinja2 templates, HTMX partials)
│   │   │   ├── application/        # Use cases: PublishPolicy, IngestEvents, ApproveRequest…
│   │   │   ├── infra/              # SQLAlchemy repos, WS hub, rate limiter, mailer(off)
│   │   │   ├── workers/            # retention purge, daily rollup, hourly policy renewal
│   │   │   └── main.py             # composition root (DI)
│   │   ├── migrations/             # Alembic
│   │   └── tests/
│   └── agent/
│       ├── ogk_agent/
│       │   ├── service/            # Windows service host, supervisor
│       │   ├── modules/            # Each module = 1 Module class (see §4.3)
│       │   │   ├── policy_engine.py
│       │   │   ├── screen_time.py
│       │   │   ├── app_guard.py
│       │   │   ├── dns_guard/      # server.py, pipeline.py, filters/*.py, upstream.py
│       │   │   ├── sync_client.py  # REST + outbox
│       │   │   └── command_channel.py  # WebSocket
│       │   ├── platform/           # ★ Windows adapters (win32, WMI, DPAPI, firewall)
│       │   │   ├── windows/…
│       │   │   └── fake/…          # Fake adapters for testing on Linux
│       │   ├── ipc/                # named pipe server/client, framing
│       │   └── store/              # local SQLite (policy cache, outbox)
│       ├── tray/                   # PySide6 app (UI + IPC client only)
│       ├── installer/              # Inno Setup script, firewall/ACL scripts
│       └── tests/
├── data/
│   ├── categories.csv              # ≥ 200 entries, 6 categories
│   ├── test_domains.csv            # 60 domains: 20 education + 10 entertainment + 8 social + 7 games + 5 DoH + 10 simulated
│   └── nt6_allowlist.json          # Permanent exemptions (signed with the release)
├── tools/                          # latency_probe.py, clock_tamper_test.ps1, pcap labs
├── docs/                           # This documentation
└── .github/workflows/ci.yml
```

**Who owns which folder:** see [`10_ASSIGNMENTS.md §1`](10_ASSIGNMENTS.md) (Client / Server / UI). The actual tree in the repo also has `web/viewmodels.py` (contract B) and `protocol/ipc.py` (contract A).

**Dependency Rule:** `domain ← application ← adapters (api, infra, platform, ui)`. Arrows point in the direction *allowed to import*. `ogk_core` does not know FastAPI, SQLAlchemy or pywin32 exist. This rule is checked automatically by `import-linter` in CI.

## 4. OOP design

### 4.1 Domain model (shared)

```mermaid
classDiagram
  direction LR
  class Policy {
    +UUID policy_id
    +int version
    +datetime issued_at
    +datetime expires_at
    +Schedule weekday_schedule
    +Schedule weekend_schedule
    +Quota daily_quota
    +list~Budget~ category_budgets
    +list~AppRule~ app_rules
    +list~DomainRule~ domain_rules
    +SafeSearchMode safesearch
    +evaluate_app(ProcessInfo) Decision
    +evaluate_domain(str) Decision
    +is_allowed_now(TrustedTime) bool
  }
  class Schedule {
    -bytes bits  "336 bit = 42 byte"
    +is_open(weekday, slot) bool
    +next_change(datetime) Optional~datetime~
    +with_range(weekday, start_min, end_min, open_) Schedule
    +open_ranges(weekday) list
    +copy_day(source, targets) Schedule
  }
  class Rule {
    <<abstract>>
    +str rule_id
    +str set_by
    +matches(subject) bool
    +decision() Decision
  }
  class AppRule { +str exe_name +str sha256 +Category category }
  class DomainRule { +str suffix +Category category }
  class Decision {
    <<value object>>
    +Verdict verdict  "ALLOW|BLOCK|LIMIT"
    +str reason_code
    +str set_by
    +str policy_id
  }
  class UsageEvent {
    <<value object>>
    +datetime ts
    +UUID device_id
    +UUID child_id
    +EventType type
    +str subject
    +int duration_sec
    +UUID policy_id
  }
  Rule <|-- AppRule
  Rule <|-- DomainRule
  Policy *-- Schedule
  Policy *-- Rule
  Policy ..> Decision
```

`Decision` always carries `reason_code` + `set_by` → satisfies **NT4** right at the domain layer: it is *impossible* to create a block decision without a reason.

`Decision` **contains no sentences**, only codes + parameters (`reason_code`, `category`, `minutes`). The tray/dashboard translates on the spot into the viewer's language with `render_decision()` — see [08 §2](08_I18N.md). That way the same block shows Vietnamese to the child and English to the parent (F6.3, F6.4).

### 4.2 Usage meter — State pattern

```mermaid
stateDiagram-v2
  [*] --> Idle
  Idle --> Active: input & session unlocked
  Active --> Idle: no input > 300 s / screen locked / sleep
  Active --> Warning: ≤ 10/5/1 minutes left
  Warning --> Grace: quota = 0
  Grace --> Locked: after 60 s
  Locked --> Active: override_granted / open schedule slot / new day
  Active --> Locked: urgent command "lock" / closed schedule slot
  Warning --> Active: time added
  Locked --> Locked: user unlocks → relocked ≤ 1 s
```

An urgent `lock_now` is persistent: it sets `parent_lock`, saved in `state.json`, and the lock is repeated until `unlock`, `add_time` or a new day. An `unlock` during a closed schedule slot opens a saved schedule override for the granted minutes; it is cleared at the next open slot or on a new day.

Each state is a `SessionState` subclass with `on_tick()`, `on_input()`, `on_command()`. Adding a new state (e.g. `Homework` — only learning apps open) = adding 1 class, no giant `if/else` to edit.

### 4.3 Agent — Module + Event Bus (Observer) + Supervisor

```python
# ogk_agent/modules/base.py
class Module(ABC):
    """Each agent feature is an independent Module that communicates via the EventBus."""

    name: ClassVar[str]

    def __init__(self, bus: EventBus, ctx: AgentContext) -> None: ...
    @abstractmethod
    async def start(self) -> None: ...  # register subscribers, open sockets…
    @abstractmethod
    async def stop(self) -> None: ...
    async def health(self) -> HealthReport: ...  # the supervisor calls this every 2 s (timeout 1 s)
```

| Module | Subscribe | Publish |
|--------|-----------|---------|
| `ProfileResolver` (T-084) | `SessionChanged`, `PowerEvent` | `ActiveProfileChanged(child_id \| None, resolved)` |
| `PolicyEngine` | `PolicyReceived`, `ActiveProfileChanged` (activates that child's verified cached policy; no network traffic needed) | `PolicyActivated` (only for the active child), `PolicyRejected` |
| `ScreenTimeMeter` | `UserInput`, `SessionChanged`, `PowerEvent`, `CommandReceived`, `PolicyActivated`, `ActiveProfileChanged` | `QuotaWarning`, `LockRequested` |
| `AppGuard` | `PolicyActivated`, `BudgetsChanged`, `BudgetExhausted`, `ForegroundReported`, `TrayConnected`, `ActiveProfileChanged` (+ process starts from the `ProcessMonitor` port) | `AppBlocked` |
| `DnsGuard` | `PolicyActivated`, `BudgetsChanged`, `ActiveProfileChanged` | `BlockedDomain`, `DomainSeen` |
| `RuleChangeRecorder` (T-075) | `PolicyActivated`, `CommandReceived` | — (writes the rule-change log of the policy's child) |
| `SyncClient` | `UsageEvent` (→ outbox) | `PolicyReceived`, `CommandReceived` |
| `CommandChannel` (WS) | — | `CommandReceived` |
| `TrayBridge` (IPC) | `QuotaWarning`, `Blocked*`, `LockRequested` | `UserInput`, `ChildRequest` |

`ActiveProfileChanged(child_id | None, resolved)` has three outcomes (T-084), and it is published only when the outcome changes:

- `child_id` set, `resolved = true`: that child is at the PC; their rules and counters apply.
- `None`, `resolved = true`: a confirmed unmapped account (the parent); no counting, blocking or filtering, and no tray is required.
- `None`, `resolved = false`: unknown (no console session, failed or unanswered lookup, damaged profile map); pass-through with a visible suspended state while the resolver retries. It is never treated as the parent.

**Per-child state (T-084).** `PolicyEngine` keeps one slot per child (verifier, cached envelope, rollback floor, active policy): verification, the cache file and the anti-rollback floor are per child, so An at v10 and Minh at v2 coexist, and a policy is activated (published) only when its child is the active one. `ScreenTimeMeter` keeps one meter and one set of category budgets per child; on leaving a child it checkpoints the counters and cancels that child's grace timer. `RuleChangeRecorder` keeps one log and one snapshot per child. Events are tagged with the `child_id` captured at the moment they are produced. `TrayLost` carries the session id of the tray and `EnforcementGate` tracks the set of connected tray sessions, so the tray of a background session closing does not stop enforcement for the active one.

`ScreenTimeMeter` does not publish `UsageEvent`. Lock episodes are turned into `locked` usage events by the outbox recorder (T-014). `AppGuard` does not publish `UsageEvent` either: the `blocked_app` usage event is produced from `AppBlocked` by the same recorder (T-014, WP-E).

The `Supervisor` starts modules in dependency order, calls `health()` periodically and restarts dead modules with backoff — one failing module (e.g. WS) does **not** bring down the others (DNS keeps running). This is how "stability" is achieved at the design level.

### 4.4 DNS — Chain of Responsibility

```mermaid
flowchart LR
  Q[DNS query] --> V[ValidateFilter<br/>QDCOUNT=1, valid name] --> N6[NT6AllowFilter<br/>absolute exemption] --> DOH[DoHCanaryFilter<br/>use-application-dns.net → NXDOMAIN] --> BL[PolicyDomainFilter<br/>suffix trie + category] --> SS[SafeSearchRewrite<br/>CNAME forcesafesearch] --> C[CacheFilter<br/>TTL] --> U[UpstreamResolver<br/>UDP→TCP when TC=1]
```

```python
class DnsFilter(ABC):
    @abstractmethod
    async def handle(self, q: DnsQuery, nxt: Callable[[DnsQuery], Awaitable[DnsAnswer]]) -> DnsAnswer: ...
```

Adding a filter (e.g. "homework time: education domains only") = writing 1 `HomeworkFilter` class and registering it in the pipeline through configuration — the **Open/Closed Principle**.

**Profile snapshot and pass-through on a shared PC (T-084).** The proxy, the adapter DNS and the Windows DNS cache are machine-wide, so the proxy cannot tell which user asked. `DnsGuard` therefore reads one **immutable snapshot** per query (`child_id`, `policy_id`, rules, SafeSearch mode, `filtering_enabled`, `reporting_enabled`) that follows the **active console profile**. On every profile or rule change the snapshot is replaced atomically, the proxy cache is cleared (its generation also guards the reply, not only the cache write: if the generation changed while the upstream answered, the answer is not cached and the client gets `SERVFAIL` so a UDP or TCP client retries under the new snapshot) and the Windows resolver cache is flushed (`SystemDnsConfigurator.flush()`). In **pass-through** (parent account, unresolved identity, `SUSPENDED_NO_UI`) only validation and plain forwarding run: no policy filter, no SafeSearch rewrite, no DoH canary, no events; the listeners never stop. Machine-wide settings (adapter DNS, firewall rules, browser DoH policy) do not change at a switch, so for the parent the browser still shows "managed" and direct DNS tools such as `nslookup … 8.8.8.8` stay blocked. Limits (stated in the report): a service, an updater or a background session is judged by the active child's rules; a browser may keep an earlier address or an open HTTP/2 or QUIC connection (application caches are not flushed); DNS alone cannot show who visited a site, so DNS reports on a shared PC are an approximation. Details: spec `docs/specs/T-084.md` D2.

### 4.5 Other patterns and where they are used

| Pattern | Where | Benefit |
|---------|-------|---------|
| **Repository** | `PolicyRepo`, `EventRepo`, `AuditRepo` (server); `OutboxRepo` (agent) | Swap SQLite ↔ PostgreSQL; repos always take `owner_id` → anti-IDOR at the query layer |
| **Command** | Remote commands `LockNow`, `Unlock`, `AddMinutes(15)`, `PurgeData`, `RefreshPolicy` | Every command has `cmd_id`, signature, ack, idempotency, audit |
| **Strategy** | `OfflinePolicyStrategy` (Degraded-safe / FailOpen / FailClosed); `BlockResponseStrategy` (NXDOMAIN / 0.0.0.0) | Change the PDD §7 decision via configuration |
| **Adapter** | `platform/windows/*` vs `platform/fake/*` | Test the whole agent on Linux CI |
| **Outbox** | The agent writes events to SQLite first, sends later | No data loss while offline |
| **Unit of Work** | `async with uow:` on the server | Write policy + audit in 1 transaction |
| **Factory / Registry** | `RuleRegistry`, `CommandRegistry` | Add rule/command types without editing a switch-case |
| **Facade** | `TrayBridge` hides the named pipe | The UI knows nothing about IPC |
| **Observer (i18n)** | `Translator.on_change` → `retranslate()` of every tray window; HTMX swap on the dashboard | Switch language at runtime without restarting (F6.2) |
| **Dependency Injection** | `main.py` composition root (manual or `svcs`) | Every dependency passed through the constructor → easy to mock |

`agent.db` (SQLite WAL) holds only the event outbox (T-014). Counters, status and the policy cache live in small JSON files written by atomic replace (`state.json`, `status.json`, the policy cache file; per child since T-084: `policies/<child_id>.json` + `.floor`, a `state.json` entry per child, `rule_changes/<child_id>.jsonl`).

### 4.6 Important ports (interfaces)

```python
class Clock(Protocol):
    def monotonic(self) -> float: ...  # cannot be adjusted, resets on reboot
    def trusted_now(self) -> datetime: ...  # time corrected against the server


class ProcessMonitor(Protocol):
    kind: str  # "wmi" | "poll" | "fake", reported as health detail monitor=<kind>

    def events(self) -> AsyncIterator[ProcessStart]: ...  # ProcessStart(pid, name, create_time, session_id, user)
    def running(self) -> list[ProcessStart]: ...
    def exe_path(self, pid: int, create_time: float) -> Path | None: ...
    def terminate(self, pid: int, create_time: float) -> bool: ...
    def healthy(self) -> bool: ...


class SessionController(Protocol):  # implemented by the tray
    async def lock(self, reason: Decision) -> None: ...
    async def notify(self, msg: ChildMessage) -> None: ...


class SystemDnsConfigurator(Protocol):
    def point_all_adapters_to_loopback(self) -> None: ...  # IPv4 127.0.0.1 + IPv6 ::1
    def restore(self) -> None: ...  # on uninstall
    def flush(self) -> None: ...  # clear the Windows DNS client cache (also on every profile switch, T-084); raises on failure, DnsGuard logs and retries


class SecretStore(Protocol):  # DPAPI (agent) / env (server)
    def load(self, name: str) -> bytes | None: ...  # None when nothing is stored
    def save(self, name: str, value: bytes) -> None: ...  # replaces the old value in one atomic step
    def delete(self, name: str) -> None: ...  # deleting a missing value is not an error


# The DPAPI adapter wraps its failures in SecretStoreError(code), defined next to the port in
# platform/ports.py so that store/ and modules/ can catch it without importing platform/windows/. The code
# is fixed text and never holds a secret value or a path. SyncClient turns it into the health code
# `sync_secret_unavailable`. Other adapters need not use it: an invalid name raises ValueError, and the
# development file store (devkit, never packaged) lets an OSError through, which sync reports as offline.
```

`SessionInfo` (`platform/session_signals.py`, Windows adapter `WtsSessionInfo`, fake in `platform/fake/`) is the port the gate and the profile resolver read. T-084 extends it instead of adding a parallel port: `active_console_sid()` (`WTSGetActiveConsoleSessionId` → `WTSQueryUserToken` → `GetTokenInformation(TokenUser)`; the result is a SID string, or "unresolved" for no console session `0xFFFFFFFF`, a failed lookup, or a session in transition; the adapter never reads `profiles.json` — the pure-Python `ProfileResolver` turns a SID into a mapped child or a "confirmed unmapped" account) and `user_session_count()` (to log the non-personal warning `concurrent_user_sessions_detected`).

`create_time` is the defence against PID reuse: Windows hands a finished process's PID to a new process, so a process is ended only if the PID still has the creation time that was evaluated. `SystemPathGuard` protects an image under `%SystemRoot%` only when a trusted account (SYSTEM, Administrators, TrustedInstaller) owns the file, read through the `FileOwnerReader` port; a copy made by the child in a writable folder such as `C:\Windows\Temp` is owned by the child, so it is not immortal, and an unreadable owner keeps the image protected (fail closed).

## 5. Data model (server)

```mermaid
erDiagram
  PARENT ||--o{ CHILD : "has"
  PARENT ||--o{ DEVICE : "owns"
  CHILD ||--o{ DEVICE_PROFILE : "uses"
  DEVICE ||--o{ DEVICE_PROFILE : "serves"
  DEVICE ||--o{ DEVICE_REMOVAL : "cleans up"
  CHILD ||--o{ POLICY : "applies"
  DEVICE ||--o{ USAGE_EVENT : "sends"
  CHILD ||--o{ CHILD_REQUEST : "sends"
  DEVICE ||--o{ CHILD_REQUEST : "relays"
  CHILD ||--o{ ENROLL_CODE : "pairs"
  DEVICE ||--o{ COMMAND : "receives"
  CHILD ||--o{ COMMAND : "targets"
  PARENT ||--o{ COMMAND : "sends"
  PARENT ||--o{ AUDIT_LOG : "performs"
  PARENT ||--o{ SESSION : "logs in"
  PARENT ||--o{ RECOVERY_CODE : "has"
  DEVICE ||--o{ REFRESH_TOKEN : "owns"
  CHILD ||--o{ DAILY_ROLLUP : "aggregates"

  PARENT {
    uuid id PK
    text locale "vi|en"
    text email_enc "AES-GCM"
    text email_hash "HMAC lookup"
    text account_name_enc "AES-GCM, name shown to the child (NT4)"
    text pw_hash "argon2id"
    text totp_secret_enc "NULL = off"
    ts totp_enabled_at
    int totp_last_step
    int totp_failures
    ts totp_locked_until
    int failed_logins
    ts locked_until
    text role
  }
  CHILD {
    uuid id PK
    uuid parent_id FK
    text display_name_enc
    text birth_year_enc "AES-GCM, T-051"
    text age_preset
  }
  DEVICE {
    uuid id PK
    uuid parent_id FK "owner (T-084; replaces child_id)"
    text fingerprint_hash
    bytes agent_pubkey
    text hostname_enc
    ts last_seen
    text agent_version
    json last_flags
    text status "active|revoked"
  }
  DEVICE_PROFILE {
    uuid device_id PK "FK"
    uuid child_id PK "FK"
    ts created_at
    int last_policy_version "per child and PC (T-094)"
    int pc_number "number of the child's PC, unique per child (T-095)"
  }
  DEVICE_REMOVAL {
    uuid device_id PK "FK"
    uuid child_id PK "no FK: outlives the child (T-094)"
    ts created_at
    uuid last_cmd_id "last deprovision sent"
    ts last_issued_at "NULL together with last_cmd_id"
    ts rejected_at "wait 1 h after a refusal"
    ts done_at
  }
  ENROLL_CODE {
    text code_hash PK "SHA-256"
    uuid child_id FK
    ts created_at
    ts expires_at "10 min"
    ts used_at "single use"
  }
  POLICY {
    uuid id PK
    uuid child_id FK
    int version
    json body
    bytes signature
    text kid "signing key id"
    ts issued_at
    ts expires_at
    uuid created_by
  }
  USAGE_EVENT {
    uuid eid PK "idempotency"
    ts ts
    uuid device_id FK
    uuid child_id FK
    text type
    text subject
    int duration_sec
    uuid policy_id
  }
  CHILD_REQUEST {
    uuid eid PK "idempotency"
    uuid child_id FK
    uuid device_id FK
    text kind "more_time|wrong_block"
    text subject
    int minutes
    text reason "homework|unfinished|other"
    text status "pending|approved|rejected"
    ts created_at
    ts decided_at
    text decision_code "by_parent|expired, NULL while pending (T-048)"
    uuid cmd_id FK "command that carried the answer (T-048)"
    uuid notice_cmd_id FK "the one not_delivered follow-up (T-048)"
  }
  COMMAND {
    uuid id PK
    uuid device_id FK
    uuid child_id FK "inside the signed body (T-084)"
    text kind
    json args
    uuid created_by FK "issuer (NT4)"
    text actor_display_enc "sender's name, encrypted; NULL for system commands (T-044)"
    ts created_at
    ts not_after "created_at + 5 minutes (T-044); 12 h for request_decided (T-048)"
    ts acked_at
    text status
    text result "done | rejected, NULL until acked (T-044)"
    text code "reason code, e.g. gate_closed (T-044)"
  }
  AUDIT_LOG {
    int seq PK
    ts ts
    uuid actor_id
    text actor_role
    text ip
    text action
    text target
    json old_value
    json new_value
    bytes prev_hash
    bytes hash
  }
  SESSION {
    text id_hash PK
    uuid parent_id FK
    ts expires_at
    text csrf_secret
    bool mfa_pending "waits for the code, 5 min"
  }
  RECOVERY_CODE {
    text code_hash PK "SHA-256, deleted once used"
    uuid parent_id FK
  }
  REFRESH_TOKEN {
    text token_hash PK
    uuid device_id FK
    uuid family_id
    ts expires_at
    bool used
  }
  DAILY_ROLLUP {
    uuid child_id
    date day
    text subject
    text type
    int total_sec
    int count
  }
```

Design notes:

- **`usage_event.eid`** is the idempotency key (UUIDv7 generated by the agent, time-ordered) with `UNIQUE` → `INSERT … ON CONFLICT DO NOTHING`. It is transport metadata, not personal data — explained in `PRIVACY.md`.
- **`child_request.eid`** is also generated by the agent (UUIDv7): if a flaky network makes the agent resend `POST /requests`, the primary key collides → no second request is created. `device_id` tells which device receives the `add_minutes` command when the parent approves; `device_id` comes from the access token, never from the body, and `child_id` must belong to `device_profile` of that device (T-084), otherwise the request is rejected.
- **Child requests (T-048):** a partial unique index allows at most one pending `more_time` per child (a second one → 409 `request_pending`), and at most 20 pending `wrong_block` reports are kept. A pending request ends after 30 minutes (`more_time`) or 24 hours (`wrong_block`): the server checks it again at decision time, and a worker sweeps every `OGK_REQUEST_SWEEP_SEC`, setting `status = rejected`, `decision_code = expired` and sending a system `request_decided`. `decision_code` (`by_parent`/`expired`) tells who closed the request; `cmd_id` points at the command that carried the answer and `notice_cmd_id` at the single `not_delivered` follow-up. Every decision is a conditional `UPDATE … WHERE status = 'pending'`, so the parent and the worker can never both close a request.
- **Time:** every timestamp column is stored in UTC (type `UTCDateTime`: SQLite stores no time zone, so writes are always converted to UTC, reads always carry `tzinfo=UTC`, and naive datetimes are rejected).
- **Tables beyond the original diagram:** `enroll_code` (pairing code, stored only as a hash, valid 10 minutes, single use — §7.1) and `policy.kid` (signing key id, so the agent picks the right key during key rotation).
- **Who set the rule / who sent the command (NT4):** `command.created_by` records the issuer (NULL = system, or the account was deleted). The child only ever sees the **display name** the parent chose (`parent.account_name_enc`, e.g. "Mẹ", AES-GCM encrypted like `child.display_name_enc`) — never the email or the id. That name is also the source of `set_by.display` in the policy (§6.2).
- **Indexes:** `usage_event(child_id, ts)`, `daily_rollup(child_id, day)`; the dashboard reads from `daily_rollup` (precomputed every 5 minutes) → fast and cheap.
- **What the rollup expects from event producers (T-041).** `daily_rollup` sums `duration_sec` and counts rows per `(local day, type, subject)`, the day taken in the policy's time zone from `ts`. The report reads `app_stop` seconds as time used (the day tile and the week chart), `domain_query` seconds as the top sites, and the number of `blocked_app` + `blocked_domain` rows as the block count. So a producer (the agent's outbox, T-014) must: (1) put the **start** of the bucket in `ts`; (2) never let one event cross midnight in the policy's time zone: split it there, or the whole duration lands on the day of `ts`; (3) remember that a block count is the number of recorded events, so the repeats the agent suppresses are not counted. Time used is the sum over every PC of the child, while the agent enforces the quota per PC, so the dashboard must label it as total device time (SV-UI). No agent emits `app_stop` or `domain_query` yet, so `has_app_data` and `has_web_data` stay `false` with real agents until SV-Client adds them.
- **Append-only audit + hash chain:** `hash = SHA256(prev_hash || canonical(row))` — modifying one row in the middle breaks the chain → detected (Integrity). Append-only is enforced in the database (T-047): `BEFORE UPDATE` / `BEFORE DELETE` triggers refuse with "audit_log is append-only" (since T-046 the `DELETE` trigger lets a row go once it is older than 364 days by the database clock, for the 1-year retention below); SQLite connections run `PRAGMA recursive_triggers=ON` so `INSERT OR REPLACE` cannot bypass them; PostgreSQL also gets a `BEFORE TRUNCATE` trigger. Index `audit_log(target, seq)` serves the audit page (keyset paging by `seq`).
- **Retention (T-046):** `RetentionWorker` runs `ApplyRetention` every hour (`OGK_RETENTION_SEC`, default 3600, `0` = off). Each step deletes in batches of 5 000 rows, one transaction each with a 20 ms pause, at most 20 batches per step and round (a step still full makes the next round run at once), so heartbeats and uploads get SQLite's write lock in between. Steps, in order: unfinished history deletions (`child.history_clearing_since`); events with `ts` older than 90 days; `daily_rollup` rows whose UTC `day` is older than 90 days; `child_request` 90 days after `created_at`; policy versions replaced more than 90 days ago (the latest version always stays); commands 30 days after `created_at`; `device_removal` rows that are done; expired sessions, refresh tokens, and pairing codes 24 hours after expiry; `erase_accounts`, finishing the erasure of a marked account's personal data (one step per transaction, `account.data_erased`; T-125); `accounts`, deleting the row of an account whose personal data is erased and that has no active device (one account per transaction, `account.deleted`); last, audit rows older than 365 days, oldest first, followed by one chained `audit.retention_pruned` row `{through_seq, through_hash, rows}` (the newest row always stays, so the anchor always links to a row). `verify_chain` then starts at the first remaining row, whose `prev_hash` must equal the anchor's `through_hash`. One failing step is logged (`retention_step_failed`) and the others still run; a round logs one line of counts only when it deleted something.
- **Many-to-many child ↔ device (T-084).** One child can use several PCs and one PC can serve several children (`device_profile`). A device is owned by a parent (`device.parent_id`), so deleting a child removes that child's binding and data, never the shared PC or a sibling's data. Rule (repository, optionally a composite FK): `child.parent_id = device.parent_id`; at most 3 profiles per device (spec T-084 D9; the heartbeat grows with it). The mapping *Windows account → child* is **not** in this model: it exists only on the PC. The `child-view` actor becomes `Actor(role="child-view", device_id, allowed_child_ids)`, so a child's tray never reads a sibling's report.
- **`command.child_id`** is part of the signed body. `purge` is re-signed on delivery from its `history_purge` row (T-046), so an offline PC still receives it however long it was away; deleting the child deletes its pending commands (an offline PC then notices the removal from the heartbeat).
- **Deletion on request (T-046):** one short transaction marks the child (`child.history_clearing_since`), deletes its `daily_rollup` and `child_request` rows, opens a `history_purge` row (PK `device_id, child_id`, both `ON DELETE CASCADE`; the last `cmd_id`/`issued_at`, `rejected_at`) for every active device that has a `device_profile` for the child, and appends `child.history_deleted`. The `usage_event` rows then go in batches of 5 000, one transaction each; the last batch clears the mark, and the retention job finishes a deletion that stopped midway. Ingest refuses a child's rows while the mark is set or while that device's `history_purge` row exists (both sides lock the device row first, so PostgreSQL serialises them); the rollup skips a marked child and, under a lock on the child row, any child whose `child.history_deleted` row is newer than the start of its read. The child, its signed policy and the binding stay. Four outcomes stay distinct: delete the child, delete a device, unbind, clear history (spec T-084 D5).
- **Deleting a child (T-111):** transaction 1 locks the child row, then its PCs, removes the child from each PC (`device_removal` row, signed `deprovision`, `device.profile_unbound` row), deletes the unused pairing codes, marks the history as being deleted and appends `child.history_deleted` with `devices` = 0; the events then go in batches as above; the last transaction detaches a PC paired meanwhile, appends `child.deleted` and deletes the `child` row, which cascades through every table of the child. `device_removal` and `audit_log` have no foreign key to `child`, so they stay: an offline PC gets its `deprovision` when it reconnects, except an idle PC silent for 30 days (revoked, its removal rows deleted). If it stops midway, the child stays listed without PCs and sending the request again finishes it. Ingest reads the bindings again inside its write transaction, so a batch uploaded at the same moment is `rejected` instead of breaking the foreign key.
- **Account deletion (T-046, T-125):** the parent (`POST /auth/delete-account`) and the operator (`ogk_admin delete-account --yes`) share one flow. *Close* (`close_account`, one transaction): set `parent.deletion_requested_at`, delete the sessions, unused pairing codes and live mail links, remove every child from every PC (`device_removal` + signed `deprovision`), mark the histories as being deleted, append `account.deletion_requested`. A marked account cannot log in, and the session insert's compare-and-set also requires the mark to be unset. *Erase* (`erase_step`, many short transactions, right after the answer): child by child, the events in batches of 5 000 and then the `child` row (cascade), then the personal columns of `parent` are emptied (`email_hash` gets a random value, so the old email is free again) together with `device.hostname_enc`, and `account.data_erased` is appended. The state is in the database only, so the retention step `erase_accounts` goes on wherever it stopped (with `OGK_RETENTION_SEC=0` nothing does). *Remove*: the `accounts` step deletes the `parent` and `device` rows once no PC is active. The `device` rows must stay until then: a PC that is off cleans up only on a signed `deprovision`, never on a `401` (spec T-084 D10.2).

## 6. API contract (v1)

Prefix `/api/v1`. Errors follow **RFC 9457 Problem Details** (`application/problem+json`). Every agent request carries `Authorization: Bearer <access>` and the header `X-OGK-Agent: 1.0.0`.

| Method | Path | Caller | Description | Status codes |
|--------|------|--------|-------|--------|
| GET | `/login` (web page, no `/api/v1` prefix) | Anonymous | Issues a pre-session CSRF token (purpose `login`), sets the `__Host-ogk_pre` cookie and returns the token in `LoginVM.csrf_token` for `<meta name="csrf-token">` (T-050; page `login.html` from T-025). With a live session it redirects to the checked `?next=` (T-104) | 200 / 303 / 429 |
| GET | `/`, `/children/{cid}/today`, `/week`, `/schedule`, `/rules`, `/audit` (web pages, no `/api/v1` prefix) | Parent | The real dashboard pages (T-104, `web/pages.py`). `/audit` is the audit log page, 50 rows per page, `?before_seq=` opens older rows (T-123). Read only: the page's scripts call `/api/v1` for every write. `?day=` and `?week=` (`YYYY-MM-DD`, clamped to the 90 days kept) choose a day or a Sunday–Saturday week in the child's time zone. `Cache-Control: no-store`. Errors are HTML pages, not `problem+json` | 200 / 303 (`/` to the first child; without a session to `/login?next=`, which accepts only these pages) / 404 (not your child, malformed id) / 429 |
| GET | `/children` (no `/api/v1` prefix) | Parent | The "Child profiles" page (T-095): the children, each child's PCs with their number, the PCs still cleaning up, the accepted birth years and the current `consent_version`. Answers `ProfilesPageVM` as JSON until SV-UI adds the template. Read only, `Cache-Control: no-store`; `/login?next=` accepts this page too | 200 / 303 (no session) / 429 |
| GET | `/children/{cid}/requests-panel` (HTML) | Parent | The rendered list of pending requests; the script loads it only when its poll of `GET /api/v1/children/{cid}/requests` shows a changed list (T-104) | 200 / 303 / 404 / 429 |
| GET | `/children/{cid}/picker?section=` (HTML) | Parent | The rendered child picker with each child's number of waiting requests; the script loads it every 30 s while the page is visible (T-127) | 200 / 303 / 404 / 429 |
| POST | `/web/prefs/locale` | Parent + the session's CSRF token + `Origin`; or the pre-session CSRF token of an anonymous page, signed in or not | Switch the dashboard language: the `ogk_lang` cookie (T-072) and, only with the session's token, `parent.locale` (T-104). Not audited | 200 / 303 / 403 / 422 / 429 |
| GET, POST | `/web/demo/*` | None | Fixture pages that save nothing. They exist only with `OGK_ENV=dev` (T-104) | 200 / 404 |
| POST | `/auth/login` | Parent (no session yet) + pre-session CSRF + `Origin` | `{email, password}` → 200 `{}` + a 12-hour `__Host-ogk_sid` cookie. The 10/min/IP bucket, `Origin` and the login-page token are checked **before the body is read**. An unknown email, a wrong password and a non-`parent` account all get the same 401. 5 failures in a row → locked for 15 minutes; the 5th failure and every attempt during the lock answer 423, even with the right password (the lock is checked again in the statement that creates the session) (T-050). With TOTP on: 200 `{"mfa_required": true}` + the 5-minute `__Host-ogk_mfa` cookie and **no** `__Host-ogk_sid` (T-099) | 200 / 401 `invalid_credentials` / 403 `csrf_failed` / 422 / 423 `account_locked` (+ `Retry-After`) / 429 (10/min/IP) / 503 `server_busy` (+ `Retry-After: 5`, when 16 password hashes already wait, T-085) |
| POST | `/auth/login/code` | Parent (waiting for the code) + pre-session CSRF (purpose `login-code`) + `Origin` | `{code}`: a 6-digit TOTP code or a 16-character recovery code → 200 `{}` + a **new** 12-hour `__Host-ogk_sid`, `__Host-ogk_mfa` cleared. Shares the login bucket; the bucket, `Origin` and the token are checked **before the body is read**. Codes of the current 30-second step ±1, each accepted once. 5 wrong codes in a row → this step is locked for 15 minutes, with its own counter (T-099) | 200 / 401 `mfa_code_invalid`, `mfa_session_expired` / 403 `csrf_failed` / 422 / 423 `account_locked` (+ `Retry-After`) / 429 |
| POST | `/auth/totp/setup` | Parent + CSRF | `{password}` → `{secret, otpauth_uri, qr_path, qr_size}`; nothing is written to the database, the secret waits in RAM for 10 minutes, per session (T-099) | 200 / 401 / 403 `wrong_password` / 409 `totp_already_enabled` / 422 / 423 / 429 / 503 `server_busy` |
| POST | `/auth/totp/enable` | Parent + CSRF | `{code}` → `{recovery_codes: [10 codes]}`, shown only now; turns TOTP on, ends every **other** session, audit `account.totp_enabled` (T-099) | 200 / 401 / 403 `mfa_code_invalid` / 409 `totp_setup_expired`, `totp_already_enabled` / 422 / 429 |
| POST | `/auth/totp/disable` | Parent + CSRF | `{password, code}` → TOTP off, recovery codes deleted, every other session ended, audit `account.totp_disabled` (T-099) | 204 / 401 / 403 `wrong_password`, `mfa_code_invalid` / 409 `totp_not_enabled` / 422 / 423 / 429 / 503 `server_busy` |
| POST | `/auth/totp/recovery-codes` | Parent + CSRF | `{password, code}` → `{recovery_codes: [10 codes]}`; the old set stops working, audit `account.recovery_codes_renewed` (T-099) | 200 / as for `disable` |
| POST | `/auth/change-password` | Parent + CSRF | `{current_password, new_password}` → replaces the password hash, keeps the current session, ends every **other** session and every unused pairing code, keeps TOTP and the device tokens, audit `account.password_changed`; sends the notice mail when SMTP is configured and is not Gmail (T-114) | 204 / 401 / 403 `wrong_password` / 422 `password_length`, `password_same` / 423 / 429 (10/hour/account) / 503 `server_busy` |
| POST | `/auth/delete-account` | Parent + CSRF | `{password, code?}` → closes the account and erases the family's data (T-125, §5); `code` is required when TOTP is on. It cannot be undone. The `deprovision` commands are pushed after the commit and the data is erased after the answer; sends the notice mail when SMTP is configured and is not Gmail | 202 without a body, session cookie cleared / 401 / 403 `wrong_password`, `mfa_code_invalid`, `csrf_failed` / 422 / 423 / 429 (5/hour/account) / 503 `server_busy` |
| GET | `/security` (web page, no `/api/v1` prefix) | Parent | `SecurityVM`: whether TOTP is on, since when, how many recovery codes are left; JSON until SV-UI builds the page (T-099) | 200 / 401 |
| GET | `/auth/session` | Parent | `{account_name, locale, csrf_token}`; the dashboard sends `csrf_token` back in `X-CSRF-Token` on every write (T-050) | 200 / 401 `not_authenticated` |
| POST | `/auth/logout` | Parent + CSRF | Deletes the session server-side and clears the cookie (`Max-Age=0`) | 204 / 401 / 403 |
| GET | `/register`, `/complete-signup` (web pages, no `/api/v1` prefix) | Anonymous | Email page (with a hidden trap field) and the page to choose the display name and password; set the pre-session CSRF cookie `__Host-ogk_pre`. The signup token is after `#` in the link, so it is never sent to the server (T-085) | 200 / 404 (registration closed or SMTP not configured) |
| POST | `/auth/register` | Anonymous + pre-session CSRF | `{email, consent_accepted, locale?, homepage}` → `consent_accepted` must be `true`, otherwise 422; it is recorded in the `parent.registered` audit row when the account is created (T-123); the answer is always the same and touches no database; the lookup and the mail run in the background: if the email has no account, no live link and the quotas allow it (3 mails per address, 50 mails per day), mails a single-use link valid 15 minutes. A filled `homepage` trap field, or a submit less than 2 s after the page was served, is dropped silently (T-085) | 202 / 403 / 404 (closed) / 422 / 429 (10/hour/IP) |
| POST | `/auth/register/confirm` | Anonymous + pre-session CSRF | `{token, password, account_name}` → creates the parent account from the proven email, new session cookie (T-085) | 201 / 400 `signup_link_invalid` / 403 / 404 / 422 / 429 (10/min/IP) / 503 `server_busy` |
| GET | `/forgot-password`, `/reset-password` (web pages) | Anonymous | Email page and new-password page; set the pre-session CSRF cookie. The token is after `#` in the link, so it is never sent to the server (T-085) | 200 / 404 (SMTP not configured) |
| POST | `/auth/password-reset/request` | Anonymous + pre-session CSRF | `{email, homepage}` → the answer is always the same and touches no database; the account lookup and the mail run in the background: if an account exists, has no live link and the quotas allow it (20 mails per account, 100 mails per day), mails a single-use link valid 5 minutes; same trap field and time trap as the registration page (T-085) | 202 / 403 / 404 / 422 / 429 (5/min/IP) |
| POST | `/auth/password-reset/confirm` | Anonymous + pre-session CSRF | `{token, new_password}` → replaces the password hash, clears only the password lockout (TOTP is kept), destroys every session and every unused pairing code of the account, keeps the device tokens (T-085) | 200 / 400 `reset_link_invalid` (also for a malformed token) / 403 / 404 / 422 / 429 (10/min/IP) / 503 `server_busy` |
| POST | `/enroll-codes` | Parent + CSRF | `{child_id, consent_version, child_consent_confirmed}` → `{code: "XXXX-XXXX", expires_at}`: an 8-character code (Crockford Base32), valid 10 minutes, single use. `consent_version` is the label of the `PRIVACY.md` the server is using; audit `device.enroll_code_issued` (parent, IP, `consent_version`, `child_consent_confirmed`, no code) in the same transaction (T-050, T-123) | 201 / 401 / 403 / 404 (not this parent's child) / 409 `consent_outdated` / 422 (`child_consent_required` without the confirmation, for a child of any age) |
| POST | `/enroll` | Agent | Exchange the code for `device_id` + tokens + the policy-signing public key (`server_pubkey`, `kid`) + `server_time`; creates the device (owner = the code's parent) and its first `device_profile` | 201 / 404 (unknown code) / 409 (already used) / 410 (expired) / 422 / 429 (5/min/IP, `Retry-After`) |
| POST | `/children` | Parent + CSRF | Create a child profile `{display_name, birth_year, child_consent_confirmed?}` → `{child_id, age_preset}` and a signed policy v1 (the parent's name in `set_by`); `parent_id` comes from the session. `display_name` is 1–32 characters after NFC, with no control characters; age 3–17 counted from the server's year; preset 6–11, 12–15, otherwise `custom`; audit `child.created` without the name or birth year (T-084, T-050). For age 6–11 the v1 already carries the 6–11 preset (see `POST /children/{cid}/preset`) and one extra audit row `policy.preset_applied` (T-032). A child aged 7 or older (by the server's year) needs `child_consent_confirmed: true`, recorded in `child.created` (T-123) | 201 / 401 / 403 / 409 `child_limit` (at most 10 children) / 422 (`child_consent_required` without the confirmation) |
| POST | `/devices/{did}/profiles` | Agent (device Bearer) | Bind another child to this PC (`{did}` must be the authenticated device, else 404 and the code stays unused) with a single-use code (same parent, within the per-device cap) → `{child_id}`; the policy is fetched afterwards with `GET /policy?child_id=` (T-084) | 201 / 200 (already bound) / 401 / 404 (unknown code or other family) / 409 (`enroll_code_used`, `profile_limit` with `limit`, `device_idle`: the PC has no child left and must be paired again) / 410 / 422 / 429 (5 per minute per device) |
| DELETE | `/devices/{did}/profiles/{cid}` | Parent + CSRF | Unbind the child from the PC and record a `device_removal(did, cid)` row; the PC then receives a signed `deprovision` for that child and deletes that child's local data. Unbinding the PC's **last** child leaves the device **idle** (active, zero bindings); it is revoked after the PC reports every `deprovision` done, or after 30 days without a heartbeat (spec T-084 §3.10, D10.2; T-094). 404 for a device that is not yours, revoked, or a child that is not bound to it (also: already unbound) | 204 / 401 / 403 / 404 / 422 / 429 |
| POST | `/token/refresh` | Agent | Rotate the refresh token (reuse detected → revoke the whole family + the device); every token failure = 401 `invalid_refresh` | 200 / 401 / 422 |
| POST | `/heartbeat` | Agent | Status + `policy_version` → `latest_version`, `pending_commands`, `server_time`. With several bound profiles it also carries `active_child_id` and `policy_versions` and the response `latest_policy_versions` (T-084, §6.1) | 200 |
| GET | `/policy?child_id=<cid>` | Agent | Signed policy of one child; supports `If-None-Match`. With `child_id` the tag is `ETag: "<child_id>:v<n>"`; without it `ETag: "v<n>"`, the form the agent already sends, and the two forms never match each other. `child_id` may be omitted only when exactly one child is bound; several bound and none given → 400 `child_id_required`. A child that is not bound to this device (or has no policy yet) → 404 `no_policy`; this check runs **before** `If-None-Match`, so a `304` never confirms the version of an unbound child | 200 / 304 / 400 / 404 / 422 |
| POST | `/events:batch` | Agent | ≤ 500 events, plain JSON or gzip (`Content-Encoding: gzip`; body ≤ 256 KiB on the wire, like every route, and ≤ 512 KiB once inflated). Idempotent by `eid`; returns `{accepted, duplicate, rejected}`, three lists of `eid`s (`rejected` = stored nowhere, do not resend: a child not bound to this device, or a `ts` more than 10 min ahead of server time or older than 90 days). `device_id` is taken from the token, not the body. 429 `rate_limited` (10/min/device, burst 10) or `event_quota_exceeded` (20 000 accepted events per device per UTC day) | 200 / 400 / 401 / 413 / 415 / 422 / 429 |
| POST | `/commands/{id}/ack` | Agent | Report the outcome: body `{result: done or rejected, code: "^[a-z_]{0,32}$"}`. **Always 204**, also for an unknown id, another device's or an already acked one (only the caller's own row changes, the first answer wins; reveals nothing, T-044 D4). An id that is no stored command may be a `deprovision`: it closes that removal of the caller's PC, and the last `done` of an idle PC revokes it (T-094). 30/min per device | 204 / 422 / 429 |
| POST | `/requests` | Agent (on behalf of the child) | Ask for time / report a wrong block (T-048): body `{eid, child_id, kind: more_time\|wrong_block, subject?, minutes?, reason?}` (`extra="forbid"`; `more_time`: `minutes` 1–240 and `reason` `homework\|unfinished\|other`, no `subject`; `wrong_block`: `subject` a lower-case host name with a dot or an `.exe` name, ≤ 253 characters, no `minutes`/`reason`). `device_id` comes from the token; `child_id` must be bound to the device. Idempotent by `eid`: a resend from the same device with the same fields → 200 with the current state. Answer `{status: pending\|approved\|rejected, minutes?, reason_code?}`, `Cache-Control: no-store`. At most one pending `more_time` per child and 20 pending reports. 6 in a row, then 6/min per device | 201 (new) / 200 (resend) / 401 / 404 `child_not_bound` / 409 `request_pending` \| `too_many_pending` \| `eid_conflict` / 422 / 429 |
| GET | `/notices?child_id=<cid>&limit=<n>` | Agent (on behalf of the child) | The server's notices for a child bound to this PC (T-108, NT5): at most 50 (`limit` 1–50, default 50), newest first. Three codes only: `device.clock_tamper_detected` and `device.event_quota_exceeded` of **this PC only**, from the time the child was bound to it; `device.profile_unbound` of that child. Answer `{entries: [{ts, action_code}]}`, with no `seq`, IP, name, PC id or old/new value; `entries` is always there, empty when there is nothing. `child_id` may be omitted when exactly one child is bound. `Cache-Control: no-store`, no `ETag`; an unknown or repeated parameter is refused. 3 in a row, then 6/min per device | 200 / 400 `child_id_required` / 401 / 404 `child_not_bound` / 422 / 429 |
| GET | `/children/{cid}/report/today` | Parent | Day report (T-041): `ChildTodayVM` — time used (`app_stop` only) against today's quota (`quota_sec` is `null` when the child has no policy, `0` when the parent set 0 minutes, T-112), top 10 apps and web sites with their category, number of blocks, pending requests (≤ 21), devices. Read from `daily_rollup`, **updated about every 5 minutes**: the agent flushes its `app_stop` rows every 5 minutes (T-103), so the time used and the application list can trail the child's PC by up to 5 minutes plus the upload with the next heartbeat (≤ 60 s) and one rollup round (≤ 5 minutes), more while a PC is offline. The web site list is normally sent once an hour. The quota is enforced on the PC, not from this tile. `Cache-Control: no-store`. `has_app_data`/`has_web_data` = false when that kind of data has not arrived. `day`, `max_day`, `is_today` say which day is shown; this route is always today (T-104). | 200 / 401 / 404 (not 403, same body as an unknown id) / 429 |
| GET | `/children/{cid}/report/week` | Parent | Week report (T-041): `WeekVM` — the 7 local days ending today, seconds per day and per category (all six categories always present); `max_day` = the child's local today (T-104). `Cache-Control: no-store` | 200 / 401 / 404 / 429 |
| GET | `/children/{cid}/requests` | Parent | Pending requests of the child, oldest first (≤ 21: 20 reports + 1 `more_time`, T-048): `{"items": [RequestVM]}` with an `ETag`; `If-None-Match` → 304. `Cache-Control: no-store`, so the browser keeps no copy: the dashboard script (`requests_panel.js`, T-104) keeps the tag and sends it itself. Polled every 3 s while the page is visible (T-048 D7) | 200 / 304 / 401 / 404 / 429 |
| POST | `/children/{cid}/requests/{rid}/decision` | Parent + CSRF | Body `{decision: approved\|rejected}` (T-048). An approved `more_time` → signed `add_minutes {minutes, request_id}` to the PC that sent it (exactly the minutes asked, 5-minute life); any other outcome → signed `request_decided` (§6.1). Approving a `wrong_block` also adds an `allow` rule for that domain or app in the same transaction (new signed policy version, then WS `refresh_policy`). Audit `request.approved` / `request.rejected`. The same decision again → 200 with the stored `cmd_id`, nothing re-sent. A request past its expiry (30 min `more_time`, 24 h `wrong_block`) is closed at once, even before the sweep runs | 200 `{status, cmd_id, pushed}` (`cmd_id` null for a reject when the PC is gone) / 401 / 403 / 404 / 409 `request_closed` (+ `request_status`) \| `device_unavailable` \| `rule_limit_reached` / 422 / 429 |
| PUT | `/children/{cid}/policy` | Parent + CSRF | Edit the quotas and the 7×48 schedule: body `{base_version, quota_min{weekday,weekend}, schedule{weekday,weekend}}` (strict integers 0–1440; each grid exactly 56 base64 characters). The server builds a new version from the latest one (everything else carried over), signs it with the policy key, audits each changed group (`policy.quota_updated`, `policy.schedule_updated`) in the same transaction, then pushes WS `refresh_policy` after the commit (T-044; until then the agent gets it by heartbeat within ≤ 60 s). `base_version` = the version the page holds (0 if the child has no policy yet); settings already equal to those in force, including a retry after a lost 200 → 200 `changed:false`, nothing written. Only 7 of the 14 grid rows count (Mon–Fri are read from the `weekday` grid, Sat–Sun from the `weekend` grid, as the agent does), so a request that differs only in the other 7 rows is also 200 `changed:false` | 200 `{version, changed}` / 401 `not_authenticated` / 403 `csrf_failed` / 404 / 409 `policy_conflict` (+ `current_version`) / 422 / 429 (`Retry-After`) |
| POST | `/devices/{did}/commands` | Parent + CSRF | Urgent command: body `{child_id, kind: lock, unlock or add_minutes, minutes?}`; `child_id` must be bound to the device (T-084). `minutes` 1–240: required for `add_minutes`, optional for `unlock` (length of the override of a closed schedule slot, default 15), forbidden for `lock`. The sender's name comes from the session, never from the body. A command lives 5 minutes. At most 5 commands in a row, then 1 per 30 s per device | 202 `{cmd_id, not_after, pushed}` / 404 / 422 / 429 |
| GET | `/devices/{did}/commands/{cmd_id}` | Parent | Command state: `{cmd_id, kind, status: pending, acked or expired, result, code, created_at, acked_at, not_after}`; `expired` is computed once `not_after` passed without an ack. Codes only, no text (T-044) | 200 / 404 |
| POST | `/children/{cid}/preset` | Parent + CSRF | Apply the age preset `{base_version, preset: "6-11"}`: the six category verdicts and budgets (education allow; entertainment limit 60 min; games limit 45 min; social and adult block; uncategorized allow), then the rows of `data/categories.csv` the policy does not have yet (a rule the parent already has is never overwritten, a `block`/`limit` row on the NT6 allowlist is skipped). One new signed version; audit rows for the changed categories and budgets plus **one** `policy.preset_applied` (counts only). Applying it again → 200 `changed:false` | 200 `{version, changed}` / 401 / 403 / 404 / 409 `policy_conflict` / 422 / 429 |
| PUT | `/children/{cid}/categories/{category}` | Parent + CSRF | Body `{verdict: allow\|block\|limit, budget_min: 0–1440 \| null}`; `category` is one of the six of F2.4; `null` removes the budget. No `base_version`: applied on the latest version, so two tabs never overwrite each other's row | 200 `{version, changed}` / 401 / 403 / 404 / 422 / 429 |
| PUT, DELETE | `/children/{cid}/domains/{suffix}` | Parent + CSRF | Add or replace (body `{category, verdict}`) or remove the rule of one domain suffix. The suffix is lower-cased without its trailing dot, ASCII only (punycode), at least two labels (never a whole TLD). `block`/`limit` on an NT6 domain or under one → 422 `nt6_protected`; the parent's own rules are capped at 500 | 200 `{version, changed}` / 401 / 403 / 404 / 409 `rule_limit_reached` / 422 / 429 |
| PUT, DELETE | `/children/{cid}/apps/by-hash/{sha256}`, `/children/{cid}/apps/by-name/{exe}` | Parent + CSRF | Add or replace (body `{name, category, verdict}` for a hash, `{category, verdict}` for a name) or remove an app rule. A hash rule wins on the PC; a name rule is the second layer when the app is updated. The parent's own app rules are capped at 200 | 200 `{version, changed}` / 401 / 403 / 404 / 409 `rule_limit_reached` / 422 / 429 |
| PUT | `/children/{cid}/safesearch` | Parent + CSRF | Body `{level: strict\|moderate\|off}` | 200 `{version, changed}` / 401 / 403 / 404 / 422 / 429 |
| GET | `/children/{cid}/audit` | Parent (the child's PC uses `GET /notices`, T-108) | The change log about the child, newest first: rows whose target is `child:<cid>` or any PC of the family (removed PCs and a sibling's PCs included: a PC belongs to the family, T-084). Query `limit` (1–100, default 50) and `before_seq` (≥ 1, the `next_before_seq` of the previous page; keyset paging). Answer `AuditPageVM` (contract B): `entries` (`seq`, `ts` in the policy's time zone, `actor_role`, `actor_display` = the owner's name or `null`, `action_code`, `target` = the child's name or `""` for a PC, `ip`, `old_summary`, `new_summary` without the CLI operator's name or the token `family_id`), `chain_valid` (the shown rows hash correctly and link to the rows just before and after them in `seq`), `next_before_seq`. `Cache-Control: no-store`; unknown query parameters refused (T-047) | 200 / 401 / 404 (not this parent's child) / 422 / 429 |
| GET | `/children/{cid}/export` | Parent | Download one child's data (T-125): the JSON file `ogk-export-<date>.json`, `no-store`. Keys, in order: `format` (`ogk-child-export/1`), `exported_at`, `child`, `devices`, `policy`, `policy_versions`, `requests`, `commands`, `daily_totals`, `events`, `audit`, `complete`. Streamed in pages of 1 000 rows (audit 100), without `Content-Length`; a file is whole only when it ends with `"complete": true` (`false` when an audit row was altered in the database). `child.data_exported` is written before the first byte | 200 / 401 / 404 / 422 / 429 (5/hour and 1 at a time per account) |
| DELETE | `/children/{cid}/data` | Parent + CSRF | Delete all of the child's history (events, daily totals, requests; T-046); no body. The `purge` commands are pushed after the first commit, then the events are deleted in batches (§7.5) | 202 `{devices}` (PCs sent a `purge`) / 401 / 403 `csrf_failed` / 404 / 422 / 429 |
| DELETE | `/children/{cid}` | Parent + CSRF | Delete a child's profile for good (T-111, §5); no body. The child is removed from every PC; the `deprovision` commands are pushed after the first commit (otherwise the heartbeat brings them). Sending it again after it finished gives 404 | 202 `{devices}` (PCs the child was removed from) / 401 / 403 `csrf_failed` / 404 / 422 / 429 |
| WS | `/ws/agent` | Agent | Urgent command channel. Access token in the `Authorization` header, checked **before** `accept()` (a refusal is HTTP 403, no 101). Authenticated at the handshake only, not closed when the token expires. Close codes: `4000` replaced by a newer connection of the same device, `4403` device revoked, `1008` the agent sent data (it never should), `1013` too slow, `1012` sent by Uvicorn when the server stops. 6 connects/min per device (T-044) | 101 / 403 |

**Parent routes (T-050):** authenticated by the `__Host-ogk_sid` cookie and never by a Bearer token; agent routes use a Bearer token and have no CSRF check (04 §6). The `current_parent` dependency loads an unexpired session, takes one token from the **per-session** bucket (60/min), and for every method except GET/HEAD/OPTIONS checks `X-CSRF-Token` against the session's secret and `Origin` (or `Referer`) against `OGK_PUBLIC_ORIGIN`, else 403 `csrf_failed`. Before reading the body, the parent API allows 300 requests per minute per IP (IPv6 counted per /64). Every route answers 413 `payload_too_large` when the body exceeds `OGK_MAX_BODY_BYTES`.

### 6.1 Example payloads

**Heartbeat request** (≈ 250 bytes of JSON):

```json
{
  "device_id": "0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a",
  "agent_version": "1.0.0",
  "policy_version": 41,
  "state": "ACTIVE",
  "used_today_sec": 3120,
  "budget_used": {"games": 1800},
  "outbox_len": 0,
  "mono_uptime_sec": 18234,
  "wall_clock_skew_sec": -2,
  "flags": []
}
```

`flags` accepts only `clock_tamper`, `tls_pin_mismatch`, `policy_expired`, `tray_unavailable`, `policy_invalid`, `policy_cache_error`, `state_corrupt`, `state_tampered`; at most 16, no duplicates. `budget_used` has at most 64 categories. The server stores only `policy_version`, `agent_version` and `flags` (overwritten, `PRIVACY.md`); the other fields are validated, then dropped.

**Heartbeat response:**

```json
{"server_time": "2026-10-27T09:15:02Z", "latest_policy_version": 42,
 "pending_commands": []}
```

**Heartbeat with several bound profiles (T-084).** A device with one profile sends exactly the payload above. With several, the request adds two fields (≈ 400 bytes for two profiles) and the response one:

```json
{"device_id": "0192f0c4-…", "policy_version": 41,
 "active_child_id": "0192aaa1-0000-7000-8000-00000000a001",
 "policy_versions": {"0192aaa1-0000-7000-8000-00000000a001": 41, "0192bbb2-0000-7000-8000-00000000b002": 7},
 "state": "ACTIVE", "used_today_sec": 3120, "…": "…"}
```

```json
{"server_time": "2026-10-27T09:15:02Z", "latest_policy_version": 42,
 "latest_policy_versions": {"0192aaa1-…": 42, "0192bbb2-…": 7},
 "pending_commands": [], "next_heartbeat_sec": 60}
```

`policy_version` / `latest_policy_version` keep meaning "the active child's version" and are `0` when no mapped child is active. `state`, `used_today_sec` and `budget_used` refer to `active_child_id`. `latest_policy_versions` is also the authoritative list of bound profiles: an unbinding is noticed when a child disappears from it. A PC that has ever had a second profile keeps sending the map, even with one profile left, and the server then always answers with the map (also when it has one entry); a child missing from the map only pauses that child's policy fetches and uploads. Local data is erased only by a **signed** `deprovision` command for that child (in `pending_commands`, also for a PC that never had a second profile), which the server re-signs at every delivery from its `device_removal` row until the PC reports `done`; the agent writes a local tombstone first, and when no profile is left it stops enforcing (as at uninstall). When the last profile is unbound the device becomes idle and is revoked once every removal is done. Every response carries `contract: 2`; the agent sends the map only after seeing it, and falls back to the scalar heartbeat if an older server answers `422`, erasing nothing. A `401` never erases anything: the server gives the same `401` for an expired or reused refresh token and after a restored backup, so the agent only stops syncing, keeps enforcing the cached policies and follows Degraded-safe after `expires_at` (spec T-084 §3.10, D10.2); a PC that was offline during a deletion still gets the `deprovision` on reconnect, because the `device_removal` row survives the deletion of the child. Each extra profile adds 84 bytes per beat (see `03 §10.3`); no field carries usage of other PCs, the quota is counted per PC.

**Command (pushed over WS, signed envelope):**

```json
{"body": {"cmd_id": "0192f0d1-…", "kind": "add_minutes", "args": {"minutes": 15},
          "device_id": "0192f0c4-…", "child_id": "0192aaa1-…", "actor_display": "Mẹ",
          "issued_at": "2026-10-27T09:16:10Z", "not_after": "2026-10-27T09:21:10Z"},
 "alg": "Ed25519", "kid": "srv-2026-10", "sig": "base64(sign(JCS(body)))"}
```

`actor_display` is the display name of the parent who sent the command (NT4), taken from the session and signed; the server trims it and cuts it to at most 64 characters, and leaves the field out for a blank name, because the agent drops the whole command when the name is invalid. System commands (`refresh_policy`, `purge`) have none. `unlock` may carry `args.minutes`. `child_id` is required for `lock`, `unlock` and `add_minutes` (without it the agent drops the command as `malformed`) and optional for `refresh_policy` and `purge`; the server always signs it, and the agent refuses a command for another child with `wrong_child`.

**Answer to a child's request (T-048):** an approved `more_time` is an `add_minutes` that also carries `"request_id": "<eid>"`. Every other outcome is a `request_decided`:

```json
{"body": {"cmd_id": "0192f0e2-…", "kind": "request_decided",
          "args": {"request_id": "0192f0d9-…", "decision": "rejected", "reason_code": "by_parent"},
          "device_id": "0192f0c4-…", "child_id": "0192aaa1-…", "actor_display": "Mẹ",
          "issued_at": "2026-10-27T09:20:00Z", "not_after": "2026-10-27T21:20:00Z"},
 "alg": "Ed25519", "kid": "srv-2026-10", "sig": "base64(sign(JCS(body)))"}
```

`decision` is `approved` (an approved `wrong_block`; the rule itself arrives with the new policy) or `rejected`. `reason_code` is `by_parent`, `expired` (nobody answered in time; a system command without `actor_display`) or `not_delivered` (an approved `add_minutes` passed `not_after` + 2 minutes without an ack; sent once). The command lives 12 hours. `request_id` is allowed only on `add_minutes` and `request_decided`; `request_decided` needs `child_id`, `request_id` and `decision`, and takes no `minutes`. The agent stores the decision before acknowledging it and offers it on the next tray connection if needed. A linked `add_minutes` reports the minutes the meter granted. A refused grant reports `not_applied` to the tray.

The agent checks: valid signature, its own `device_id`, a `child_id` that is bound to this PC (T-084), `not_after` not passed (anti-replay), `cmd_id` not yet executed (idempotent) → execute for that child → `POST /commands/{id}/ack`. "Bound" means the agent's local profile set, never the server's map. `deprovision` is the one kind accepted for a child that is locally bound, listed in the clean-up tombstone, or already gone (the last two answer `done`); every other kind is still refused for a child that is not bound (spec T-084 §3.10).

**Delivering `deprovision` (T-094).** The server signs it from the `device_removal` row each time; it has no `actor_display` and no `minutes`, and `child_id` is required. It comes first in `pending_commands`; the WebSocket replay also picks it first (it counts first against the limit of 20 commands in all) but, like every replayed frame, sends it in `issued_at` order. After an unbinding, the commands still queued for that child (`lock`, `add_minutes`, …) are no longer delivered on either path. Until `not_after` (5 minutes) every path sends the same `cmd_id` and bytes; after that the next heartbeat mints a fresh `cmd_id` (a conditional update, so two concurrent heartbeats mint once); the replay never mints. A refused command is never sent again: after `rejected` + `expired` the next heartbeat mints at once; after any other code (`unknown_kind`, `malformed`, …) the next try waits 1 hour, and the wait ends when the heartbeat reports a new `agent_version` (the command the old version left unanswered is then re-minted at once, not counted as a refusal). A command that expires with no ack although a heartbeat carried it (the agent dropped it without reporting, e.g. a bad signature) counts as such a refusal; one the PC never received is re-minted at once.

**Delivering `purge` (T-046).** The same delivery rules, from the `history_purge` row: `purge` comes after `deprovision` and before the stored commands in `pending_commands` (all within `MAX_PENDING`), and the WebSocket replay sends a current one too. Same bytes until `not_after`, then a fresh `cmd_id`; after a refusal the next try waits 1 hour (an `expired` answer re-mints at once; a new `agent_version` ends the wait). One difference: a `purge` that expires unanswered is minted again at the next heartbeat instead of waiting, because its row also closes the child's uploads from that PC and a lost `done` must not hold them for an hour (net review I2). An ack `done` from that device for the current `cmd_id` deletes the row and reopens the uploads; unbinding the child from the PC or revoking the device deletes it too.

### 6.2 Signed policy format

```json
{
  "body": {
    "schema_version": 1,
    "policy_id": "0192…", "child_id": "0192…", "version": 42,
    "issued_at": "2026-10-27T09:00:00Z", "expires_at": "2026-11-03T09:00:00Z",
    "tz": "Asia/Ho_Chi_Minh",
    "quota_min": {"weekday": 90, "weekend": 150},
    "schedule": {"weekday": "base64(42 byte)", "weekend": "base64(42 byte)"},
    "budgets": [{"category": "games", "minutes": 45}, {"category": "education", "minutes": null}],
    "apps": [{"sha256": "ab12…", "name": "notepad.exe", "category": "tools", "verdict": "allow"}],
    "domains": [{"suffix": "example-game.test", "category": "games", "verdict": "limit"}],
    "category_verdicts": {"social": "block", "adult": "block", "uncategorized": "allow"},
    "safesearch": "strict",
    "set_by": {"display": "Mẹ", "at": "2026-10-12T20:31:00Z"}
  },
  "alg": "Ed25519",
  "kid": "srv-2026-10",
  "sig": "base64(sign(JCS(body)))"
}
```

- **JCS (RFC 8785)** canonicalizes the JSON before signing → same content = same bytes, regardless of key order/whitespace.
- The agent rejects it if: the signature is wrong, `kid` is not in the pinned key set, `version ≤ current_version` (anti-**rollback**), or `child_id` differs.
- **One policy per child (T-084).** The policy belongs to one child and is the same signed document on every PC that child uses; quota, schedule, budgets, apps and domains are therefore set once per child profile. The agent keeps `version` and the rollback floor **per child** and rejects a policy whose `child_id` is not bound to this PC. The body format is unchanged (`schema_version` stays 1).
- **The 7×48 schedule = 336 bits = 42 bytes** — small, compared with bit operations, only 56 characters in base64.
- `schema_version` is currently **1**. The agent rejects unknown fields in `body`, so a new field needs a higher `schema_version` and an agent parser change first. Server and agent share one model (`ogk_core.protocol.messages.PolicyBody`). `GET /policy` returns the stored signature as is, with `ETag` `"v<version>"`.

## 7. Protocol flows (mandatory specification in the report)

### 7.1 Pairing

1. The parent creates a code: the server generates 40 random bits (`secrets`) → 8 Crockford Base32 characters (no 0/O, 1/I confusion), stores the **hash** of the code, valid 10 minutes, single use.
2. Agent on first run: generates the device's Ed25519 key pair (private key protected by DPAPI machine scope), sends `{code, fingerprint_hash, agent_pubkey}`. Fingerprint = `SHA256(MachineGuid || install_salt)` — the raw MAC/serial is never sent (NT2).
3. Server: looks the code up by `SHA256(code)` (the plain code is never compared, so response times reveal nothing about it — this meets the "constant-time comparison" requirement, see spec T-011 §5), rate limit 5/minute/IP, creates the `device` (reinstall on the same machine → the old device is revoked, whichever family it belongs to: rare and accepted, see spec T-011 §8), returns `device_id`, `child_id`, `access` (15 minutes), `refresh` (30 days, rotating), the **policy-signing** public key + `kid` (pinned by the agent), and `server_time`. The policy is fetched right after with `GET /policy`. Records the audit entry `consent_recorded` (the consenting actor is the child's parent; who issued the code is recorded only from T-050). Every error is problem+json with a stable `code` (`enroll_code_not_found` / `enroll_code_used` / `enroll_code_expired` / `rate_limited`).
4. **Choose the Windows account (T-084, local only).** A local wizard on the PC (Administrator) lists the PC's **non-administrator Windows accounts** and the parent picks the child's account; the agent stores `SID → child_id` in `profiles.json`. Nothing about the account is sent to the server.
5. **Another child on the same PC (T-084):** the parent creates a code for that child; on the PC the wizard "Add a child profile" (Administrator) picks the account and takes the code; the agent calls `POST /devices/{did}/profiles {code}` with its device token. The server looks the code up by hash, checks that the child and the device belong to the same parent, inserts the `device_profile`, audits `consent_recorded` + `device.profile_bound` and returns `201 {child_id}`; the policy is then fetched with `GET /policy?child_id=`. Binding the same pair again is idempotent (a recreated Windows account has a new SID and is re-mapped with a fresh code). A fresh code for an already bound child returns 200, is used up and is audited as `consent_recorded` only.
6. **The same child on another PC (T-084):** a new code for the same child and a normal `/enroll` on the other PC.

Only `{code}`, `{child_id}` and the signed policy cross the network; no Windows account name or SID is ever sent. Reinstalling on a machine that is already paired revokes the old device as in step 3, in the same transaction that creates the new one, and the other children bound to it must be added again (spec T-084 D10.1).

### 7.2 60 s heartbeat and policy sync

```mermaid
sequenceDiagram
  participant A as Agent
  participant S as Server
  loop every 55 s ± 5 s (always ≤ 60 s)
    A->>S: POST /heartbeat {policy_version: 41, …}
    S-->>A: {latest_policy_version: 42, pending_commands: [...], server_time}
    alt version mismatch
      A->>S: GET /policy?child_id=An  (If-None-Match: "An:v41")
      S-->>A: 200 policy v42 (signed)
      A->>A: verify → activate → publish PolicyActivated
    end
    opt outbox not empty
      A->>S: POST /events:batch (gzip, ≤ 500)
      S-->>A: {accepted: [eid…], duplicate: [eid…]}
      A->>A: remove accepted eids from the outbox
    end
  end
```

With several profiles the heartbeat carries `policy_versions` and the response `latest_policy_versions` (§6.1); the agent fetches the policy of every child whose version differs. A policy for a child that is not active is verified and stored silently and is activated only when that child becomes active.

The nominal period is "60 s" but in practice it is **55 ± 5 s** so that the worst-case delay is still ≤ 60 s (F4.2). *Jitter* keeps many devices from sending at the same time (avoids the "thundering herd" — related to congestion, slide 3-108).

### 7.3 Urgent commands over WebSocket (≤ 5 s)

The agent **actively** opens a WSS connection to the server and keeps it open (the server cannot initiate a connection to the child's PC because it sits behind NAT — see the analysis in [`03 §6`](03_NETWORK_ANALYSIS.md)). A 25 s ping keeps the NAT mapping alive. The server authenticates only at the handshake (it does not close when the token expires, because the agent rotates its token only after an HTTP 401) and closes at once with `4403` when the device is revoked. When a parent saves the rules the server also pushes a signed `refresh_policy` command (5-minute life, not stored in the database, no `actor_display`, merged to at most one per 15 s per child) so the rules reach the PC in about a second. On disconnect → reconnect with exponential backoff and jitter (1, 2, 4, … up to 30 s), while the heartbeat drops to 10 s until the WS is back up → commands still arrive within an acceptable time.

**Commands are routed by child (T-084).** `lock` acts only if that child is the active one (otherwise the agent acknowledges it as not applicable); `unlock` and `add_minutes` act on that child's ledger even if another child is logged in; `refresh_policy` updates only that child's cache; `purge` (clear history) deletes only that child's outbox rows and local rollup cache; the binding, signed policy, rollback floor, today's quota counters and rule-change log stay. Removing a child from the PC is a different command, `deprovision` (signed, one child, re-signed at every delivery, §6.1): it deletes that child's policy, floor, counters, rule-change log, mapping and outbox rows, and when no profile is left the PC stops enforcing.

### 7.4 Offline mode and batch sync

- Every event is written to the `outbox` (SQLite, `synchronous=NORMAL` in WAL) **before** any further processing.
- When the network is back: send in batches ordered by `eid` (increasing UUIDv7). The server does `ON CONFLICT(eid) DO NOTHING` → resending any number of times never double-counts.
- Outbox limit of 50 000 events (~ 5 MB); when exceeded → aggregate `domain_query` per hour before dropping anything.

### 7.5 Data deletion

`DELETE /children/{cid}/data` → the server commits one short transaction (mark the child, delete its rollups and requests, open a `history_purge` row and mint a `purge` for each active device that has a `device_profile` for the child, audit `child.history_deleted` with no usage data), pushes each `purge` over the WebSocket, then deletes the child's events in batches of 5 000 (§5) and answers 202 `{devices}` → the agent clears **that child's** outbox rows and local rollup cache (the binding, signed policy, rollback floor, today's counters and rule-change log stay) → ack `done`, which deletes the `history_purge` row. Offline devices receive the command at the next heartbeat. Events still waiting in an old outbox must not recreate the data, so ingest refuses that child's rows per (device, child) until that device acknowledges the purge (`rejected` in the receipt, server reason `purge_pending`; the agent drops them); one offline PC never blocks the others (spec T-084 D5). Today's agent clears the whole outbox and ledger on a `purge`; deleting only that child's rows is SV-Client work (T-084).

### 7.6 Active profile on a shared PC (T-084)

```mermaid
sequenceDiagram
  participant W as Windows (WTS)
  participant R as ProfileResolver
  participant B as EventBus
  participant D as PolicyEngine / ScreenTimeMeter / AppGuard / DnsGuard
  W->>R: logon / logoff / lock / unlock / console connect / disconnect / resume
  R->>R: console session → WTSQueryUserToken → TokenUser SID → profiles.json
  alt mapped child
    R->>B: ActiveProfileChanged(An, resolved=true)
  else parent account (confirmed unmapped)
    R->>B: ActiveProfileChanged(None, resolved=true)
  else unresolved
    R->>B: ActiveProfileChanged(None, resolved=false)
  end
  B->>D: checkpoint the old child, load the new child's policy and counters,<br/>swap the DNS snapshot, clear and flush caches
```

| Event | Action |
|---|---|
| logon / console connect | resolve → `ActiveProfileChanged`; load that child's policy and counters; flush DNS caches |
| lock | pause counting, keep the binding |
| disconnect / logoff | checkpoint and pause that child's meter; cancel its grace timer |
| startup / resume | reconcile console session, lock state, SID and mapping before enforcing |
| unresolved (no console, token lookup failed) | pass-through, visible suspended state, retry |

The installer sets `HideFastUserSwitching=1` (disclosed, previous value restored on uninstall) so normally only one user session exists. It is a usability guardrail, not a security boundary (it may be ignored on Windows Home, and `tsdiscon`, RDP or an already open session still allow a second session); when the agent sees more than one user session it logs the non-personal warning `concurrent_user_sessions_detected`.

## 8. Extension guide (for future developers)

| Want to add | What to do | No need to modify |
|-----------|--------|---------------|
| A new rule type (e.g. "only learning apps 19:00–21:00") | `HomeworkRule(Rule)` class + register in `RuleRegistry` + new field in the policy body (bump `schema_version`) + dashboard form | `PolicyEngine`, `AppGuard` |
| A new urgent command | `Command` class + agent-side handler + dashboard button | `CommandChannel` |
| A new DNS filter | `DnsFilter` class + add to the pipeline config | `DnsServer`, upstream |
| A new tray screen | QML page + view-model listening to `TrayBridge`; strings added to `vi.json` + `en.json` | Service |
| A third language | Add `locales/xx.json`, add the code to `SUPPORTED`, plural rules in `check_i18n.py` | All code calling `t()` |
| Change the database | SQLAlchemy URL + run Alembic | Use cases |
| Another platform (Linux agent) | `platform/linux/*` implementing the Ports | `ogk_core`, modules |

## 9. Configuration, logging and observability

- **Configuration:** the agent reads `config.toml` with the standard-library `tomllib` and has no environment override, because a SYSTEM service has no safe environment path. The server uses `pydantic-settings`, sources: environment variables > `config.toml`. Server secrets only via files with mode 600, never committed: **two separate Ed25519 keys** — `OGK_TOKEN_KEY_FILE` + `OGK_TOKEN_KID` (signs access tokens, server-only) and `OGK_POLICY_KEY_FILE` + `OGK_POLICY_KID` (signs policies/commands, its public key is pinned by agents) — the server refuses to start if both are the same key or share a `kid`; plus `OGK_DATA_KEY_FILE` (exactly 32 random bytes, mode 600, the AES-256-GCM key of the `*_enc` columns; must differ from the lookup key; missing or unsafe → the server does not start, T-051) and `OGK_LOOKUP_KEY_FILE` (exactly 32 random bytes, mode 600, the HMAC key for email lookups; missing or unsafe → the server does not start, T-050). `OGK_ROLLUP_SEC` (default 300, `0` turns it off, max 3 600: the period of the `daily_rollup` aggregation for the report, T-041; the first round after a start recomputes 90 days, every 12th round 8 days (T-112), the others 2 days), `OGK_REQUEST_SWEEP_SEC` (default 60, `0` turns it off, max 3 600: the period of the child-request expiry sweep, T-048) and `OGK_LOG_LEVEL` (`DEBUG`/`INFO`/`WARNING`, default `INFO`) and `OGK_MAX_BODY_BYTES` (default 262 144) come from T-050. `OGK_DEMO_PASSWORD` is used only by the dev CLI `tools/dev_enroll_code.py` (which runs only with `OGK_ENV=dev`) and is not server configuration. Parent self-registration is controlled by `OGK_REGISTRATION` (`open` by default, or `closed`; T-085) and needs SMTP, because the email is proven first; the per-IP limit on signup requests is `OGK_SIGNUP_PER_IP_HOUR` (default 10 per hour); the server-wide mail quotas are `OGK_MAIL_QUOTA_SIGNUP_DAY` (50) and `OGK_MAIL_QUOTA_RESET_DAY` (100). Signup and password-reset mail use `OGK_SMTP_HOST`, `OGK_SMTP_PORT`, `OGK_SMTP_SECURITY` (`starttls`/`tls`; `none` only when `OGK_SMTP_HOST` is a literal loopback IP address, not a host name such as `localhost`; port 465 requires `tls`, port 587 requires `starttls`), `OGK_SMTP_USERNAME`, `OGK_SMTP_PASSWORD_FILE` (mode 600, ASCII text only), `OGK_SMTP_FROM` (a plain address such as `ogk@org.example`, no display name), `OGK_PUBLIC_ORIGIN` to build links and check `Origin` (required from T-050 because login checks `Origin`; a canonical origin, HTTPS except `127.0.0.1`, `::1` and `localhost` during development, validated at startup), `OGK_OPERATOR_CONTACT` (the operator's contact, printed in the "password changed" mail) and `OGK_MAIL_TIMEZONE` (time zone of times in mails, default `Asia/Ho_Chi_Minh`); without `OGK_SMTP_HOST` the forgot-password feature is off and registration is closed (T-085). The demo uses Gmail SMTP (`smtp.gmail.com:587`, `starttls`, an App Password of the team's dedicated account), the only third-party exception (`PRIVACY.md`); the fallback is a local sink on `127.0.0.1`. A background job does only the database work and hands its mail to a separate outbox (one task per mail, at most 100 waiting, at most 2 SMTP sessions at once), so no job waits for SMTP and the arrival time of a mail does not reveal which email has an account. The `signup_request` and `password_reset` rows are kept 24 hours (the mail quotas count them), then deleted by a worker that runs every hour (T-085; T-046 may fold it into the retention job).
- **Logging:** structlog JSON at level `OGK_LOG_LEVEL` (default `INFO`, so the per-heartbeat DEBUG line is not written); the server's `keep_allowed_keys` processor (`infra/logging_setup.py`, T-050) removes every key outside the allowlist, and a test fails if a server log call uses a key outside the list; agent logs in `C:\ProgramData\OGK\logs` (rotating 5 × 2 MB). The agent's `drop_private_keys` processor keeps only keys of a fixed allowlist (`ALLOWED_KEYS` in `service/logging_setup.py`); a test fails if a log call uses a key outside the list.
- **Metrics:** `/metrics` endpoint (Prometheus text, localhost only) — number of WS connections, command latency, average outbox size.
- **Health:** `/healthz` (alive), `/readyz` (signing keys loaded; the DB can be written and its schema is at the Alembic head the code expects — 503 until `alembic upgrade head` has run; every started worker is still running, T-124). The DB check is kept for 10 seconds, so a flood of calls does not hold the write lock. The 503 answer is always `not_ready`; the reason is only in the log. When a background job fails, the log has `error_class` (the exception's class name), never the error text.
