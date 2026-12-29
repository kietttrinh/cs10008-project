# 02 — Kiến trúc phần mềm

> Tài liệu trả lời **"xây như thế nào"**. Mỗi lựa chọn lớn có ADR trong [`adr/`](adr/). Nguyên tắc chủ đạo: **Hexagonal Architecture (Ports & Adapters) + OOP + SOLID** để (1) test được toàn bộ logic trên Linux/CI mà không cần Windows, (2) thay module (DB, UI, cơ chế chặn) không đụng tới nghiệp vụ, (3) thêm tính năng bằng cách *thêm lớp mới* thay vì *sửa lớp cũ*.

---

## 1. Bức tranh tổng thể (C4 – mức Container)

```mermaid
flowchart LR
  subgraph Child["Máy của trẻ — Windows 10/11"]
    direction TB
    SVC["ogk-service<br/>(Windows Service, LocalSystem, Session 0)<br/>Python 3.12 + asyncio"]
    TRAY["ogk-tray<br/>(PySide6, phiên người dùng)"]
    DB1[("agent.db<br/>SQLite WAL<br/>C:\ProgramData\OGK")]
    SVC <-- "Named pipe \\.\pipe\ogk<br/>JSON + length-prefix" --> TRAY
    SVC --- DB1
  end
  subgraph Server["Máy chủ — LAN/VPS"]
    direction TB
    CADDY["Caddy :443<br/>TLS 1.3, HTTP/2, HSTS"]
    API["ogk-server<br/>FastAPI + Uvicorn :8000 (127.0.0.1)"]
    WRK["Workers (asyncio tasks)<br/>retention, rollup, gia hạn policy"]
    DB2[("ogk.db SQLite WAL<br/>→ PostgreSQL khi scale")]
    CADDY --> API --> DB2
    WRK --> DB2
  end
  Parent["Trình duyệt phụ huynh<br/>(Dashboard HTMX)"] -- "HTTPS" --> CADDY
  SVC -- "HTTPS (REST) keep-alive<br/>heartbeat 60 s, events batch" --> CADDY
  SVC -- "WSS /ws/agent<br/>lệnh khẩn, ping 25 s" --> CADDY
  SVC -- "DNS UDP/TCP 53<br/>(chỉ service được phép)" --> UP["DNS resolver upstream<br/>(router / ISP)"]
```

**Vì sao chia thành 2 tiến trình ở máy trẻ?** Windows tách dịch vụ vào **Session 0** (Session 0 Isolation từ Vista): service *không thể* hiện cửa sổ, không gọi được `GetLastInputInfo` của người dùng, không gọi `LockWorkStation` thay người dùng. Vì vậy:

| Việc | Ai làm | Lý do |
|------|--------|-------|
| Đếm giờ, quyết định khóa, chặn app, DNS, đồng bộ server | **Service** (SYSTEM) | Trẻ không kill được (không phải Admin) |
| Hiện đồng hồ, toast, cửa sổ lý do, nút xin giờ, đo idle, gọi `LockWorkStation` | **Tray** (quyền user) | Chỉ tiến trình trong phiên người dùng mới làm được |
| Trẻ kill tray? | Service phát hiện mất kết nối pipe → khởi động lại tray bằng `CreateProcessAsUser` (token từ `WTSQueryUserToken`) → 3 lần thất bại → `SUSPENDED_NO_UI` (NT1: không có icon thì không cưỡng chế) và báo phụ huynh | Minh bạch, không "ẩn" |

**Nhiều trẻ trên một máy (T-084).** Service vẫn là một tiến trình cho mỗi máy. Service giữ ánh xạ cục bộ `tài khoản Windows (SID) → hồ sơ trẻ` trong `C:\ProgramData\OGK\profiles.json` (không bao giờ gửi lên server). Tray là một tiến trình **cho mỗi phiên tương tác**; service chỉ chấp nhận một tray sau khi tự suy ra phiên của tray đó từ hệ điều hành (`GetNamedPipeClientProcessId` → `ProcessIdToSessionId`), không bao giờ dựa vào con số do tray tự báo. Khi tài khoản đang hoạt động không có ánh xạ (tài khoản Administrator của phụ huynh), service không đếm giờ, không lọc và không đòi hỏi tray. Một trẻ cũng có thể dùng nhiều máy: quan hệ trẻ ↔ máy là nhiều-nhiều (§5).

## 2. Lựa chọn công nghệ (giữ, thay thế, lý do)

| Thành phần | Bản gốc | **Chọn** | Phương án khác | Lý do chọn |
|-----------|---------|----------|---------------|-----------|
| Ngôn ngữ | Python 3.11+ | **Python 3.12** | 3.13 | 3.12 ổn định với pywin32/PySide6/PyInstaller; asyncio TaskGroup |
| Quản lý gói | pip | **uv** (workspace) | Poetry | Nhanh, lockfile, monorepo nhiều package |
| Web framework | FastAPI | **FastAPI** + Pydantic v2 | Litestar | Chuẩn OpenAPI, WebSocket sẵn, async |
| ASGI server | Uvicorn | **Uvicorn** (`--workers 1`, `uvloop`, `httptools`) | Granian | Đơn giản; 1 worker vì WebSocket registry nằm trong RAM (xem §6.4) |
| TLS / reverse proxy | Uvicorn TLS | **Caddy 2** | nginx | TLS 1.3 mặc định, HTTP/2 + HTTP/3, CA nội bộ `tls internal`, cấu hình 10 dòng |
| ORM | SQLAlchemy | **SQLAlchemy 2.0 (async) + Alembic** | SQLModel | Migrations; đổi sang PostgreSQL chỉ đổi URL |
| CSDL | SQLite | **SQLite WAL** (lab) → PostgreSQL (prod) | — | WAL cho phép đọc song song khi ghi |
| Băm mật khẩu | passlib | **argon2-cffi** (Argon2id) | pwdlib | passlib bỏ bảo trì, lỗi với bcrypt ≥ 4.1 / Python 3.13 |
| Ký chính sách | HMAC | **Ed25519** (`cryptography`) | HMAC-SHA256 | Agent chỉ có public key → không giả được ([ADR-0002](adr/0002-ed25519-policy-signing.md)) |
| Token | JWT | **PASETO v4.local** hoặc JWT EdDSA (`pyjwt`) | — | Dùng JWT EdDSA cho quen thuộc; `aud`, `exp`, `jti` bắt buộc |
| Mã hóa trường | AES-GCM | **AES-256-GCM** (`cryptography`) | — | AEAD: vừa bảo mật vừa toàn vẹn |
| Rate limit | — | **Token bucket tự viết** trong middleware (hoặc `slowapi`) | Caddy rate-limit plugin | Không phụ thuộc Redis |
| TOTP | — | **pyotp**; mã QR: **segno** (Python thuần, vẽ ngay trên server) | — | Điểm cộng F5 |
| HTTP client (agent) | requests | **httpx** (HTTP/2, keep-alive, pinning qua `ssl.SSLContext`) | aiohttp | Async, HTTP/2, timeout chi tiết |
| WebSocket client | — | **websockets** ≥ 13 | — | Ping/pong tự động, backoff |
| DNS | — | **dnslib** (parse/build) + asyncio UDP/TCP server | dnspython | dnslib nhẹ, có sẵn cấu trúc RR để dựng phản hồi |
| Theo dõi tiến trình | psutil | **WMI `Win32_ProcessStartTrace`** (pywin32 COM) + psutil fallback | ETW (`pywintrace`) | Event-driven, CPU ≈ 0; ETW mạnh hơn nhưng phức tạp |
| Windows service | pywin32 | **pywin32** `win32serviceutil` | NSSM | Nhận `SESSIONCHANGE`, `POWEREVENT` từ SCM |
| Tray UI | — | **PySide6** (`QSystemTrayIcon`, QML nhẹ) | pystray + Tk (nhẹ hơn ~50 MB) | UI thân thiện trẻ em, animation, i18n |
| Dashboard | Jinja2 + HTMX | **Jinja2 + HTMX + Alpine.js + Chart.js**, CSS Pico/Tailwind CDN | React | Không build step, nhẹ trên điện thoại |
| Log | logging | **structlog** (JSON) | loguru | Log có cấu trúc, lọc PII tập trung |
| Đa ngôn ngữ | — | **Catalog JSON dùng chung + Babel (CLDR)** | gettext `.po` + Qt `.ts` | Một nguồn chuỗi cho tray + dashboard, đổi lúc chạy ([ADR-0005](adr/0005-i18n-json-catalog-babel.md), [08](08_I18N.md)) |
| Đóng gói agent | — | **PyInstaller** onedir + **Inno Setup** installer | Nuitka | Installer tạo service, ACL, firewall rule |
| Test | — | **pytest, pytest-asyncio, hypothesis, respx, dnspython (client test)** | — | Property-based test cho lịch 7×48 |
| Chất lượng | — | **ruff, mypy --strict (domain), pre-commit, GitHub Actions** | — | CI chạy cả `ubuntu-latest` và `windows-latest` |

## 3. Cấu trúc kho mã (monorepo, uv workspace)

```
ogk/
├── pyproject.toml                  # [tool.uv.workspace] members = ["packages/*", "apps/*"]
├── CLAUDE.md, .claude/             # Cấu hình Claude Code
├── packages/
│   └── ogk_core/                   # ★ Thuần Python, KHÔNG import Windows/FastAPI
│       ├── domain/                 # Entity, Value Object, quy tắc nghiệp vụ
│       │   ├── policy.py           # Policy, AppRule, DomainRule, Schedule(7x48), Budget
│       │   ├── events.py           # UsageEvent (7 trường), EventType (enum)
│       │   ├── screen_time.py      # UsageMeter, SessionState (State pattern)
│       │   ├── domain_matcher.py   # Trie hậu tố cho *.example.com
│       │   └── clock.py            # Port Clock (monotonic + trusted wall time)
│       ├── protocol/               # DTO dùng chung agent ↔ server (Pydantic, extra="forbid")
│       │   ├── messages.py         # Heartbeat, EventBatch, Command, Ack
│       │   └── canonical.py        # RFC 8785 JSON canonicalization
│       ├── crypto/                 # sign/verify Ed25519, AES-GCM helpers
│       ├── i18n/                   # Translator (Observer), negotiate(), render_decision(), Babel formatting
│       └── locales/                # vi.json (nguồn chuẩn), en.json
├── apps/
│   ├── server/
│   │   ├── ogk_server/
│   │   │   ├── api/                # FastAPI routers (adapter "driving")
│   │   │   ├── web/                # Dashboard (Jinja2 templates, HTMX partials)
│   │   │   ├── application/        # Use cases: PublishPolicy, IngestEvents, ApproveRequest…
│   │   │   ├── infra/              # SQLAlchemy repos, WS hub, rate limiter, mailer(off)
│   │   │   ├── workers/            # retention purge, daily rollup, gia hạn policy mỗi giờ
│   │   │   └── main.py             # composition root (DI)
│   │   ├── migrations/             # Alembic
│   │   └── tests/
│   └── agent/
│       ├── ogk_agent/
│       │   ├── service/            # Windows service host, supervisor
│       │   ├── modules/            # Mỗi module = 1 lớp Module (xem §4.3)
│       │   │   ├── policy_engine.py
│       │   │   ├── screen_time.py
│       │   │   ├── app_guard.py
│       │   │   ├── dns_guard/      # server.py, pipeline.py, filters/*.py, upstream.py
│       │   │   ├── sync_client.py  # REST + outbox
│       │   │   └── command_channel.py  # WebSocket
│       │   ├── platform/           # ★ Adapter Windows (win32, WMI, DPAPI, firewall)
│       │   │   ├── windows/…
│       │   │   └── fake/…          # Adapter giả để test trên Linux
│       │   ├── ipc/                # named pipe server/client, framing
│       │   └── store/              # SQLite local (policy cache, outbox)
│       ├── tray/                   # PySide6 app (chỉ UI + IPC client)
│       ├── installer/              # Inno Setup script, firewall/ACL scripts
│       └── tests/
├── data/
│   ├── categories.csv              # ≥ 200 mục, 6 nhóm
│   ├── test_domains.csv            # 60 miền: 20 giáo dục + 10 giải trí + 8 MXH + 7 game + 5 DoH + 10 mô phỏng
│   └── nt6_allowlist.json          # Miễn chặn vĩnh viễn (ký cùng bản phát hành)
├── tools/                          # latency_probe.py, clock_tamper_test.ps1, pcap labs
├── docs/                           # Tài liệu này
└── .github/workflows/ci.yml
```

**Ai giữ thư mục nào:** xem [`10_ASSIGNMENTS.md §1`](10_ASSIGNMENTS.md) (Client / Server / UI). Cây thư mục thực tế trong repo có thêm `web/viewmodels.py` (hợp đồng B) và `protocol/ipc.py` (hợp đồng A).

**Luật phụ thuộc (Dependency Rule):** `domain ← application ← adapters (api, infra, platform, ui)`. Mũi tên chỉ chiều *được phép import*. `ogk_core` không biết FastAPI, SQLAlchemy hay pywin32 tồn tại. Luật này được kiểm tra tự động bằng `import-linter` trong CI.

## 4. Thiết kế OOP

### 4.1 Domain model (dùng chung)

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

`Decision` luôn mang `reason_code` + `set_by` → đáp ứng **NT4** ngay ở tầng domain: *không thể* tạo quyết định chặn mà thiếu lý do.

`Decision` **không chứa câu văn**, chỉ mã + tham số (`reason_code`, `category`, `minutes`). Tray/dashboard dịch tại chỗ theo ngôn ngữ của người xem bằng `render_decision()` — xem [08 §2](08_I18N.md). Nhờ vậy cùng một lần chặn hiển thị tiếng Việt cho trẻ và tiếng Anh cho phụ huynh (F6.3, F6.4).

### 4.2 Bộ đếm giờ — State pattern

```mermaid
stateDiagram-v2
  [*] --> Idle
  Idle --> Active: có input & phiên mở khóa
  Active --> Idle: không input > 300 s / khóa màn hình / sleep
  Active --> Warning: còn ≤ 10/5/1 phút
  Warning --> Grace: quota = 0
  Grace --> Locked: sau 60 s
  Locked --> Active: override_granted / sang ô lịch mở / ngày mới
  Active --> Locked: lệnh khẩn "lock" / ô lịch đóng
  Warning --> Active: được cộng giờ
  Locked --> Locked: người dùng mở khóa → khóa lại ≤ 1 s
```

Lệnh khẩn `lock_now` có tính bền vững: nó đặt `parent_lock`, lưu trong `state.json`, và việc khóa được lặp lại cho đến khi có `unlock`, `add_time` hoặc sang ngày mới. Lệnh `unlock` trong lúc ô lịch đang đóng sẽ mở một ngoại lệ lịch đã lưu cho số phút được cấp; ngoại lệ này bị xóa ở ô lịch mở kế tiếp hoặc khi sang ngày mới.

Mỗi trạng thái là một lớp con `SessionState` với `on_tick()`, `on_input()`, `on_command()`. Thêm trạng thái mới (vd `Homework` — chỉ mở app học tập) = thêm 1 lớp, không sửa `if/else` khổng lồ.

### 4.3 Agent — Module + Event Bus (Observer) + Supervisor

```python
# ogk_agent/modules/base.py
class Module(ABC):
    """Mỗi chức năng của agent là một Module độc lập, giao tiếp qua EventBus."""

    name: ClassVar[str]

    def __init__(self, bus: EventBus, ctx: AgentContext) -> None: ...
    @abstractmethod
    async def start(self) -> None: ...  # đăng ký subscriber, mở socket…
    @abstractmethod
    async def stop(self) -> None: ...
    async def health(self) -> HealthReport: ...  # supervisor gọi mỗi 2 s (quá hạn 1 s)
```

| Module | Subscribe | Publish |
|--------|-----------|---------|
| `ProfileResolver` (T-084) | `SessionChanged`, `PowerEvent` | `ActiveProfileChanged(child_id \| None, resolved)` |
| `PolicyEngine` | `PolicyReceived`, `ActiveProfileChanged` (kích hoạt policy đã xác minh và cache của trẻ đó; không cần có lưu lượng mạng) | `PolicyActivated` (chỉ cho trẻ đang hoạt động), `PolicyRejected` |
| `ScreenTimeMeter` | `UserInput`, `SessionChanged`, `PowerEvent`, `CommandReceived`, `PolicyActivated`, `ActiveProfileChanged` | `QuotaWarning`, `LockRequested` |
| `AppGuard` | `PolicyActivated`, `BudgetsChanged`, `BudgetExhausted`, `ForegroundReported`, `TrayConnected`, `ActiveProfileChanged` (+ tiến trình mới từ port `ProcessMonitor`) | `AppBlocked` |
| `DnsGuard` | `PolicyActivated`, `BudgetsChanged`, `ActiveProfileChanged` | `BlockedDomain`, `DomainSeen` |
| `RuleChangeRecorder` (T-075) | `PolicyActivated`, `CommandReceived` | — (ghi nhật ký thay đổi luật của trẻ mà chính sách thuộc về) |
| `SyncClient` | `UsageEvent` (→ outbox) | `PolicyReceived`, `CommandReceived` |
| `CommandChannel` (WS) | — | `CommandReceived` |
| `TrayBridge` (IPC) | `QuotaWarning`, `Blocked*`, `LockRequested` | `UserInput`, `ChildRequest` |

`ActiveProfileChanged(child_id | None, resolved)` có ba kết quả (T-084) và chỉ được phát khi kết quả thay đổi:

- có `child_id`, `resolved = true`: trẻ đó đang ngồi trước máy; áp dụng luật và bộ đếm của trẻ.
- `None`, `resolved = true`: tài khoản đã xác nhận là không có ánh xạ (phụ huynh); không đếm, không chặn, không lọc và không yêu cầu tray.
- `None`, `resolved = false`: chưa xác định (không có phiên console, tra cứu thất bại hoặc không trả lời, bản đồ hồ sơ bị hỏng); pass-through, hiện rõ trạng thái tạm dừng trong khi bộ phân giải thử lại. Không bao giờ được coi là phụ huynh.

**Trạng thái theo từng trẻ (T-084).** `PolicyEngine` giữ một ô riêng cho mỗi trẻ (bộ xác minh, envelope đã cache, ngưỡng chống rollback, chính sách đang hoạt động): việc xác minh, tệp cache và ngưỡng chống rollback đều tính theo từng trẻ, nên An ở v10 và Minh ở v2 cùng tồn tại được, và một chính sách chỉ được kích hoạt (phát đi) khi trẻ của nó đang hoạt động. `ScreenTimeMeter` giữ một bộ đếm và một bộ ngân sách theo nhóm cho mỗi trẻ; khi rời một trẻ, nó lưu checkpoint các bộ đếm và hủy bộ hẹn giờ ân hạn của trẻ đó. `RuleChangeRecorder` giữ một nhật ký và một snapshot cho mỗi trẻ. Các sự kiện được gắn `child_id` tại thời điểm chúng được tạo ra. `TrayLost` mang theo id phiên của tray và `EnforcementGate` theo dõi tập các phiên tray đang kết nối, nên việc tray của một phiên nền đóng lại không làm dừng cưỡng chế của phiên đang hoạt động.

`ScreenTimeMeter` không phát `UsageEvent`. Các đợt khóa được bộ ghi outbox (T-014) chuyển thành sự kiện sử dụng loại `locked`. `AppGuard` cũng không phát `UsageEvent`: sự kiện sử dụng `blocked_app` do chính bộ ghi đó tạo từ `AppBlocked` (T-014, WP-E).

`Supervisor` khởi động module theo thứ tự phụ thuộc, gọi `health()` định kỳ, restart module chết với backoff — một module lỗi (vd WS) **không** kéo sập module khác (DNS vẫn chạy). Đây là cách đạt "ổn định" ở mức thiết kế.

### 4.4 DNS — Chain of Responsibility

```mermaid
flowchart LR
  Q[DNS query] --> V[ValidateFilter<br/>QDCOUNT=1, tên hợp lệ] --> N6[NT6AllowFilter<br/>miễn chặn tuyệt đối] --> DOH[DoHCanaryFilter<br/>use-application-dns.net → NXDOMAIN] --> BL[PolicyDomainFilter<br/>trie hậu tố + nhóm] --> SS[SafeSearchRewrite<br/>CNAME forcesafesearch] --> C[CacheFilter<br/>TTL] --> U[UpstreamResolver<br/>UDP→TCP khi TC=1]
```

```python
class DnsFilter(ABC):
    @abstractmethod
    async def handle(self, q: DnsQuery, nxt: Callable[[DnsQuery], Awaitable[DnsAnswer]]) -> DnsAnswer: ...
```

Thêm bộ lọc (vd "giờ làm bài: chỉ miền giáo dục") = viết 1 lớp `HomeworkFilter` và đăng ký vào pipeline bằng cấu hình — **Open/Closed Principle**.

**Snapshot hồ sơ và chế độ chuyển tiếp (pass-through) trên máy dùng chung (T-084).** Proxy, DNS của adapter và bộ nhớ đệm DNS của Windows đều áp dụng cho toàn máy, nên proxy không biết người dùng nào đã hỏi. Vì vậy `DnsGuard` đọc một **snapshot bất biến** cho mỗi truy vấn (`child_id`, `policy_id`, luật, chế độ SafeSearch, `filtering_enabled`, `reporting_enabled`) bám theo **hồ sơ đang dùng màn hình console**. Mỗi khi đổi hồ sơ hoặc luật, snapshot được thay thế nguyên tử, cache của proxy được xóa (thế hệ cache cũng bảo vệ cả câu trả lời, không chỉ lần ghi cache: nếu thế hệ đổi trong lúc upstream trả lời thì câu trả lời không được cache và client nhận `SERVFAIL`, để client UDP hoặc TCP thử lại theo snapshot mới) và cache của bộ phân giải Windows được flush (`SystemDnsConfigurator.flush()`). Ở chế độ **pass-through** (tài khoản phụ huynh, danh tính chưa xác định, `SUSPENDED_NO_UI`) chỉ chạy bước kiểm tra hợp lệ và chuyển tiếp thuần túy: không lọc theo chính sách, không ghi đè SafeSearch, không dùng canary DoH, không phát sự kiện; các listener không bao giờ dừng. Các thiết lập toàn máy (DNS của adapter, luật tường lửa, chính sách DoH của trình duyệt) không đổi khi chuyển hồ sơ, nên với phụ huynh trình duyệt vẫn hiện "được quản lý" và các công cụ DNS trực tiếp như `nslookup … 8.8.8.8` vẫn bị chặn. Giới hạn (nêu trong báo cáo): một service, một trình cập nhật hoặc một phiên nền bị đánh giá theo luật của trẻ đang hoạt động; trình duyệt có thể giữ địa chỉ cũ hoặc một kết nối HTTP/2 hay QUIC đang mở (cache của ứng dụng không được flush); chỉ riêng DNS không cho biết ai đã truy cập một trang, nên báo cáo DNS trên máy dùng chung chỉ là xấp xỉ. Chi tiết: spec `docs/specs/T-084.md` D2.

### 4.5 Các pattern khác và vị trí sử dụng

| Pattern | Ở đâu | Lợi ích |
|---------|-------|---------|
| **Repository** | `PolicyRepo`, `EventRepo`, `AuditRepo` (server); `OutboxRepo` (agent) | Đổi SQLite ↔ PostgreSQL; repo luôn nhận `owner_id` → chống IDOR ở tầng truy vấn |
| **Command** | Lệnh từ xa `LockNow`, `Unlock`, `AddMinutes(15)`, `PurgeData`, `RefreshPolicy` | Mỗi lệnh có `cmd_id`, ký, ack, idempotent, audit |
| **Strategy** | `OfflinePolicyStrategy` (Degraded-safe / FailOpen / FailClosed); `BlockResponseStrategy` (NXDOMAIN / 0.0.0.0) | Đổi quyết định §7 PDD bằng cấu hình |
| **Adapter** | `platform/windows/*` vs `platform/fake/*` | Test toàn bộ agent trên Linux CI |
| **Outbox** | Agent ghi sự kiện vào SQLite trước, gửi sau | Không mất dữ liệu khi offline |
| **Unit of Work** | `async with uow:` ở server | Ghi policy + audit trong 1 transaction |
| **Factory / Registry** | `RuleRegistry`, `CommandRegistry` | Thêm loại luật/lệnh không sửa switch-case |
| **Facade** | `TrayBridge` che named pipe | UI không biết IPC |
| **Observer (i18n)** | `Translator.on_change` → `retranslate()` của mọi cửa sổ tray; HTMX swap ở dashboard | Đổi ngôn ngữ lúc chạy không khởi động lại (F6.2) |
| **Dependency Injection** | `main.py` composition root (thủ công hoặc `svcs`) | Mọi phụ thuộc truyền qua constructor → mock dễ |

`agent.db` (SQLite WAL) chỉ chứa outbox sự kiện (T-014). Bộ đếm, trạng thái và bộ nhớ đệm chính sách nằm trong các tệp JSON nhỏ, ghi bằng thay thế nguyên tử (`state.json`, `status.json`, tệp cache chính sách; từ T-084 tính theo từng trẻ: `policies/<child_id>.json` + `.floor`, một mục `state.json` cho mỗi trẻ, `rule_changes/<child_id>.jsonl`).

### 4.6 Ports (interface) quan trọng

```python
class Clock(Protocol):
    def monotonic(self) -> float: ...  # không bị chỉnh, reset khi reboot
    def trusted_now(self) -> datetime: ...  # giờ đã hiệu chỉnh theo server


class ProcessMonitor(Protocol):
    kind: str  # "wmi" | "poll" | "fake", báo trong health là monitor=<kind>

    def events(self) -> AsyncIterator[ProcessStart]: ...  # ProcessStart(pid, name, create_time, session_id, user)
    def running(self) -> list[ProcessStart]: ...
    def exe_path(self, pid: int, create_time: float) -> Path | None: ...
    def terminate(self, pid: int, create_time: float) -> bool: ...
    def healthy(self) -> bool: ...


class SessionController(Protocol):  # do tray thực thi
    async def lock(self, reason: Decision) -> None: ...
    async def notify(self, msg: ChildMessage) -> None: ...


class SystemDnsConfigurator(Protocol):
    def point_all_adapters_to_loopback(self) -> None: ...  # IPv4 127.0.0.1 + IPv6 ::1
    def restore(self) -> None: ...  # khi gỡ cài đặt
    def flush(self) -> None: ...  # xóa cache DNS client của Windows (cũng gọi mỗi khi đổi hồ sơ, T-084); lỗi thì raise, DnsGuard ghi log và thử lại


class SecretStore(Protocol):  # DPAPI (agent) / env (server)
    def load(self, name: str) -> bytes | None: ...  # None khi chưa lưu gì
    def save(self, name: str, value: bytes) -> None: ...  # thay giá trị cũ trong một bước nguyên tử
    def delete(self, name: str) -> None: ...  # xóa giá trị không tồn tại không phải lỗi


# Adapter DPAPI bọc lỗi của nó trong SecretStoreError(code), được khai báo cạnh port trong
# platform/ports.py để store/ và modules/ bắt được mà không phải import platform/windows/. Mã là chuỗi cố
# định, không bao giờ chứa giá trị bí mật hay đường dẫn. SyncClient đổi nó thành mã sức khỏe
# `sync_secret_unavailable`. Adapter khác không bắt buộc dùng nó: tên không hợp lệ ném ValueError, còn kho
# tệp dùng khi phát triển (devkit, không đóng gói) để OSError đi qua và sync báo là offline.
```

`SessionInfo` (`platform/session_signals.py`, adapter Windows `WtsSessionInfo`, bản giả trong `platform/fake/`) là port mà gate và bộ phân giải hồ sơ cùng đọc. T-084 mở rộng nó thay vì thêm một port song song: `active_console_sid()` (`WTSGetActiveConsoleSessionId` → `WTSQueryUserToken` → `GetTokenInformation(TokenUser)`; kết quả là một chuỗi SID, hoặc "chưa xác định" khi không có phiên console `0xFFFFFFFF`, tra cứu thất bại, hoặc phiên đang chuyển trạng thái; adapter không bao giờ đọc `profiles.json` — `ProfileResolver` thuần Python mới biến SID thành một trẻ đã ánh xạ hoặc một tài khoản "đã xác nhận không có ánh xạ") và `user_session_count()` (để ghi log cảnh báo không chứa dữ liệu cá nhân `concurrent_user_sessions_detected`).

`create_time` là cách chống tái sử dụng PID: Windows giao PID của tiến trình đã kết thúc cho tiến trình mới, nên chỉ kết thúc tiến trình khi PID vẫn có đúng thời điểm tạo đã được đánh giá. `SystemPathGuard` chỉ bảo vệ file ảnh dưới `%SystemRoot%` khi một tài khoản tin cậy (SYSTEM, Administrators, TrustedInstaller) sở hữu file đó, đọc qua port `FileOwnerReader`; bản sao do trẻ tạo trong thư mục ghi được như `C:\Windows\Temp` thuộc về trẻ nên không "bất tử", và nếu không đọc được chủ sở hữu thì file vẫn được bảo vệ (an toàn khi lỗi).

## 5. Mô hình dữ liệu (server)

```mermaid
erDiagram
  PARENT ||--o{ CHILD : "có"
  PARENT ||--o{ DEVICE : "sở hữu"
  CHILD ||--o{ DEVICE_PROFILE : "dùng"
  DEVICE ||--o{ DEVICE_PROFILE : "phục vụ"
  DEVICE ||--o{ DEVICE_REMOVAL : "dọn dữ liệu"
  CHILD ||--o{ POLICY : "áp dụng"
  DEVICE ||--o{ USAGE_EVENT : "gửi"
  CHILD ||--o{ CHILD_REQUEST : "gửi"
  DEVICE ||--o{ CHILD_REQUEST : "chuyển"
  CHILD ||--o{ ENROLL_CODE : "ghép đôi"
  DEVICE ||--o{ COMMAND : "nhận"
  CHILD ||--o{ COMMAND : "nhắm tới"
  PARENT ||--o{ COMMAND : "gửi"
  PARENT ||--o{ AUDIT_LOG : "thực hiện"
  PARENT ||--o{ SESSION : "đăng nhập"
  PARENT ||--o{ RECOVERY_CODE : "có"
  DEVICE ||--o{ REFRESH_TOKEN : "sở hữu"
  CHILD ||--o{ DAILY_ROLLUP : "tổng hợp"

  PARENT {
    uuid id PK
    text locale "vi|en"
    text email_enc "AES-GCM"
    text email_hash "HMAC tra cứu"
    text account_name_enc "AES-GCM, tên hiển thị cho trẻ (NT4)"
    text pw_hash "argon2id"
    text totp_secret_enc "NULL = tắt"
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
    uuid parent_id FK "chủ sở hữu (T-084; thay child_id)"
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
    int last_policy_version "theo từng trẻ và máy (T-094)"
    int pc_number "số máy của trẻ, duy nhất theo trẻ (T-095)"
  }
  DEVICE_REMOVAL {
    uuid device_id PK "FK"
    uuid child_id PK "không FK: còn sau khi xóa trẻ (T-094)"
    ts created_at
    uuid last_cmd_id "lệnh deprovision gửi gần nhất"
    ts last_issued_at "NULL cùng lúc với last_cmd_id"
    ts rejected_at "chờ 1 giờ sau khi bị từ chối"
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
    text decision_code "by_parent|expired, NULL khi đang chờ (T-048)"
    uuid cmd_id FK "lệnh mang câu trả lời (T-048)"
    uuid notice_cmd_id FK "thông báo not_delivered duy nhất (T-048)"
  }
  COMMAND {
    uuid id PK
    uuid device_id FK
    uuid child_id FK "nằm trong body đã ký (T-084)"
    text kind
    json args
    uuid created_by FK "người gửi (NT4)"
    text actor_display_enc "tên người gửi, mã hóa; NULL với lệnh hệ thống (T-044)"
    ts created_at
    ts not_after "created_at + 5 phút (T-044); 12 giờ với request_decided (T-048)"
    ts acked_at
    text status
    text result "done | rejected, NULL tới khi ack (T-044)"
    text code "mã lý do, ví dụ gate_closed (T-044)"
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
    bool mfa_pending "chờ mã, 5 phút"
  }
  RECOVERY_CODE {
    text code_hash PK "SHA-256, dùng xong thì xóa"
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

Ghi chú thiết kế:

- **`usage_event.eid`** là khóa idempotency (UUIDv7 do agent sinh, có thứ tự thời gian) với `UNIQUE` → `INSERT … ON CONFLICT DO NOTHING`. Đây là metadata vận chuyển, không phải dữ liệu cá nhân — giải thích trong `PRIVACY.md`.
- **`child_request.eid`** cũng do agent sinh (UUIDv7): mạng chập chờn khiến agent gửi lại `POST /requests` thì trùng khóa chính → không tạo yêu cầu thứ hai. `device_id` cho biết gửi lệnh `add_minutes` tới máy nào khi phụ huynh duyệt; `device_id` lấy từ access token, không tin body, còn `child_id` phải thuộc `device_profile` của thiết bị đó (T-084), nếu không yêu cầu bị từ chối.
- **Yêu cầu của trẻ (T-048):** một chỉ mục unique có điều kiện cho phép tối đa một `more_time` đang chờ mỗi trẻ (cái thứ hai → 409 `request_pending`), và giữ tối đa 20 báo chặn nhầm `wrong_block` đang chờ. Yêu cầu đang chờ hết hạn sau 30 phút (`more_time`) hoặc 24 giờ (`wrong_block`): server kiểm tra lại lúc quyết định, và một worker quét mỗi `OGK_REQUEST_SWEEP_SEC`, đặt `status = rejected`, `decision_code = expired` và gửi một `request_decided` của hệ thống. `decision_code` (`by_parent`/`expired`) cho biết ai đóng yêu cầu; `cmd_id` trỏ tới lệnh mang câu trả lời, `notice_cmd_id` tới thông báo `not_delivered` duy nhất. Mọi quyết định là một `UPDATE … WHERE status = 'pending'` có điều kiện, nên phụ huynh và worker không bao giờ cùng đóng một yêu cầu.
- **Thời gian:** mọi cột thời gian lưu UTC (kiểu `UTCDateTime`: SQLite không lưu múi giờ nên khi ghi luôn đổi về UTC, khi đọc luôn có `tzinfo=UTC`, datetime không có múi giờ bị từ chối).
- **Bảng ngoài sơ đồ ban đầu:** `enroll_code` (mã ghép đôi, chỉ lưu băm, hạn 10 phút, dùng 1 lần — §7.1) và `policy.kid` (định danh khóa ký, để agent chọn đúng khóa khi xoay khóa).
- **Ai đặt luật / ai gửi lệnh (NT4):** `command.created_by` ghi người gửi lệnh (NULL = hệ thống, hoặc tài khoản đã bị xóa). Trẻ chỉ thấy **tên hiển thị** do phụ huynh tự đặt (`parent.account_name_enc`, ví dụ "Mẹ", mã hóa AES-GCM như `child.display_name_enc`) — không bao giờ thấy email hay id. Tên này cũng là nguồn của `set_by.display` trong policy (§6.2).
- **Chỉ mục:** `usage_event(child_id, ts)`, `daily_rollup(child_id, day)`; dashboard đọc từ `daily_rollup` (tính sẵn mỗi 5 phút) → nhanh, tiết kiệm.
- **Rollup cần gì từ bên phát sự kiện (T-041).** `daily_rollup` cộng `duration_sec` và đếm số dòng theo `(ngày địa phương, type, subject)`, ngày lấy từ `ts` theo múi giờ của luật. Báo cáo lấy số giây của `app_stop` làm thời gian đã dùng (ô hôm nay và biểu đồ tuần), số giây của `domain_query` làm top trang web, và số dòng `blocked_app` + `blocked_domain` làm số lần bị chặn. Vì vậy bên phát (outbox của agent, T-014) phải: (1) ghi **đầu** khoảng thời gian vào `ts`; (2) không để một sự kiện vượt qua nửa đêm theo múi giờ của luật: cắt đôi tại đó, nếu không toàn bộ thời lượng sẽ tính vào ngày của `ts`; (3) nhớ rằng số lần bị chặn là số sự kiện đã ghi, nên các lần lặp mà agent bỏ qua sẽ không được đếm. Thời gian đã dùng là tổng trên mọi máy của trẻ, còn agent áp quota theo từng máy, nên dashboard phải ghi rõ đó là tổng thời gian trên các máy (SV-UI). Hiện chưa agent nào phát `app_stop` hay `domain_query`, nên với agent thật `has_app_data` và `has_web_data` vẫn là `false` cho tới khi SV-Client bổ sung.
- **Audit append-only + hash chain:** `hash = SHA256(prev_hash || canonical(row))` — sửa 1 dòng giữa chừng sẽ làm đứt chuỗi → phát hiện (Integrity). Append-only được cơ sở dữ liệu bắt buộc (T-047): trigger `BEFORE UPDATE` / `BEFORE DELETE` từ chối với thông báo "audit_log is append-only" (từ T-046, trigger `DELETE` cho phép xóa một dòng khi nó cũ hơn 364 ngày theo đồng hồ của cơ sở dữ liệu, phục vụ việc giữ 1 năm ở dưới); kết nối SQLite chạy `PRAGMA recursive_triggers=ON` để `INSERT OR REPLACE` không lách được; PostgreSQL có thêm trigger `BEFORE TRUNCATE`. Index `audit_log(target, seq)` phục vụ trang nhật ký (phân trang keyset theo `seq`).
- **Retention (T-046):** `RetentionWorker` chạy `ApplyRetention` mỗi giờ (`OGK_RETENTION_SEC`, mặc định 3600, `0` = tắt). Mỗi bước xóa theo lô 5 000 dòng, mỗi lô một transaction, nghỉ 20 ms giữa các lô, tối đa 20 lô mỗi bước mỗi vòng (bước nào vẫn còn đầy thì vòng sau chạy ngay), để heartbeat và upload lấy được khóa ghi của SQLite xen giữa. Các bước, theo thứ tự: việc xóa lịch sử chưa xong (`child.history_clearing_since`); sự kiện có `ts` cũ hơn 90 ngày; dòng `daily_rollup` có `day` (UTC) cũ hơn 90 ngày; `child_request` 90 ngày sau `created_at`; phiên bản policy đã bị thay quá 90 ngày (bản mới nhất luôn giữ); lệnh 30 ngày sau `created_at`; dòng `device_removal` đã xong; phiên đăng nhập và refresh token hết hạn, mã ghép đôi 24 giờ sau khi hết hạn; `erase_accounts`, làm nốt việc xóa dữ liệu cá nhân của tài khoản đã đánh dấu (mỗi transaction một bước, `account.data_erased`; T-125); `accounts`, xóa dòng của tài khoản đã xóa hết dữ liệu cá nhân và không còn thiết bị active (mỗi transaction một tài khoản, `account.deleted`); cuối cùng là dòng audit cũ hơn 365 ngày, cũ nhất trước, kèm một dòng `audit.retention_pruned` nối vào chuỗi `{through_seq, through_hash, rows}` (dòng mới nhất luôn được giữ, nên mốc luôn nối tới một dòng còn tồn tại). Khi đó `verify_chain` bắt đầu từ dòng đầu tiên còn lại, `prev_hash` của dòng đó phải bằng `through_hash` của mốc. Một bước lỗi được ghi log (`retention_step_failed`) và các bước khác vẫn chạy; một vòng chỉ ghi một dòng log số đếm khi có xóa gì đó.
- **Quan hệ nhiều-nhiều trẻ ↔ thiết bị (T-084).** Một trẻ có thể dùng nhiều máy và một máy có thể phục vụ nhiều trẻ (`device_profile`). Thiết bị thuộc sở hữu của một phụ huynh (`device.parent_id`), nên xóa một trẻ chỉ xóa liên kết và dữ liệu của trẻ đó, không bao giờ xóa máy dùng chung hay dữ liệu của anh/chị/em. Quy tắc (ở repository, có thể thêm FK ghép): `child.parent_id = device.parent_id`; mỗi thiết bị có tối đa 3 hồ sơ (spec T-084 D9; heartbeat tăng theo số này). Ánh xạ *tài khoản Windows → trẻ* **không** nằm trong mô hình này: nó chỉ tồn tại trên máy. Actor `child-view` trở thành `Actor(role="child-view", device_id, allowed_child_ids)`, nên tray của một trẻ không bao giờ đọc được báo cáo của anh/chị/em.
- **`command.child_id`** nằm trong body đã ký. `purge` được ký lại khi giao từ dòng `history_purge` của nó (T-046), để máy đang offline bao lâu vẫn nhận được; xóa trẻ thì xóa luôn các lệnh đang chờ của trẻ đó (máy offline sau đó nhận ra việc gỡ từ heartbeat).
- **Xóa theo yêu cầu (T-046):** một transaction ngắn đánh dấu trẻ (`child.history_clearing_since`), xóa các dòng `daily_rollup` và `child_request` của trẻ, mở một dòng `history_purge` (khóa chính `device_id, child_id`, cả hai `ON DELETE CASCADE`; `cmd_id`/`issued_at` gần nhất, `rejected_at`) cho mọi thiết bị active có `device_profile` của trẻ, và ghi `child.history_deleted`. Sau đó các dòng `usage_event` bị xóa theo lô 5 000, mỗi lô một transaction; lô cuối gỡ đánh dấu, và job retention làm nốt nếu việc xóa dừng giữa chừng. Ingest từ chối dòng của trẻ khi trẻ còn đánh dấu hoặc khi dòng `history_purge` của thiết bị đó còn (hai bên đều khóa dòng thiết bị trước, nên PostgreSQL xếp chúng tuần tự); rollup bỏ qua trẻ đang đánh dấu và, dưới khóa trên dòng của trẻ, mọi trẻ có dòng `child.history_deleted` mới hơn lúc bắt đầu đọc. Trẻ, policy đã ký và liên kết vẫn giữ. Bốn kết quả vẫn tách bạch: xóa trẻ, xóa thiết bị, gỡ liên kết, xóa lịch sử (spec T-084 D5).
- **Xóa hồ sơ trẻ (T-111):** transaction 1 khóa dòng của trẻ rồi các máy, gỡ trẻ khỏi từng máy (dòng `device_removal`, lệnh `deprovision` có chữ ký, dòng `device.profile_unbound`), xóa mã ghép đôi chưa dùng, đánh dấu lịch sử đang xóa và ghi `child.history_deleted` với `devices` = 0; sau đó sự kiện bị xóa theo lô như trên; transaction cuối gỡ máy vừa được ghép thêm trong lúc đó, ghi `child.deleted` và xóa dòng `child`, kéo theo (cascade) mọi bảng của trẻ. `device_removal` và `audit_log` không có khóa ngoại tới `child` nên vẫn còn: máy offline nhận `deprovision` khi kết nối lại, trừ máy idle im lặng quá 30 ngày (bị thu hồi, dòng gỡ máy bị xóa). Dừng giữa chừng thì trẻ còn trong danh sách mà không còn máy; gửi lại request thì xóa xong. Ingest đọc lại liên kết ngay trong transaction ghi, nên một lô gửi lên cùng lúc bị `rejected` chứ không vỡ khóa ngoại.
- **Xóa tài khoản (T-046, T-125):** phụ huynh (`POST /auth/delete-account`) và bên vận hành (`ogk_admin delete-account --yes`) dùng chung một luồng. *Đóng* (`close_account`, một transaction): đặt `parent.deletion_requested_at`, xóa phiên, mã ghép đôi chưa dùng và link mail còn hạn, gỡ mọi trẻ khỏi mọi máy (`device_removal` + `deprovision` có chữ ký), đánh dấu lịch sử đang xóa, ghi `account.deletion_requested`. Tài khoản đã đánh dấu không đăng nhập được, và compare-and-set khi thêm phiên cũng đòi chưa có đánh dấu. *Xóa dữ liệu* (`erase_step`, nhiều transaction ngắn, chạy ngay sau câu trả lời): từng trẻ, sự kiện theo lô 5 000 rồi dòng `child` (cascade), sau đó làm rỗng các cột cá nhân của `parent` (`email_hash` nhận giá trị ngẫu nhiên nên email cũ dùng lại được) và `device.hostname_enc`, ghi `account.data_erased`. Trạng thái chỉ nằm trong cơ sở dữ liệu, nên dừng ở đâu thì bước retention `erase_accounts` làm tiếp từ đó (`OGK_RETENTION_SEC=0` thì không có gì làm nốt). *Bỏ dòng*: bước `accounts` xóa dòng `parent` và `device` khi không còn máy active. Dòng `device` phải ở lại tới lúc đó: máy đang tắt chỉ dọn dữ liệu khi nhận `deprovision` có chữ ký, không bao giờ vì `401` (spec T-084 D10.2).

## 6. Hợp đồng API (v1)

Tiền tố `/api/v1`. Lỗi trả theo **RFC 9457 Problem Details** (`application/problem+json`). Mọi request agent mang `Authorization: Bearer <access>` và header `X-OGK-Agent: 1.0.0`.

| Method | Path | Ai gọi | Mô tả | Mã trả |
|--------|------|--------|-------|--------|
| GET | `/login` (trang web, không có tiền tố `/api/v1`) | Ẩn danh | Phát token CSRF trước phiên (mục đích `login`), đặt cookie `__Host-ogk_pre` và trả token trong `LoginVM.csrf_token` cho `<meta name="csrf-token">` (T-050; trang `login.html` của T-025). Đã có phiên thì chuyển thẳng tới `?next=` đã kiểm (T-104) | 200 / 303 / 429 |
| GET | `/`, `/children/{cid}/today`, `/week`, `/schedule`, `/rules`, `/audit` (trang web, không có tiền tố `/api/v1`) | Phụ huynh | Các trang dashboard thật (T-104, `web/pages.py`). `/audit` là trang nhật ký, 50 dòng mỗi trang, `?before_seq=` mở các dòng cũ hơn (T-123). Chỉ đọc: mọi thao tác ghi do script của trang gọi `/api/v1`. `?day=` và `?week=` (`YYYY-MM-DD`, giới hạn trong 90 ngày) chọn ngày hoặc tuần Chủ nhật–Thứ bảy theo múi giờ của trẻ. `Cache-Control: no-store`. Lỗi trả trang HTML, không phải `problem+json` | 200 / 303 (`/` tới trẻ đầu tiên; chưa có phiên thì tới `/login?next=`, chỉ nhận các trang này) / 404 (không phải con mình, id sai) / 429 |
| GET | `/children` (không có tiền tố `/api/v1`) | Phụ huynh | Trang "Hồ sơ trẻ" (T-095): các con, máy của từng con kèm số thứ tự, các máy còn chờ dọn dữ liệu, năm sinh hợp lệ và `consent_version` hiện tại. Trả `ProfilesPageVM` dạng JSON cho tới khi có template của SV-UI. Chỉ đọc, `Cache-Control: no-store`; `/login?next=` cũng nhận trang này | 200 / 303 (chưa có phiên) / 429 |
| GET | `/children/{cid}/requests-panel` (HTML) | Phụ huynh | Danh sách yêu cầu đang chờ đã dựng sẵn; script chỉ tải khi lần hỏi `GET /api/v1/children/{cid}/requests` cho thấy danh sách đã đổi (T-104) | 200 / 303 / 404 / 429 |
| GET | `/children/{cid}/picker?section=` (HTML) | Phụ huynh | Bộ chọn trẻ đã dựng sẵn kèm số yêu cầu đang chờ của từng trẻ; script tải mỗi 30 s khi trang đang hiển thị (T-127) | 200 / 303 / 404 / 429 |
| POST | `/web/prefs/locale` | Phụ huynh + CSRF của phiên + `Origin`; hoặc CSRF trước phiên của một trang ẩn danh, đã đăng nhập hay chưa | Đổi ngôn ngữ dashboard: cookie `ogk_lang` (T-072) và, chỉ khi gửi token của phiên, `parent.locale` (T-104). Không ghi audit | 200 / 303 / 403 / 422 / 429 |
| GET, POST | `/web/demo/*` | Không | Trang mẫu dùng fixture, không lưu gì. Chỉ tồn tại khi `OGK_ENV=dev` (T-104) | 200 / 404 |
| POST | `/auth/login` | Phụ huynh (chưa có phiên) + CSRF trước phiên + `Origin` | `{email, password}` → 200 `{}` + cookie `__Host-ogk_sid` 12 giờ. Bucket 10/phút/IP, `Origin` và token của trang đăng nhập được kiểm **trước khi đọc body**. Email không tồn tại, sai mật khẩu và tài khoản không phải `parent` trả cùng một 401. sai 5 lần liên tiếp → khóa 15 phút; lần sai thứ 5 và mọi lần thử trong lúc khóa trả 423, kể cả khi mật khẩu đúng (khóa được kiểm lại trong câu lệnh tạo phiên) (T-050). Tài khoản bật TOTP: 200 `{"mfa_required": true}` + cookie `__Host-ogk_mfa` 5 phút, **không** có `__Host-ogk_sid` (T-099) | 200 / 401 `invalid_credentials` / 403 `csrf_failed` / 422 / 423 `account_locked` (+ `Retry-After`) / 429 (10/phút/IP) / 503 `server_busy` (+ `Retry-After: 5`, khi đã có 16 lượt băm mật khẩu đang chờ, T-085) |
| POST | `/auth/login/code` | Phụ huynh (đang chờ mã) + CSRF trước phiên (mục đích `login-code`) + `Origin` | `{code}`: 6 số TOTP hoặc một mã khôi phục 16 ký tự → 200 `{}` + `__Host-ogk_sid` **mới** 12 giờ, xóa `__Host-ogk_mfa`. Dùng chung bucket đăng nhập; bucket, `Origin` và token được kiểm **trước khi đọc body**. Mã của bước 30 giây hiện tại ±1, mỗi mã dùng một lần. Sai 5 lần liên tiếp → khóa bước này 15 phút bằng bộ đếm riêng (T-099) | 200 / 401 `mfa_code_invalid`, `mfa_session_expired` / 403 `csrf_failed` / 422 / 423 `account_locked` (+ `Retry-After`) / 429 |
| POST | `/auth/totp/setup` | Phụ huynh + CSRF | `{password}` → `{secret, otpauth_uri, qr_path, qr_size}`; chưa ghi gì vào cơ sở dữ liệu, bí mật chờ trong RAM 10 phút theo phiên (T-099) | 200 / 401 / 403 `wrong_password` / 409 `totp_already_enabled` / 422 / 423 / 429 / 503 `server_busy` |
| POST | `/auth/totp/enable` | Phụ huynh + CSRF | `{code}` → `{recovery_codes: [10 mã]}`, chỉ hiện lần này; bật TOTP, hủy mọi phiên **khác**, audit `account.totp_enabled` (T-099) | 200 / 401 / 403 `mfa_code_invalid` / 409 `totp_setup_expired`, `totp_already_enabled` / 422 / 429 |
| POST | `/auth/totp/disable` | Phụ huynh + CSRF | `{password, code}` → tắt TOTP, xóa mã khôi phục, hủy mọi phiên khác, audit `account.totp_disabled` (T-099) | 204 / 401 / 403 `wrong_password`, `mfa_code_invalid` / 409 `totp_not_enabled` / 422 / 423 / 429 / 503 `server_busy` |
| POST | `/auth/totp/recovery-codes` | Phụ huynh + CSRF | `{password, code}` → `{recovery_codes: [10 mã]}`; bộ cũ hết hiệu lực, audit `account.recovery_codes_renewed` (T-099) | 200 / như `disable` |
| POST | `/auth/change-password` | Phụ huynh + CSRF | `{current_password, new_password}` → thay hash mật khẩu, giữ phiên đang dùng, hủy mọi phiên **khác** và mọi mã ghép nối chưa dùng, giữ nguyên TOTP và token thiết bị, audit `account.password_changed`; gửi mail báo nếu có SMTP và SMTP không phải Gmail (T-114) | 204 / 401 / 403 `wrong_password` / 422 `password_length`, `password_same` / 423 / 429 (10/giờ/tài khoản) / 503 `server_busy` |
| POST | `/auth/delete-account` | Phụ huynh + CSRF | `{password, code?}` → đóng tài khoản và xóa dữ liệu của gia đình (T-125, §5); `code` bắt buộc khi TOTP đang bật. Không hoàn tác được. Lệnh `deprovision` được đẩy đi sau commit, dữ liệu bị xóa sau khi trả lời; gửi mail báo nếu có SMTP và SMTP không phải Gmail | 202 không body, xóa cookie phiên / 401 / 403 `wrong_password`, `mfa_code_invalid`, `csrf_failed` / 422 / 423 / 429 (5/giờ/tài khoản) / 503 `server_busy` |
| GET | `/security` (trang web, không có tiền tố `/api/v1`) | Phụ huynh | `SecurityVM`: TOTP có bật không, từ khi nào, còn bao nhiêu mã khôi phục; trả JSON cho tới khi SV-UI dựng trang (T-099) | 200 / 401 |
| GET | `/auth/session` | Phụ huynh | `{account_name, locale, csrf_token}`; dashboard gửi `csrf_token` lại trong `X-CSRF-Token` ở mọi thao tác ghi (T-050) | 200 / 401 `not_authenticated` |
| POST | `/auth/logout` | Phụ huynh + CSRF | Xóa phiên server-side và xóa cookie (`Max-Age=0`) | 204 / 401 / 403 |
| GET | `/register`, `/complete-signup` (trang web, không có tiền tố `/api/v1`) | Ẩn danh | Trang nhập email (có ô bẫy ẩn) và trang chọn tên hiển thị + mật khẩu; đặt cookie CSRF trước phiên `__Host-ogk_pre`. Token đăng ký nằm sau `#` trong link nên không được gửi lên server (T-085) | 200 / 404 (đăng ký đã đóng hoặc chưa cấu hình SMTP) |
| POST | `/auth/register` | Ẩn danh + CSRF trước phiên | `{email, consent_accepted, locale?, homepage}` → `consent_accepted` phải là `true`, nếu không thì 422; được ghi vào dòng audit `parent.registered` khi tài khoản được tạo (T-123); luôn trả cùng một kết quả và không đụng tới cơ sở dữ liệu; việc tra cứu và gửi mail chạy nền: nếu email chưa có tài khoản, chưa có link còn hạn và còn hạn mức (3 mail/địa chỉ, 50 mail/ngày) thì gửi link dùng một lần, hạn 15 phút. Ô bẫy `homepage` có dữ liệu hoặc gửi sớm hơn 2 giây sau khi tải trang thì bỏ qua im lặng (T-085) | 202 / 403 / 404 (đã đóng) / 422 / 429 (10/giờ/IP) |
| POST | `/auth/register/confirm` | Ẩn danh + CSRF trước phiên | `{token, password, account_name}` → tạo tài khoản phụ huynh từ email đã xác minh, cookie phiên mới (T-085) | 201 / 400 `signup_link_invalid` / 403 / 404 / 422 / 429 (10/phút/IP) / 503 `server_busy` |
| GET | `/forgot-password`, `/reset-password` (trang web) | Ẩn danh | Trang nhập email và trang đặt mật khẩu mới; đặt cookie CSRF trước phiên. Token nằm sau `#` trong link nên không được gửi lên server (T-085) | 200 / 404 (chưa cấu hình SMTP) |
| POST | `/auth/password-reset/request` | Ẩn danh + CSRF trước phiên | `{email, homepage}` → luôn trả cùng một kết quả và không đụng tới cơ sở dữ liệu; việc tra tài khoản và gửi mail chạy nền: nếu có tài khoản, chưa có link còn hạn và còn hạn mức (20 mail/tài khoản, 100 mail/ngày) thì gửi mail chứa link dùng một lần, hạn 5 phút; cùng ô bẫy và bẫy thời gian như trang đăng ký (T-085) | 202 / 403 / 404 / 422 / 429 (5/phút/IP) |
| POST | `/auth/password-reset/confirm` | Ẩn danh + CSRF trước phiên | `{token, new_password}` → thay hash mật khẩu, chỉ mở khóa do sai mật khẩu (giữ nguyên TOTP), hủy mọi phiên và mọi mã ghép nối chưa dùng của tài khoản, giữ nguyên token thiết bị (T-085) | 200 / 400 `reset_link_invalid` (cả token sai định dạng) / 403 / 404 / 422 / 429 (10/phút/IP) / 503 `server_busy` |
| POST | `/enroll-codes` | Phụ huynh + CSRF | `{child_id, consent_version, child_consent_confirmed}` → `{code: "XXXX-XXXX", expires_at}`: mã 8 ký tự (Crockford Base32), hạn 10 phút, dùng 1 lần. `consent_version` là nhãn của `PRIVACY.md` server đang dùng; audit `device.enroll_code_issued` (phụ huynh, IP, `consent_version`, `child_consent_confirmed`, không có mã) trong cùng transaction (T-050, T-123) | 201 / 401 / 403 / 404 (không phải con của phụ huynh này) / 409 `consent_outdated` / 422 (`child_consent_required` khi thiếu xác nhận, với trẻ mọi độ tuổi) |
| POST | `/enroll` | Agent | Đổi mã lấy `device_id` + token + public key ký policy (`server_pubkey`, `kid`) + `server_time`; tạo thiết bị (chủ sở hữu = phụ huynh của mã) và `device_profile` đầu tiên | 201 / 404 (mã không tồn tại) / 409 (đã dùng) / 410 (hết hạn) / 422 / 429 (5/phút/IP, `Retry-After`) |
| POST | `/children` | Phụ huynh + CSRF | Tạo hồ sơ trẻ `{display_name, birth_year, child_consent_confirmed?}` → `{child_id, age_preset}` và policy v1 đã ký (tên phụ huynh trong `set_by`); `parent_id` lấy từ phiên. `display_name` 1–32 ký tự sau NFC, không có ký tự điều khiển; tuổi 3–17 tính theo năm của server; preset 6–11, 12–15, còn lại `custom`; audit `child.created` không có tên hay năm sinh (T-084, T-050). Với tuổi 6–11, v1 đã mang preset 6–11 (xem `POST /children/{cid}/preset`) và thêm một dòng audit `policy.preset_applied` (T-032). Trẻ từ 7 tuổi (theo năm của server) phải có `child_consent_confirmed: true`, được ghi vào `child.created` (T-123) | 201 / 401 / 403 / 409 `child_limit` (tối đa 10 trẻ) / 422 (`child_consent_required` khi thiếu xác nhận) |
| POST | `/devices/{did}/profiles` | Agent (Bearer của thiết bị) | Gắn thêm một trẻ vào máy này (`{did}` phải là thiết bị đã xác thực, nếu không thì 404 và mã vẫn chưa dùng) bằng mã dùng 1 lần (cùng phụ huynh, trong giới hạn số hồ sơ mỗi thiết bị) → `{child_id}`; sau đó policy được lấy bằng `GET /policy?child_id=` (T-084) | 201 / 200 (đã gắn) / 401 / 404 (mã không tồn tại hoặc thuộc gia đình khác) / 409 (`enroll_code_used`, `profile_limit` kèm `limit`, `device_idle`: máy không còn trẻ nào, phải ghép đôi lại) / 410 / 422 / 429 (5 lần/phút mỗi thiết bị) |
| DELETE | `/devices/{did}/profiles/{cid}` | Phụ huynh + CSRF | Gỡ liên kết trẻ khỏi máy và ghi một dòng `device_removal(did, cid)`; sau đó máy nhận một lệnh `deprovision` **có chữ ký** cho trẻ đó và xóa dữ liệu của trẻ đó trên máy. Gỡ liên kết **cuối cùng** của máy thì thiết bị chuyển sang trạng thái **chờ dọn** (vẫn hoạt động, không còn liên kết nào); thiết bị bị thu hồi sau khi máy báo mọi lệnh `deprovision` đã xong, hoặc sau 30 ngày không có heartbeat (spec T-084 §3.10, D10.2; T-094). 404 với máy không phải của mình, đã thu hồi, hoặc trẻ không được gắn vào máy đó (kể cả đã gỡ rồi) | 204 / 401 / 403 / 404 / 422 / 429 |
| POST | `/token/refresh` | Agent | Xoay vòng refresh token (phát hiện tái sử dụng → thu hồi cả họ + thu hồi thiết bị); mọi lỗi token = 401 `invalid_refresh` | 200 / 401 / 422 |
| POST | `/heartbeat` | Agent | Trạng thái + `policy_version` → `latest_version`, `pending_commands`, `server_time`. Khi có nhiều hồ sơ được gắn, nó còn mang `active_child_id` và `policy_versions`, và phản hồi có `latest_policy_versions` (T-084, §6.1) | 200 |
| GET | `/policy?child_id=<cid>` | Agent | Policy đã ký của một trẻ; hỗ trợ `If-None-Match`. Có `child_id` thì `ETag: "<child_id>:v<n>"`; không có thì `ETag: "v<n>"` như agent đang gửi, và hai dạng không bao giờ khớp nhau. Chỉ được bỏ `child_id` khi đúng một trẻ được gắn; nhiều trẻ được gắn mà không có `child_id` → 400 `child_id_required`. Trẻ không được gắn với máy này (hoặc chưa có policy) → 404 `no_policy`; việc kiểm tra này chạy **trước** `If-None-Match`, nên `304` không bao giờ xác nhận phiên bản của trẻ không được gắn | 200 / 304 / 400 / 404 / 422 |
| POST | `/events:batch` | Agent | ≤ 500 sự kiện, JSON thuần hoặc gzip (`Content-Encoding: gzip`; body ≤ 256 KiB trên đường truyền như mọi route, và ≤ 512 KiB sau khi giải nén). Idempotent theo `eid`; trả `{accepted, duplicate, rejected}`, ba danh sách `eid` (`rejected` = không lưu ở đâu cả, đừng gửi lại: trẻ không gắn với thiết bị này, hoặc `ts` lớn hơn giờ server quá 10 phút hay cũ hơn 90 ngày). `device_id` lấy từ token, không lấy từ body. 429 `rate_limited` (10/phút/thiết bị, burst 10) hoặc `event_quota_exceeded` (20 000 sự kiện được nhận mỗi thiết bị mỗi ngày UTC) | 200 / 400 / 401 / 413 / 415 / 422 / 429 |
| POST | `/commands/{id}/ack` | Agent | Báo kết quả: body `{result: `done` hoặc `rejected`, code: "^[a-z_]{0,32}$"}`. **Luôn 204**, kể cả id lạ, của máy khác hay đã ack (chỉ dòng của chính máy gọi mới đổi, câu trả lời đầu tiên thắng; không lộ tồn tại, T-044 D4). Id không phải lệnh đã lưu có thể là một `deprovision`: nó đóng lần gỡ đó của máy gọi, và `done` cuối cùng của một máy idle thì thu hồi máy (T-094). 30/phút mỗi máy | 204 / 422 / 429 |
| POST | `/requests` | Agent (thay trẻ) | Xin giờ / báo chặn nhầm (T-048): body `{eid, child_id, kind: more_time\|wrong_block, subject?, minutes?, reason?}` (`extra="forbid"`; `more_time`: `minutes` 1–240 và `reason` `homework\|unfinished\|other`, không có `subject`; `wrong_block`: `subject` là tên host chữ thường có dấu chấm hoặc tên `.exe`, ≤ 253 ký tự, không có `minutes`/`reason`). `device_id` lấy từ token; `child_id` phải gắn với thiết bị. Idempotent theo `eid`: cùng máy gửi lại cùng nội dung → 200 kèm trạng thái hiện tại. Trả về `{status: pending\|approved\|rejected, minutes?, reason_code?}`, `Cache-Control: no-store`. Tối đa một `more_time` đang chờ mỗi trẻ và 20 báo chặn nhầm đang chờ. 6 lần liên tiếp, sau đó 6/phút mỗi thiết bị | 201 (mới) / 200 (gửi lại) / 401 / 404 `child_not_bound` / 409 `request_pending` \| `too_many_pending` \| `eid_conflict` / 422 / 429 |
| GET | `/notices?child_id=<cid>&limit=<n>` | Agent (thay trẻ) | Thông báo của server cho một trẻ đang gắn với máy này (T-108, NT5): tối đa 50 (`limit` 1–50, mặc định 50), mới nhất trước. Chỉ có ba mã: `device.clock_tamper_detected` và `device.event_quota_exceeded` của **đúng máy này**, tính từ lúc trẻ được gắn vào máy; `device.profile_unbound` của trẻ đó. Trả `{entries: [{ts, action_code}]}`, không có `seq`, IP, tên, id máy hay giá trị cũ/mới; `entries` luôn có, rỗng khi không có gì. Bỏ `child_id` được khi đúng một trẻ được gắn. `Cache-Control: no-store`, không có `ETag`; tham số lạ hoặc lặp lại bị từ chối. 3 lần liên tiếp, sau đó 6/phút mỗi thiết bị | 200 / 400 `child_id_required` / 401 / 404 `child_not_bound` / 422 / 429 |
| GET | `/children/{cid}/report/today` | Phụ huynh | Báo cáo ngày (T-041): `ChildTodayVM` — thời gian dùng (chỉ `app_stop`) so với quota hôm nay (`quota_sec` là `null` khi trẻ chưa có luật, `0` khi phụ huynh đặt 0 phút, T-112), top 10 ứng dụng và trang web kèm nhóm, số lần chặn, yêu cầu đang chờ (≤ 21), thiết bị. Đọc từ `daily_rollup`, **cập nhật khoảng 5 phút một lần**: agent xả các dòng `app_stop` mỗi 5 phút (T-103), nên thời gian dùng và danh sách ứng dụng có thể chậm hơn máy của trẻ tối đa 5 phút cộng lần tải lên cùng heartbeat kế tiếp (≤ 60 s) và một vòng tổng hợp (≤ 5 phút), lâu hơn khi máy offline. Danh sách trang web thường chỉ gửi mỗi giờ một lần. Quota được áp trên máy của trẻ, không dựa vào ô này. `Cache-Control: no-store`. `has_app_data`/`has_web_data` = false khi chưa có dữ liệu loại đó. `day`, `max_day`, `is_today` cho biết ngày đang xem; API này luôn là hôm nay (T-104). | 200 / 401 / 404 (không phải 403, cùng nội dung với id không tồn tại) / 429 |
| GET | `/children/{cid}/report/week` | Phụ huynh | Báo cáo tuần (T-041): `WeekVM` — 7 ngày cục bộ kết thúc hôm nay, giây mỗi ngày và theo nhóm (luôn đủ 6 nhóm); `max_day` = hôm nay theo giờ của trẻ (T-104). `Cache-Control: no-store` | 200 / 401 / 404 / 429 |
| GET | `/children/{cid}/requests` | Phụ huynh | Các yêu cầu đang chờ của trẻ, cũ trước (≤ 21: 20 báo chặn nhầm + 1 `more_time`, T-048): `{"items": [RequestVM]}` kèm `ETag`; `If-None-Match` → 304. `Cache-Control: no-store`, nên trình duyệt không giữ bản sao: script của dashboard (`requests_panel.js`, T-104) tự giữ tag và tự gửi. Hỏi lại mỗi 3 s khi trang đang hiển thị (T-048 D7) | 200 / 304 / 401 / 404 / 429 |
| POST | `/children/{cid}/requests/{rid}/decision` | Phụ huynh + CSRF | Body `{decision: approved\|rejected}` (T-048). Duyệt `more_time` → lệnh ký `add_minutes {minutes, request_id}` tới máy đã gửi (đúng số phút đã xin, sống 5 phút); mọi kết quả khác → lệnh ký `request_decided` (§6.1). Duyệt `wrong_block` còn thêm luật `allow` cho miền hoặc ứng dụng đó trong cùng giao dịch (phiên bản chính sách ký mới, rồi WS `refresh_policy`). Audit `request.approved` / `request.rejected`. Gửi lại đúng quyết định đó → 200 kèm `cmd_id` đã lưu, không gửi lại lệnh. Yêu cầu đã quá hạn (30 phút với `more_time`, 24 giờ với `wrong_block`) bị đóng ngay, kể cả khi vòng quét chưa chạy | 200 `{status, cmd_id, pushed}` (`cmd_id` null khi từ chối mà máy không còn) / 401 / 403 / 404 / 409 `request_closed` (+ `request_status`) \| `device_unavailable` \| `rule_limit_reached` / 422 / 429 |
| PUT | `/children/{cid}/policy` | Phụ huynh + CSRF | Sửa quota và lịch 7×48: body `{base_version, quota_min{weekday,weekend}, schedule{weekday,weekend}}` (số nguyên chặt 0–1440; mỗi lưới đúng 56 ký tự base64). Server tạo version mới từ bản mới nhất (các phần khác giữ nguyên), ký bằng khóa policy, ghi audit mỗi nhóm thay đổi (`policy.quota_updated`, `policy.schedule_updated`) trong cùng một transaction, rồi đẩy WS `refresh_policy` sau commit (T-044; trước đó agent nhận qua heartbeat trong ≤ 60 s). `base_version` = version trang đang giữ (0 nếu trẻ chưa có policy); nội dung đã bằng bản đang áp dụng, kể cả retry sau khi mất 200 → 200 `changed:false`, không ghi gì. Chỉ 7 trong 14 hàng của hai lưới có hiệu lực (T2–T6 đọc từ lưới `weekday`, T7–CN đọc từ lưới `weekend`, đúng như agent), nên request chỉ khác ở 7 hàng còn lại cũng là 200 `changed:false` | 200 `{version, changed}` / 401 `not_authenticated` / 403 `csrf_failed` / 404 / 409 `policy_conflict` (+ `current_version`) / 422 / 429 (`Retry-After`) |
| POST | `/devices/{did}/commands` | Phụ huynh + CSRF | Lệnh khẩn: body `{child_id, kind: `lock`, `unlock` hoặc `add_minutes`, minutes?}`; `child_id` phải đã được gắn vào thiết bị (T-084). `minutes` 1–240: bắt buộc với `add_minutes`, tùy chọn với `unlock` (độ dài mở một khung giờ đang đóng, mặc định 15), cấm với `lock`. Tên người gửi lấy từ phiên, không bao giờ từ body. Lệnh sống 5 phút. Tối đa 5 lệnh liên tiếp rồi 1 lệnh/30 s mỗi thiết bị | 202 `{cmd_id, not_after, pushed}` / 404 / 422 / 429 |
| GET | `/devices/{did}/commands/{cmd_id}` | Phụ huynh | Trạng thái lệnh: `{cmd_id, kind, status: `pending`, `acked` hoặc `expired`, result, code, created_at, acked_at, not_after}`; `expired` được tính khi quá `not_after` mà chưa ack. Chỉ trả mã, không trả văn bản (T-044) | 200 / 404 |
| POST | `/children/{cid}/preset` | Phụ huynh + CSRF | Áp preset theo tuổi `{base_version, preset: "6-11"}`: verdict và ngân sách của sáu nhóm (giáo dục cho phép; giải trí giới hạn 60 phút; game giới hạn 45 phút; mạng xã hội và người lớn chặn; chưa phân loại cho phép), rồi các dòng của `data/categories.csv` mà policy chưa có (luật phụ huynh đã đặt không bao giờ bị ghi đè; dòng `block`/`limit` thuộc allowlist NT6 bị bỏ qua). Một version mới đã ký; audit cho các nhóm và ngân sách đã đổi cùng **một** dòng `policy.preset_applied` (chỉ có số đếm). Áp lại → 200 `changed:false` | 200 `{version, changed}` / 401 / 403 / 404 / 409 `policy_conflict` / 422 / 429 |
| PUT | `/children/{cid}/categories/{category}` | Phụ huynh + CSRF | Body `{verdict: allow\|block\|limit, budget_min: 0–1440 \| null}`; `category` là một trong sáu nhóm của F2.4; `null` gỡ ngân sách. Không có `base_version`: áp lên version mới nhất, nên hai tab không ghi đè hàng của nhau | 200 `{version, changed}` / 401 / 403 / 404 / 422 / 429 |
| PUT, DELETE | `/children/{cid}/domains/{suffix}` | Phụ huynh + CSRF | Thêm hoặc thay (body `{category, verdict}`) hoặc gỡ luật của một đuôi miền. Đuôi miền được hạ chữ thường, bỏ dấu chấm cuối, chỉ ASCII (punycode), ít nhất hai nhãn (không bao giờ chặn cả một TLD). `block`/`limit` cho miền NT6 hoặc miền con → 422 `nt6_protected`; luật phụ huynh tự thêm tối đa 500 | 200 `{version, changed}` / 401 / 403 / 404 / 409 `rule_limit_reached` / 422 / 429 |
| PUT, DELETE | `/children/{cid}/apps/by-hash/{sha256}`, `/children/{cid}/apps/by-name/{exe}` | Phụ huynh + CSRF | Thêm hoặc thay (body `{name, category, verdict}` cho hash, `{category, verdict}` cho tên) hoặc gỡ luật app. Luật theo hash thắng trên máy; luật theo tên là lớp thứ hai khi app cập nhật. Luật app phụ huynh tự thêm tối đa 200 | 200 `{version, changed}` / 401 / 403 / 404 / 409 `rule_limit_reached` / 422 / 429 |
| PUT | `/children/{cid}/safesearch` | Phụ huynh + CSRF | Body `{level: strict\|moderate\|off}` | 200 `{version, changed}` / 401 / 403 / 404 / 422 / 429 |
| GET | `/children/{cid}/audit` | Phụ huynh (máy của trẻ dùng `GET /notices`, T-108) | Nhật ký thay đổi về trẻ, mới nhất trước: các dòng có đích là `child:<cid>` hoặc bất kỳ máy nào của gia đình (kể cả máy đã gỡ và máy của anh chị em: máy thuộc về gia đình, T-084). Query `limit` (1–100, mặc định 50) và `before_seq` (≥ 1, là `next_before_seq` của trang trước; phân trang keyset). Trả `AuditPageVM` (hợp đồng B): `entries` (`seq`, `ts` theo múi giờ của policy, `actor_role`, `actor_display` = tên phụ huynh sở hữu hoặc `null`, `action_code`, `target` = tên trẻ hoặc `""` với máy, `ip`, `old_summary`, `new_summary` không có tên người vận hành CLI hay `family_id` của token), `chain_valid` (các dòng hiển thị có hash đúng và nối đúng với dòng ngay trước và ngay sau chúng theo `seq`), `next_before_seq`. `Cache-Control: no-store`; tham số query lạ bị từ chối (T-047) | 200 / 401 / 404 (không phải trẻ của phụ huynh này) / 422 / 429 |
| GET | `/children/{cid}/export` | Phụ huynh | Tải dữ liệu của một trẻ (T-125): file JSON `ogk-export-<ngày>.json`, `no-store`. Khóa, theo thứ tự: `format` (`ogk-child-export/1`), `exported_at`, `child`, `devices`, `policy`, `policy_versions`, `requests`, `commands`, `daily_totals`, `events`, `audit`, `complete`. Gửi theo luồng, từng trang 1 000 dòng (audit 100), không có `Content-Length`; file chỉ đầy đủ khi kết thúc bằng `"complete": true` (`false` khi có dòng audit bị sửa trong cơ sở dữ liệu). Ghi `child.data_exported` trước byte đầu tiên | 200 / 401 / 404 / 422 / 429 (5/giờ và 1 lượt cùng lúc mỗi tài khoản) |
| DELETE | `/children/{cid}/data` | Phụ huynh + CSRF | Xóa toàn bộ lịch sử của con (sự kiện, tổng hợp theo ngày, yêu cầu; T-046); không có body. Lệnh `purge` được đẩy đi sau lần commit đầu, rồi sự kiện bị xóa theo lô (§7.5) | 202 `{devices}` (số máy được gửi `purge`) / 401 / 403 `csrf_failed` / 404 / 422 / 429 |
| DELETE | `/children/{cid}` | Phụ huynh + CSRF | Xóa hẳn hồ sơ của một trẻ (T-111, §5); không có body. Trẻ được gỡ khỏi mọi máy, lệnh `deprovision` được đẩy đi sau lần commit đầu (nếu không thì theo heartbeat). Gửi lại sau khi đã xóa xong nhận 404 | 202 `{devices}` (số máy trẻ được gỡ khỏi) / 401 / 403 `csrf_failed` / 404 / 422 / 429 |
| WS | `/ws/agent` | Agent | Kênh lệnh khẩn. Access token trong header `Authorization`, kiểm **trước** `accept()` (từ chối = HTTP 403, không có 101). Chỉ xác thực lúc bắt tay, không đóng khi token hết hạn. Mã đóng: `4000` bị kết nối mới hơn của cùng máy thay, `4403` máy bị thu hồi, `1008` agent gửi dữ liệu (không bao giờ nên), `1013` quá chậm, `1012` Uvicorn gửi khi server dừng. 6 lần kết nối/phút mỗi máy (T-044) | 101 / 403 |

**Route phụ huynh (T-050):** xác thực bằng cookie `__Host-ogk_sid` và không bao giờ nhận Bearer; route agent dùng Bearer và không có kiểm tra CSRF (04 §6). Dependency `current_parent` lấy phiên chưa hết hạn, rồi lấy một token của bucket **theo phiên** (60/phút), và với mọi method trừ GET/HEAD/OPTIONS thì kiểm `X-CSRF-Token` với bí mật của phiên và `Origin` (hoặc `Referer`) với `OGK_PUBLIC_ORIGIN`, sai thì 403 `csrf_failed`. Trước khi đọc body, parent API giới hạn 300 request/phút cho mỗi IP (IPv6 tính theo /64). Mọi route trả 413 `payload_too_large` khi body vượt `OGK_MAX_BODY_BYTES`.

### 6.1 Ví dụ payload

**Heartbeat request** (≈ 250 byte JSON):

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

`flags` chỉ nhận các mã `clock_tamper`, `tls_pin_mismatch`, `policy_expired`, `tray_unavailable`, `policy_invalid`, `policy_cache_error`, `state_corrupt`, `state_tampered`; tối đa 16, không trùng. `budget_used` tối đa 64 danh mục. Server chỉ lưu `policy_version`, `agent_version`, `flags` (ghi đè, `PRIVACY.md`); các trường còn lại chỉ được kiểm tra rồi bỏ.

**Heartbeat response:**

```json
{"server_time": "2026-10-27T09:15:02Z", "latest_policy_version": 42,
 "pending_commands": []}
```

**Heartbeat với nhiều hồ sơ được gắn (T-084).** Thiết bị có một hồ sơ gửi đúng payload ở trên. Khi có nhiều hồ sơ, request thêm hai trường (≈ 400 byte cho hai hồ sơ) và phản hồi thêm một trường:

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

`policy_version` / `latest_policy_version` vẫn mang nghĩa "phiên bản của trẻ đang hoạt động" và bằng `0` khi không có trẻ nào có ánh xạ đang hoạt động. `state`, `used_today_sec` và `budget_used` thuộc về `active_child_id`. `latest_policy_versions` cũng là danh sách chuẩn về các hồ sơ đã gắn: việc gỡ liên kết được nhận ra khi một trẻ biến mất khỏi danh sách này. Máy nào từng có hồ sơ thứ hai thì tiếp tục gửi map này, kể cả khi chỉ còn một hồ sơ, và server luôn trả lại map (kể cả khi nó chỉ có một mục); một trẻ biến mất khỏi map chỉ làm agent tạm ngừng tải policy và ngừng tải lên dữ liệu của trẻ đó. Dữ liệu trên máy chỉ bị xóa bởi một lệnh `deprovision` **có chữ ký** cho trẻ đó (trong `pending_commands`, kể cả với máy chưa từng có hồ sơ thứ hai); server ký lại lệnh này ở mỗi lần gửi, dựa trên dòng `device_removal`, cho tới khi máy báo `done`; agent ghi một dấu xóa (tombstone) trên máy trước, và khi không còn hồ sơ nào thì ngừng áp dụng luật (như khi gỡ cài đặt). Khi hồ sơ cuối cùng bị gỡ thì thiết bị chuyển sang trạng thái chờ dọn và chỉ bị thu hồi khi mọi lệnh xóa đã xong. Mọi phản hồi đều có `contract: 2`; agent chỉ gửi map sau khi đã thấy trường này, và nếu một server cũ trả `422` thì quay về heartbeat dạng cũ, không xóa gì. Mã `401` không bao giờ dẫn tới việc xóa dữ liệu: server trả cùng một `401` khi refresh token hết hạn hoặc bị dùng lại và sau khi khôi phục bản sao lưu, nên agent chỉ ngừng đồng bộ, vẫn áp dụng policy đã lưu và theo chế độ Degraded-safe sau `expires_at` (spec T-084 §3.10, D10.2); máy đang offline lúc trẻ bị xóa vẫn nhận được lệnh `deprovision` khi kết nối lại, vì dòng `device_removal` vẫn còn sau khi trẻ bị xóa. Mỗi hồ sơ thêm làm tăng 84 byte cho mỗi nhịp (xem `03 §10.3`); không trường nào mang mức sử dụng của các máy khác, hạn mức được đếm theo từng máy.

**Command (đẩy qua WS, envelope có chữ ký):**

```json
{"body": {"cmd_id": "0192f0d1-…", "kind": "add_minutes", "args": {"minutes": 15},
          "device_id": "0192f0c4-…", "child_id": "0192aaa1-…", "actor_display": "Mẹ",
          "issued_at": "2026-10-27T09:16:10Z", "not_after": "2026-10-27T09:21:10Z"},
 "alg": "Ed25519", "kid": "srv-2026-10", "sig": "base64(sign(JCS(body)))"}
```

`actor_display` là tên hiển thị của phụ huynh gửi lệnh (NT4), lấy từ phiên và được ký; server bỏ khoảng trắng hai đầu và cắt còn tối đa 64 ký tự, tên rỗng thì bỏ trường này, vì agent loại cả lệnh nếu tên không hợp lệ. Lệnh hệ thống (`refresh_policy`, `purge`) không có trường này. `unlock` có thể kèm `args.minutes`. `child_id` bắt buộc với `lock`, `unlock` và `add_minutes` (thiếu thì agent loại lệnh là `malformed`), tùy chọn với `refresh_policy` và `purge`; server luôn ký `child_id`, và agent từ chối lệnh không phải của trẻ của mình bằng `wrong_child`.

**Trả lời yêu cầu của trẻ (T-048):** duyệt `more_time` là một lệnh `add_minutes` kèm thêm `"request_id": "<eid>"`. Mọi kết quả khác là một lệnh `request_decided`:

```json
{"body": {"cmd_id": "0192f0e2-…", "kind": "request_decided",
          "args": {"request_id": "0192f0d9-…", "decision": "rejected", "reason_code": "by_parent"},
          "device_id": "0192f0c4-…", "child_id": "0192aaa1-…", "actor_display": "Mẹ",
          "issued_at": "2026-10-27T09:20:00Z", "not_after": "2026-10-27T21:20:00Z"},
 "alg": "Ed25519", "kid": "srv-2026-10", "sig": "base64(sign(JCS(body)))"}
```

`decision` là `approved` (duyệt một `wrong_block`; chính luật mới đến cùng chính sách mới) hoặc `rejected`. `reason_code` là `by_parent`, `expired` (không ai trả lời kịp; lệnh hệ thống, không có `actor_display`) hoặc `not_delivered` (một `add_minutes` đã duyệt quá `not_after` + 2 phút mà chưa có ack; chỉ gửi một lần). Lệnh sống 12 giờ. `request_id` chỉ được có ở `add_minutes` và `request_decided`; `request_decided` bắt buộc có `child_id`, `request_id` và `decision`, không có `minutes`. Agent lưu quyết định trước khi gửi ack và gửi lại quyết định khi tray kết nối nếu cần. Với lệnh `add_minutes` gắn với yêu cầu, tray nhận số phút bộ đếm đã cấp. Nếu lệnh bị từ chối, tray nhận mã `not_applied`.

Agent kiểm tra: chữ ký đúng, `device_id` của mình, `child_id` đã được gắn vào máy này (T-084), `not_after` chưa qua (chống replay), `cmd_id` chưa thực thi (idempotent) → thực thi cho trẻ đó → `POST /commands/{id}/ack`. "Đã được gắn" nghĩa là tập hồ sơ trên máy của agent, không bao giờ là map của server. `deprovision` là loại lệnh duy nhất được nhận cho một trẻ đang được gắn trên máy, đang có trong dấu xóa (tombstone) hoặc đã bị xóa xong (hai trường hợp sau trả `done`); mọi loại lệnh khác vẫn bị từ chối với trẻ chưa được gắn (spec T-084 §3.10).

**Gửi `deprovision` (T-094).** Server ký lệnh từ dòng `device_removal` mỗi lần gửi; lệnh không có `actor_display`, không có `minutes`, và bắt buộc có `child_id`. Lệnh đứng đầu `pending_commands`; lượt gửi lại qua WebSocket cũng chọn lệnh này trước (được tính trước vào giới hạn tổng cộng 20 lệnh) nhưng, như mọi khung gửi lại, gửi theo thứ tự `issued_at`. Sau khi gỡ liên kết, các lệnh còn chờ cho trẻ đó (`lock`, `add_minutes`, …) không còn được gửi qua đường nào nữa. Trước `not_after` (5 phút) mọi đường gửi đều dùng cùng `cmd_id` và cùng các byte; sau đó heartbeat kế tiếp tạo `cmd_id` mới (cập nhật có điều kiện, nên hai heartbeat đồng thời chỉ tạo một lần); lượt gửi lại qua WebSocket không bao giờ tạo lệnh. Lệnh đã bị từ chối không bao giờ được gửi lại: sau `rejected` + `expired` thì heartbeat kế tiếp tạo lệnh mới ngay; sau mọi mã khác (`unknown_kind`, `malformed`, …) lần thử sau chờ 1 giờ, và hết chờ khi heartbeat báo `agent_version` mới (lệnh mà bản cũ bỏ không trả lời khi đó được tạo lại ngay, không bị coi là bị từ chối). Lệnh hết hạn mà không có ack dù đã có heartbeat mang nó đi (agent bỏ lệnh mà không báo, ví dụ chữ ký sai) cũng được coi là bị từ chối như vậy; lệnh máy chưa từng nhận thì được tạo lại ngay.

**Gửi `purge` (T-046).** Cùng quy tắc giao lệnh, từ dòng `history_purge`: `purge` đứng sau `deprovision` và trước các lệnh đã lưu trong `pending_commands` (tất cả trong giới hạn `MAX_PENDING`), và lần phát lại qua WebSocket cũng gửi lệnh đang còn hạn. Gửi đúng các byte cũ cho tới `not_after`, sau đó tạo `cmd_id` mới; bị từ chối thì lần sau chờ 1 giờ (trả lời `expired` thì tạo lại ngay; `agent_version` mới thì hết phải chờ). Một điểm khác: lệnh `purge` hết hạn mà không được trả lời thì được tạo lại ở heartbeat kế tiếp thay vì chờ, vì dòng của nó còn đóng việc upload của trẻ từ máy đó, nên mất một ack `done` không được giữ việc upload bị đóng suốt một giờ (net review I2). Ack `done` của chính thiết bị đó cho `cmd_id` hiện tại xóa dòng và mở lại upload; gỡ trẻ khỏi máy hoặc thu hồi thiết bị cũng xóa dòng.

### 6.2 Định dạng chính sách đã ký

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

- **JCS (RFC 8785)** chuẩn hóa JSON trước khi ký → cùng nội dung = cùng byte, bất kể thứ tự khóa/khoảng trắng.
- Agent từ chối nếu: chữ ký sai, `kid` không có trong bộ khóa ghim, `version ≤ version_hiện_tại` (chống **rollback**), `child_id` khác.
- **Mỗi trẻ một policy (T-084).** Policy thuộc về một trẻ và là cùng một tài liệu đã ký trên mọi máy mà trẻ đó dùng; vì vậy hạn mức, lịch, ngân sách, app và tên miền chỉ cần đặt một lần cho mỗi hồ sơ trẻ. Agent giữ `version` và ngưỡng chống rollback **theo từng trẻ** và từ chối policy có `child_id` chưa được gắn vào máy này. Định dạng body không đổi (`schema_version` vẫn là 1).
- **Lịch 7×48 = 336 bit = 42 byte** — nhỏ, so sánh bằng phép bit, base64 chỉ 56 ký tự.
- `schema_version` hiện là **1**. Agent từ chối trường lạ trong `body`, nên muốn thêm trường phải tăng `schema_version` và sửa parser của agent trước. Server và agent dùng chung một model (`ogk_core.protocol.messages.PolicyBody`). `GET /policy` trả nguyên chữ ký đã lưu, `ETag` là `"v<version>"`.

## 7. Các luồng giao thức (đặc tả bắt buộc trong báo cáo)

### 7.1 Ghép đôi

1. Phụ huynh tạo mã: server sinh 40 bit ngẫu nhiên (`secrets`) → 8 ký tự Crockford Base32 (không nhầm 0/O, 1/I), lưu **băm** của mã, hạn 10 phút, 1 lần.
2. Agent lần đầu: sinh cặp khóa Ed25519 của thiết bị (private key bảo vệ bằng DPAPI machine scope), gửi `{code, fingerprint_hash, agent_pubkey}`. Fingerprint = `SHA256(MachineGuid || salt_cài_đặt)` — không gửi MAC/serial thô (NT2).
3. Server: tra mã theo `SHA256(mã)` (không bao giờ so sánh mã gốc nên thời gian phản hồi không lộ gì về mã — đáp ứng yêu cầu "so sánh hằng thời gian", xem spec T-011 §5), rate-limit 5 lần/phút/IP, tạo `device` (cài lại trên cùng máy → thu hồi thiết bị cũ, dù thiết bị đó thuộc gia đình nào: trường hợp hiếm, chấp nhận, xem spec T-011 §8), trả `device_id`, `child_id`, `access` (15 phút), `refresh` (30 ngày, xoay vòng), public key **ký policy** + `kid` (agent pin), `server_time`. Policy lấy ngay sau đó bằng `GET /policy`. Ghi audit `consent_recorded` (người đồng ý là phụ huynh của bé; ai tạo mã chỉ được ghi từ T-050). Mọi lỗi theo problem+json với `code` ổn định (`enroll_code_not_found` / `enroll_code_used` / `enroll_code_expired` / `rate_limited`).
4. **Chọn tài khoản Windows (T-084, chỉ cục bộ).** Một trình hướng dẫn cục bộ trên máy (quyền Administrator) liệt kê các **tài khoản Windows không phải quản trị viên** của máy và phụ huynh chọn tài khoản của trẻ; agent lưu `SID → child_id` trong `profiles.json`. Không có thông tin nào về tài khoản được gửi lên server.
5. **Thêm một trẻ khác trên cùng máy (T-084):** phụ huynh tạo mã cho trẻ đó; trên máy, trình hướng dẫn "Thêm hồ sơ trẻ" (Administrator) chọn tài khoản và nhập mã; agent gọi `POST /devices/{did}/profiles {code}` bằng token của thiết bị. Server tra mã theo giá trị băm, kiểm tra trẻ và thiết bị thuộc cùng một phụ huynh, thêm `device_profile`, ghi audit `consent_recorded` + `device.profile_bound` và trả `201 {child_id}`; sau đó policy được lấy bằng `GET /policy?child_id=`. Gắn lại cùng một cặp là idempotent (tài khoản Windows được tạo lại có SID mới và được ánh xạ lại bằng một mã mới). Mã mới cho một trẻ đã gắn thì trả 200, mã bị dùng hết và chỉ ghi audit `consent_recorded`.
6. **Cùng một trẻ trên máy khác (T-084):** một mã mới cho cùng trẻ đó và một lần `/enroll` bình thường trên máy kia.

Chỉ `{code}`, `{child_id}` và policy đã ký đi qua mạng; không bao giờ gửi tên hay SID của tài khoản Windows. Cài lại trên một máy đã ghép đôi sẽ thu hồi thiết bị cũ như ở bước 3, trong cùng giao dịch tạo thiết bị mới, và các trẻ khác đã gắn vào máy đó phải được thêm lại (spec T-084 D10.1).

### 7.2 Heartbeat 60 s và đồng bộ chính sách

```mermaid
sequenceDiagram
  participant A as Agent
  participant S as Server
  loop mỗi 55 s ± 5 s (luôn ≤ 60 s)
    A->>S: POST /heartbeat {policy_version: 41, …}
    S-->>A: {latest_policy_version: 42, pending_commands: [...], server_time}
    alt lệch version
      A->>S: GET /policy?child_id=An  (If-None-Match: "An:v41")
      S-->>A: 200 policy v42 (đã ký)
      A->>A: verify → activate → publish PolicyActivated
    end
    opt outbox không rỗng
      A->>S: POST /events:batch (gzip, ≤ 500)
      S-->>A: {accepted: [eid…], duplicate: [eid…]}
      A->>A: xóa các eid đã nhận khỏi outbox
    end
  end
```

Khi có nhiều hồ sơ, heartbeat mang `policy_versions` và phản hồi mang `latest_policy_versions` (§6.1); agent lấy policy của mọi trẻ có phiên bản khác. Policy của một trẻ không đang hoạt động được xác minh và lưu lặng lẽ, và chỉ được kích hoạt khi trẻ đó trở thành trẻ đang hoạt động.

Chu kỳ danh nghĩa "60 s" nhưng thực tế **55 ± 5 s** để độ trễ tệ nhất vẫn ≤ 60 s (F4.2). *Jitter* để nhiều thiết bị không gửi đồng loạt (tránh "thundering herd" — liên hệ congestion, slide 3-108).

### 7.3 Lệnh khẩn qua WebSocket (≤ 5 s)

Agent **chủ động** mở kết nối WSS tới server và giữ mở (server không thể chủ động kết nối vào máy trẻ vì máy trẻ nằm sau NAT — xem phân tích ở [`03 §6`](03_NETWORK_ANALYSIS.md)). Ping 25 s giữ ánh xạ NAT. Server chỉ xác thực lúc bắt tay (không đóng khi token hết hạn, vì agent chỉ xoay token sau HTTP 401) và đóng ngay bằng `4403` khi máy bị thu hồi. Khi phụ huynh lưu luật, server đẩy thêm một lệnh `refresh_policy` có chữ ký (sống 5 phút, không lưu DB, không có `actor_display`, gộp tối đa một lệnh mỗi 15 s cho mỗi trẻ) để luật tới máy trong khoảng một giây. Mất kết nối → reconnect backoff lũy thừa có jitter (1, 2, 4, … tối đa 30 s), đồng thời heartbeat giảm xuống 10 s cho tới khi WS lên lại → vẫn đảm bảo lệnh tới trong thời gian chấp nhận được.

**Lệnh được định tuyến theo trẻ (T-084).** `lock` chỉ có tác dụng nếu trẻ đó đang hoạt động (nếu không, agent ack là không áp dụng); `unlock` và `add_minutes` tác động lên sổ giờ của trẻ đó dù một trẻ khác đang đăng nhập; `refresh_policy` chỉ cập nhật cache của trẻ đó; `purge` (xóa lịch sử) chỉ xóa các dòng outbox và cache rollup cục bộ của trẻ đó; liên kết, policy đã ký, ngưỡng rollback, bộ đếm hạn mức hôm nay và nhật ký thay đổi luật vẫn giữ. Gỡ một trẻ khỏi máy là một lệnh khác, `deprovision` (có chữ ký, cho một trẻ, được ký lại ở mỗi lần gửi, §6.1): lệnh này xóa policy, ngưỡng rollback, bộ đếm, nhật ký thay đổi luật, ánh xạ và các dòng outbox của trẻ đó, và khi không còn hồ sơ nào thì máy ngừng áp dụng luật.

### 7.4 Ngoại tuyến và đồng bộ lô

- Mọi sự kiện ghi vào `outbox` (SQLite, `synchronous=NORMAL` trong WAL) **trước** khi xử lý tiếp.
- Khi có mạng: gửi theo lô theo thứ tự `eid` (UUIDv7 tăng dần). Server `ON CONFLICT(eid) DO NOTHING` → gửi lại bao nhiêu lần cũng không đếm trùng.
- Giới hạn outbox 50 000 sự kiện (~ 5 MB); vượt → gộp `domain_query` theo giờ trước khi bỏ.

### 7.5 Xóa dữ liệu

`DELETE /children/{cid}/data` → server commit một transaction ngắn (đánh dấu trẻ, xóa rollup và yêu cầu của trẻ, mở dòng `history_purge` và tạo lệnh `purge` cho từng thiết bị active có `device_profile` của trẻ, ghi audit `child.history_deleted` không chứa dữ liệu sử dụng), đẩy từng lệnh `purge` qua WebSocket, rồi xóa sự kiện của trẻ theo lô 5 000 (§5) và trả 202 `{devices}` → agent xóa các dòng outbox và cache rollup cục bộ **của trẻ đó** (liên kết, policy đã ký, ngưỡng rollback, bộ đếm hôm nay và nhật ký thay đổi luật vẫn giữ) → ack `done`, việc này xóa dòng `history_purge`. Thiết bị offline nhận lệnh ở heartbeat kế tiếp. Các sự kiện còn chờ trong outbox cũ không được tạo lại dữ liệu, nên ingest từ chối dòng của trẻ đó theo từng cặp (thiết bị, trẻ) cho tới khi thiết bị đó ack purge (`rejected` trong biên nhận, lý do phía server `purge_pending`; agent bỏ các dòng đó); một máy offline không chặn các máy khác (spec T-084 D5). Agent hiện nay xóa toàn bộ outbox và sổ thời lượng khi nhận `purge`; việc chỉ xóa dòng của đúng trẻ đó là phần SV-Client làm (T-084).

### 7.6 Hồ sơ đang hoạt động trên máy dùng chung (T-084)

```mermaid
sequenceDiagram
  participant W as Windows (WTS)
  participant R as ProfileResolver
  participant B as EventBus
  participant D as PolicyEngine / ScreenTimeMeter / AppGuard / DnsGuard
  W->>R: logon / logoff / lock / unlock / console connect / disconnect / resume
  R->>R: phiên console → WTSQueryUserToken → TokenUser SID → profiles.json
  alt có ánh xạ tới một trẻ
    R->>B: ActiveProfileChanged(An, resolved=true)
  else tài khoản phụ huynh (đã xác nhận không có ánh xạ)
    R->>B: ActiveProfileChanged(None, resolved=true)
  else chưa xác định
    R->>B: ActiveProfileChanged(None, resolved=false)
  end
  B->>D: checkpoint trẻ cũ, nạp policy và bộ đếm của trẻ mới,<br/>đổi snapshot DNS, xóa và flush các cache
```

| Sự kiện | Hành động |
|---|---|
| logon / console connect | phân giải → `ActiveProfileChanged`; nạp policy và bộ đếm của trẻ đó; flush cache DNS |
| lock | tạm dừng đếm, giữ nguyên liên kết |
| disconnect / logoff | checkpoint và tạm dừng bộ đếm của trẻ đó; hủy bộ hẹn giờ ân hạn của trẻ |
| khởi động / resume | đối soát phiên console, trạng thái khóa, SID và ánh xạ trước khi cưỡng chế |
| chưa xác định (không có console, tra token thất bại) | pass-through, trạng thái tạm dừng hiển thị rõ, thử lại |

Trình cài đặt đặt `HideFastUserSwitching=1` (có công bố, khôi phục giá trị cũ khi gỡ cài đặt) nên thông thường chỉ có một phiên người dùng. Đây là biện pháp hỗ trợ sử dụng, không phải ranh giới bảo mật (Windows Home có thể bỏ qua nó, và `tsdiscon`, RDP hoặc một phiên đã mở sẵn vẫn cho phép có phiên thứ hai); khi agent thấy nhiều hơn một phiên người dùng, nó ghi log cảnh báo không chứa dữ liệu cá nhân `concurrent_user_sessions_detected`.

## 8. Hướng dẫn mở rộng (dành cho dev sau này)

| Muốn thêm | Làm gì | Không cần sửa |
|-----------|--------|---------------|
| Loại luật mới (vd "chỉ cho dùng app học tập 19h–21h") | Lớp `HomeworkRule(Rule)` + đăng ký `RuleRegistry` + trường mới trong policy body (tăng `schema_version`) + form dashboard | `PolicyEngine`, `AppGuard` |
| Lệnh khẩn mới | Lớp `Command` + handler phía agent + nút dashboard | `CommandChannel` |
| Bộ lọc DNS mới | Lớp `DnsFilter` + thêm vào pipeline config | `DnsServer`, upstream |
| Màn hình tray mới | Trang QML + view-model lắng nghe `TrayBridge`; chuỗi thêm vào `vi.json` + `en.json` | Service |
| Ngôn ngữ thứ ba | Thêm `locales/xx.json`, thêm mã vào `SUPPORTED`, quy tắc số nhiều trong `check_i18n.py` | Mọi code gọi `t()` |
| Đổi CSDL | URL SQLAlchemy + chạy Alembic | Use cases |
| Thêm nền tảng (Linux agent) | `platform/linux/*` cài đặt các Port | `ogk_core`, modules |

## 9. Cấu hình, log và quan sát

- **Cấu hình:** agent đọc `config.toml` bằng thư viện chuẩn `tomllib` và không có ghi đè qua biến môi trường, vì service chạy dưới SYSTEM không có đường môi trường an toàn. Server dùng `pydantic-settings`, nguồn: biến môi trường > `config.toml`. Bí mật server chỉ qua file quyền 600, không bao giờ commit: **hai khóa Ed25519 riêng** — `OGK_TOKEN_KEY_FILE` + `OGK_TOKEN_KID` (ký access token, chỉ server dùng) và `OGK_POLICY_KEY_FILE` + `OGK_POLICY_KID` (ký policy/lệnh, agent pin public key) — server từ chối khởi động nếu hai khóa trùng nhau hoặc trùng `kid`; cùng `OGK_DATA_KEY_FILE` (đúng 32 byte ngẫu nhiên, quyền 600, khóa AES-256-GCM của các cột `*_enc`; phải khác khóa lookup; thiếu hoặc không an toàn thì server không khởi động, T-051) và `OGK_LOOKUP_KEY_FILE` (đúng 32 byte ngẫu nhiên, quyền 600, khóa HMAC để tra cứu email; thiếu hoặc không an toàn thì server không khởi động, T-050). `OGK_ROLLUP_SEC` (mặc định 300, `0` tắt, tối đa 3 600: chu kỳ tổng hợp `daily_rollup` cho báo cáo, T-041; vòng đầu sau khi khởi động tính lại 90 ngày, mỗi vòng thứ 12 tính 8 ngày (T-112), các vòng khác 2 ngày), `OGK_REQUEST_SWEEP_SEC` (mặc định 60, `0` tắt, tối đa 3 600: chu kỳ quét hết hạn yêu cầu của trẻ, T-048) và `OGK_LOG_LEVEL` (`DEBUG`/`INFO`/`WARNING`, mặc định `INFO`) và `OGK_MAX_BODY_BYTES` (mặc định 262 144) do T-050 thêm. `OGK_DEMO_PASSWORD` chỉ dùng cho CLI dev `tools/dev_enroll_code.py` (chạy được khi `OGK_ENV=dev`), không phải cấu hình của server. Đăng ký tài khoản phụ huynh được bật/tắt bằng `OGK_REGISTRATION` (`open` mặc định, hoặc `closed`; T-085) và cần SMTP vì email được xác minh trước; giới hạn yêu cầu đăng ký theo IP là `OGK_SIGNUP_PER_IP_HOUR` (mặc định 10/giờ); hạn mức mail toàn server là `OGK_MAIL_QUOTA_SIGNUP_DAY` (50) và `OGK_MAIL_QUOTA_RESET_DAY` (100). Mail đăng ký và mail đặt lại mật khẩu dùng `OGK_SMTP_HOST`, `OGK_SMTP_PORT`, `OGK_SMTP_SECURITY` (`starttls`/`tls`; `none` chỉ khi `OGK_SMTP_HOST` là một địa chỉ IP loopback viết dạng số, không nhận tên máy như `localhost`; cổng 465 bắt buộc `tls`, cổng 587 bắt buộc `starttls`), `OGK_SMTP_USERNAME`, `OGK_SMTP_PASSWORD_FILE` (quyền 600, mật khẩu ASCII), `OGK_SMTP_FROM` (một địa chỉ trơn như `ogk@org.example`, không có tên hiển thị), `OGK_PUBLIC_ORIGIN` để dựng link và kiểm tra `Origin` (bắt buộc từ T-050 vì đăng nhập kiểm `Origin`; phải là origin dạng chuẩn, HTTPS trừ `127.0.0.1`, `::1`, `localhost` khi phát triển, kiểm tra lúc khởi động), `OGK_OPERATOR_CONTACT` (liên hệ của bên vận hành, in trong mail báo đã đổi mật khẩu) và `OGK_MAIL_TIMEZONE` (múi giờ trong mail, mặc định `Asia/Ho_Chi_Minh`); không đặt `OGK_SMTP_HOST` thì tắt chức năng quên mật khẩu và đóng đăng ký (T-085). Bản demo dùng Gmail SMTP (`smtp.gmail.com:587`, `starttls`, App Password của tài khoản riêng của nhóm), là ngoại lệ duy nhất về bên thứ ba (`PRIVACY.md`); dự phòng là sink cục bộ trên `127.0.0.1`. Job nền chỉ làm phần việc cơ sở dữ liệu rồi chuyển mail cho một hàng gửi riêng (mỗi mail một task, tối đa 100 mail chờ, tối đa 2 phiên SMTP cùng lúc), nên không job nào phải chờ SMTP và thời điểm nhận mail không tiết lộ email nào có tài khoản. Các dòng `signup_request` và `password_reset` được giữ 24 giờ (hạn mức mail đếm trên chúng) rồi bị một worker chạy mỗi giờ xóa (T-085; T-046 có thể gộp vào job lưu trữ).
- **Log:** structlog JSON ở mức `OGK_LOG_LEVEL` (mặc định `INFO`, nên dòng DEBUG mỗi heartbeat không được ghi); processor `keep_allowed_keys` của server (`infra/logging_setup.py`, T-050) xóa mọi khóa nằm ngoài danh sách cho phép, và test sẽ lỗi nếu một lệnh log của server dùng khóa ngoài danh sách; agent log tại `C:\ProgramData\OGK\logs` (xoay vòng 5 × 2 MB). Processor `drop_private_keys` của agent chỉ giữ các khóa thuộc một danh sách cho phép cố định (`ALLOWED_KEYS` trong `service/logging_setup.py`); test sẽ lỗi nếu một lệnh log dùng khóa ngoài danh sách.
- **Chỉ số:** endpoint `/metrics` (Prometheus text, chỉ localhost) — số kết nối WS, độ trễ lệnh, kích thước outbox trung bình.
- **Health:** `/healthz` (sống), `/readyz` (khóa ký đã nạp; DB ghi được và schema ở đúng Alembic head mà code cần — chưa chạy `alembic upgrade head` thì 503; mọi worker đã khởi động vẫn còn chạy, T-124). Kết quả kiểm tra DB được giữ 10 giây, nên gọi dồn dập cũng không giữ khóa ghi. Câu trả lời 503 luôn là `not_ready`; lý do chỉ nằm trong log. Khi một job nền lỗi, log có `error_class` (tên lớp lỗi), không có nội dung lỗi.
