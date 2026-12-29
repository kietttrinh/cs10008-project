# 05 — Hướng dẫn triển khai chi tiết

> Từ máy trắng đến bản demo. Mỗi bước có lệnh cụ thể, code khung và "Definition of Done". Phần lõi đã được chuyển vào `packages/` và `apps/` và **đã chạy test** (bản gốc vẫn giữ ở [`reference/`](../reference/)) (pytest, Linux) cho phần lõi: domain (lịch, đếm giờ, chống chỉnh đồng hồ), DnsGuard (UDP+TCP, pipeline, SafeSearch, cache) và server (ingest idempotent, chống IDOR, ký lệnh, WebSocket). Phần gọi API Windows (service, WMI, DPAPI, firewall, tray) là khung **phải chạy thử trên Windows** khi triển khai.

---

## 0. Phân vai nhóm 3 người

| Vai | Phụ trách | Mục trong tài liệu này |
|-----|-----------|------------------------|
| **SV-Client** | Agent service trên máy trẻ + `ogk_core/domain` | §2 (lõi domain), §4.1–4.11 (service, AppGuard, DNS, firewall, SyncClient, WS, outbox, IPC phía service), §4.13 (đóng gói) |
| **SV-Server** | Backend, DB, bảo mật, hạ tầng | §1.3 (Caddy), §3.1–3.6 (server, use case, ingest, audit, retention, WS hub), §7 (vận hành) |
| **SV-UI** | Tray + dashboard + i18n | §3.7 (dashboard HTMX), §4.12–4.12b (tray, đa ngôn ngữ) |

Phân công thư mục, công việc và kế hoạch tuần: [`10_ASSIGNMENTS.md`](10_ASSIGNMENTS.md). Khung code đã dựng sẵn trong `packages/` và `apps/`, mỗi file ghi `Owner: … · Task: …`.

## 1. Chuẩn bị môi trường

### 1.1 Máy dev (Windows/Linux/macOS)

```bash
# Cài uv (quản lý Python + gói)
curl -LsSf https://astral.sh/uv/install.sh | sh        # Windows: powershell -c "irm https://astral.sh/uv/install.ps1 | iex"
uv python install 3.12

git init ogk && cd ogk
uv init --lib packages/ogk_core
uv init --app apps/server
uv init --app apps/agent
```

`pyproject.toml` gốc:

```toml
[project]
name = "ogk"
version = "0.1.0"
requires-python = ">=3.12,<3.13"

[tool.uv.workspace]
members = ["packages/*", "apps/*"]

[tool.ruff]
line-length = 110
target-version = "py312"
[tool.ruff.lint]
select = ["E", "F", "I", "B", "UP", "S", "ASYNC", "RUF"]   # S = bandit (bảo mật)

[tool.mypy]
strict = true
packages = ["ogk_core"]

[tool.pytest.ini_options]
asyncio_mode = "auto"

[tool.importlinter]
root_packages = ["ogk_core", "ogk_server", "ogk_agent"]
[[tool.importlinter.contracts]]
name = "Core độc lập framework/OS"
type = "forbidden"
source_modules = ["ogk_core"]
forbidden_modules = ["fastapi", "sqlalchemy", "win32api", "win32service", "PySide6", "httpx"]
```

Phụ thuộc:

```bash
uv add --package ogk-core pydantic cryptography tldextract babel
uv add --package ogk-server fastapi "uvicorn[standard]" "sqlalchemy[asyncio]" aiosqlite alembic \
       argon2-cffi pyjwt pyotp jinja2 pydantic-settings structlog python-multipart
uv add --package ogk-agent httpx[http2] websockets dnslib psutil structlog pydantic-settings
uv add --package ogk-agent "pywin32; sys_platform == 'win32'" "PySide6-Essentials; sys_platform == 'win32'" "wmi; sys_platform == 'win32'"
uv add --dev pytest pytest-asyncio hypothesis respx dnspython ruff mypy import-linter pre-commit detect-secrets
```

### 1.2 Máy lab

| Máy | Vai trò | Cấu hình |
|-----|---------|----------|
| VM Windows 11 "child-pc" | Agent | 2 tài khoản: `ParentAdmin` (Administrators), `An` (**Standard**). Snapshot trước khi cài |
| Linux VM / máy thật / VPS | Server | Ubuntu 24.04, Caddy, Python 3.12, IP cố định (DHCP reservation) `192.168.1.10`, tên `ogk.lan` |
| Điện thoại | Dashboard | Cùng Wi-Fi hoặc qua Internet nếu VPS |

Đặt tên `ogk.lan`: thêm bản ghi DNS tĩnh ở router, **hoặc** để agent cấu hình `server_host = 192.168.1.10` và chứng chỉ có SAN IP.

### 1.3 Caddy + chứng chỉ lab

```caddy
# /etc/caddy/Caddyfile
{
  # CA nội bộ của Caddy — xuất root CA để nhúng vào bộ cài agent
  local_certs
}
ogk.lan, 192.168.1.10 {
  tls internal {
    protocols tls1.3
  }
  encode zstd gzip
  request_body { max_size 256KB }
  reverse_proxy 127.0.0.1:8000 {
    header_up X-Real-IP {remote_host}
    stream_close_delay 5m   # `caddy reload` giữ các WebSocket thêm 5 phút thay vì đóng hết cùng lúc (T-044)
  }
  import security_headers   # xem 04_SECURITY_CIA §5.7
}
```

```bash
sudo caddy trust                               # tạo/ghi root CA
sudo cp /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt apps/agent/installer/ogk_ca.crt
# Tính SPKI pin của chứng chỉ lá để nhúng vào agent:
openssl s_client -connect ogk.lan:443 -servername ogk.lan </dev/null 2>/dev/null \
 | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

> Caddy tự gia hạn chứng chỉ lá `tls internal` (mặc định ~12 giờ) và **có thể đổi khóa**. Vì vậy agent mặc định **ghim CA OGK** (chỉ tin CA này, không tin kho hệ thống); ghim SPKI lá là lớp bổ sung chỉ bật khi nhóm tự cấp chứng chỉ lá dài hạn với khóa cố định (`tls /etc/ogk/leaf.crt /etc/ogk/leaf.key` tạo bằng `mkcert`/`step-ca`).

## 2. Lõi domain `ogk_core` (tuần 1–2)

Code đầy đủ và test: [`reference/core.py`](../reference/core.py), [`reference/test_core.py`](../reference/test_core.py).

### 2.1 Lịch 7×48 bằng bitmask

```python
class Schedule:
    """336 bit = 42 byte. bit i = ô (weekday*48 + slot), slot = giờ*2 + (phút >= 30)."""

    def is_open(self, weekday: int, slot: int) -> bool:
        i = weekday * 48 + slot
        return bool(self._bits[i // 8] >> (7 - i % 8) & 1)
```

Test property-based (hypothesis): đặt ô bất kỳ → đọc lại đúng; mã hóa base64 → giải mã → bằng nhau.

### 2.2 Giờ tin cậy và chống chỉnh đồng hồ

Ý tưởng: **không bao giờ dùng `datetime.now()` để đếm**. Đếm bằng `time.monotonic()` (Windows: `QueryPerformanceCounter`/`GetTickCount64` — không bị người dùng chỉnh). Ngày hiện tại = *mốc giờ server* (nhận ở mỗi heartbeat) + thời gian đơn điệu trôi qua.

`TrustedTime.sync()` chỉ chấp nhận dấu thời gian từ kênh máy chủ đã xác thực nếu mới hơn dấu thời gian đã chấp nhận gần nhất. Chỉ lần đồng bộ được chấp nhận đầu tiên có thể đưa giờ tin cậy lùi lại, chẳng hạn khi đồng hồ bị chỉnh tiến trước lúc khởi động. Các lần sau cập nhật mốc giờ và giữ giờ tin cậy không giảm. Sau lần đồng bộ đầu tiên, giờ đã lưu không còn được dùng làm giới hạn dưới. Nếu giờ tin cậy lùi, bộ đếm lưu trạng thái ngay. Khi mức lùi vượt 120 giây và ngày tính hạn mức đang sau ngày của máy chủ, bộ đếm sửa ngày theo múi giờ chính sách và tính lại hạn mức cho ngày đó; nếu chưa có chính sách thì việc sửa ngày chờ đến khi có. Thời gian đã dùng, phút được cấp thêm và cảnh báo vẫn được giữ đến lần đặt lại hạn mức tiếp theo.

```python
class TrustedTime:
    def now(self) -> datetime:
        t = self._anchor_wall + timedelta(seconds=self.clock.monotonic() - self._anchor_mono)
        self._high_water = max(self._high_water, t)
        return self._high_water

    def tampered(self) -> bool:  # lệch > 2 phút so với giờ tin cậy
        return abs((self.clock.wall() - self.now()).total_seconds()) > 120
```

Vấn đề còn lại và cách xử lý:

| Tình huống | Xử lý |
|-----------|-------|
| Reboot (monotonic reset) | Lưu `(last_trusted_time, used_today, boot_id)` mỗi 30 s; khi khởi động offline: `trusted = max(last_trusted_time, wall_clock)` → chỉnh lùi không có tác dụng; chỉnh tiến chỉ làm *mất* quota của chính trẻ (sang ngày mới sớm thì được reset!) → chặn bằng quy tắc: **reset ngày chỉ khi online xác nhận** hoặc khi đã trôi qua ≥ 20 giờ đơn điệu kể từ lần reset trước |
| Máy ngủ/hibernate | `dt` mỗi tick bị kẹp ≤ 5 s → thời gian ngủ không được tính; thêm sự kiện `PBT_APMSUSPEND/RESUME` từ SCM |
| Lệch nhẹ do NTP | Ngưỡng tamper 120 s, chỉ cảnh báo |

### 2.3 UsageMeter (State machine)

Xem `reference/core.py` — đã kiểm thử: quota 3 phút khóa sau ân hạn 60 s (F1.1), cảnh báo đúng 10/5/1 phút (F1.4), không tính idle > 300 s hay màn hình khóa (F1.3), lùi đồng hồ 3 giờ không tăng quota (F1.5), ngủ máy không tính, cộng giờ mở khóa.

**Sai số ±30 s/giờ**: tick 1 Hz, mỗi tick cộng `dt` thực đo từ monotonic (không cộng cố định 1 s) → sai số chỉ do độ trễ phát hiện idle (≤ 1 tick). Kiểm chứng bằng `tools/accuracy_test.py` chạy 1 giờ so với đồng hồ bấm tay.

### 2.4 Ngân sách theo nhóm (F1.6)

`UsageMeter` tổng + `dict[Category, UsageMeter]` cho nhóm có giới hạn. App đang ở **foreground** quyết định nhóm nào được trừ (tray báo `GetForegroundWindow → PID → exe`). Chỉ gửi tên exe, không gửi tiêu đề cửa sổ (NT2).

## 3. Server (tuần 1–4)

Code tham chiếu: [`reference/server.py`](../reference/server.py) + test.

### 3.1 Composition root

```python
# apps/server/ogk_server/main.py
from contextlib import asynccontextmanager


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()  # pydantic-settings, đọc env
    engine = create_async_engine(settings.db_url, connect_args={"check_same_thread": False})
    async with engine.begin() as c:  # SQLite: bật WAL + khóa ngoại
        await c.exec_driver_sql("PRAGMA journal_mode=WAL")
        await c.exec_driver_sql("PRAGMA foreign_keys=ON")
    app.state.container = Container(settings, engine)  # DI: repos, signer, hub, rate limiter
    tasks = [asyncio.create_task(w.run()) for w in app.state.container.workers()]  # retention, rollup
    yield
    for t in tasks:
        t.cancel()
    await engine.dispose()


dev = os.getenv("OGK_ENV") == "dev"  # đóng mặc định: không đặt OGK_ENV cũng như prod
# Không bao giờ có /docs, /redoc: Swagger UI/ReDoc tải script từ CDN (danh sách cấm 3)
app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url="/openapi.json" if dev else None)
app.include_router(auth.router, prefix="/api/v1")
app.include_router(agent_api.router, prefix="/api/v1")
app.include_router(parent_api.router, prefix="/api/v1")
app.include_router(web.router)  # dashboard HTMX
app.add_middleware(RateLimitMiddleware)
app.add_middleware(CSRFMiddleware, exempt_prefixes=("/api/v1/heartbeat", "/api/v1/events", "/ws"))
```

Chạy: `uv run uvicorn ogk_server.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1 --workers 1 --ws-ping-interval 120 --ws-ping-timeout 20 --ws-max-size 16384`

`--proxy-headers` (Uvicorn bật sẵn theo mặc định) đã thay địa chỉ client bằng giá trị trong `X-Forwarded-For` trước khi app đọc, nên `--forwarded-allow-ips` phải liệt kê **đúng các địa chỉ** trong `OGK_TRUSTED_PROXIES` (mặc định `127.0.0.1`, tức Caddy). Đặt `'*'` thì client tự chọn được IP dùng cho rate limit và audit.

### 3.2 Use case mẫu: phát hành chính sách

```python
class PublishPolicy:
    """Application service: 1 transaction = kiểm tra version + ký + lưu + audit; nudge chạy sau commit."""

    def __init__(self, uow: UnitOfWork, signer: PolicySigner, nudger: PolicyNudger, clock: Clock): ...

    async def __call__(
        self, actor: Actor, child_id: UUID, edit: PolicyEdit, base_version: int, ip: str | None
    ) -> PublishResult:
        if actor.role != "parent":
            raise NotFound  # chỉ phụ huynh đặt luật (NT4)
        async with self.uow as u:
            child = await u.children.get_owned(child_id, actor)  # chống IDOR, trước khi lộ bất kỳ version nào
            latest = await u.policies.latest(child.id, actor)
            current = latest.version if latest else 0
            unchanged = latest is not None and same_settings(latest.body, edit)
            if base_version > current or (base_version < current and not unchanged):
                raise PolicyConflict(current)  # 409: có người lưu trước
            if unchanged:  # form gửi lại, hoặc retry sau khi mất 200
                return PublishResult(current, changed=False)
            body = next_body(base, edit, policy_id=uuid4(), version=current + 1, issued_at=now, display=actor.display)
            new = NewPolicy(id=..., version=current + 1, body=body, signature=self.signer.sign(body), kid=self.signer.kid, ...)
            await u.policies.add(child, new)  # UNIQUE(child_id, version): chốt chặn cuối
            for action, old, changed in audit_changes(latest_body, body):  # mỗi nhóm thay đổi một dòng
                await u.audit.append(actor, ip, action, f"child:{child.id}", old, changed)
            await u.commit()
        await self._nudge(child.id, new.version)  # sau commit; tối đa 1 giây, lỗi chỉ ghi log, không ném
        return PublishResult(new.version, changed=True)
```

- `base_version` là version trang dashboard đang giữ (`GetScheduleSettings` trả về dưới tên `policy_version`; 0 nếu trẻ chưa có policy). Version cũ là conflict, trừ khi nội dung gửi lên đúng bằng bản đang áp dụng.
- `next_body` sao chép body mới nhất, chỉ thay quota và hai lưới, đóng dấu `set_by` và thời gian, rồi kiểm tra kết quả bằng `PolicyBody` strict của chính agent **trước khi** ký. Mọi thứ task này không sửa được giữ nguyên.
- Với cơ sở dữ liệu không có `BEGIN IMMEDIATE` (PostgreSQL), thua cuộc đua sẽ ra `VersionTaken` từ `policies.add`; use case đổi nó thành cùng `PolicyConflict`.
- **Gia hạn (F4.7).** Policy đã ký hết hạn sau 7 ngày kể từ lúc phát hành, nên một gia đình không bao giờ sửa luật sẽ có mọi máy báo `policy_expired` từ ngày 8. `RenewPolicies` (chạy mỗi giờ bởi `workers/policy_renewal.py`, khởi động trong lifespan của server; `OGK_POLICY_RENEWAL_SEC`, 0 là tắt) lấy mọi trẻ có policy mới nhất hết hạn trong vòng 3 ngày và lưu `version + 1` với **cùng luật**: `renewed_body` chỉ đổi `policy_id`, `version`, `issued_at` và `expires_at`, nên `set_by` và `created_by` vẫn là của phụ huynh và không có gì được ghi audit như một thay đổi luật. Đó là một version mới, không bao giờ ký lại, nên ngưỡng chống rollback của agent vẫn đúng. Việc chạy theo từng trẻ, máy có online hay không không quan trọng: máy từng offline thấy `latest_policy_version` cao hơn ở heartbeat kế tiếp. Mỗi trẻ một transaction; phụ huynh lưu trước thì thắng (`VersionTaken` → bỏ qua); một trẻ hỏng được ghi log theo id và không chặn các trẻ còn lại. Nếu việc nền chết 7 ngày thì mọi policy đều hết hạn.

### 3.3 Ingest sự kiện idempotent

```python
stmt = sqlite_insert(EventRow).values(**e.model_dump()).on_conflict_do_nothing(index_elements=["eid"])
# PostgreSQL: from sqlalchemy.dialects.postgresql import insert → cú pháp giống hệt
```

Server **ghi đè** `device_id`/`child_id` theo token (hoặc từ chối nếu khác) — agent không được tự khai mình là thiết bị khác.

### 3.4 Audit hash chain

```python
async def append(self, actor, ip, action, target, old, new):
    prev = await self.s.scalar(select(AuditRow.hash).order_by(AuditRow.seq.desc()).limit(1)) or b"\0" * 32
    row = dict(
        ts=now_utc(),
        actor_id=actor.id,
        actor_role=actor.role,
        ip=ip,
        action=action,
        target=target,
        old_value=old,
        new_value=new,
    )
    h = hashlib.sha256(prev + jcs(jsonable(row))).digest()
    self.s.add(AuditRow(**row, prev_hash=prev, hash=h))
```

`verify_chain()` duyệt từ đầu theo `seq`, mỗi lần 1 000 dòng, tính lại bằng đúng `row_content()` / `row_hash()`; nó báo dòng hỏng đầu tiên và lý do: `bad_genesis` (dòng bị cắt từ đầu), `link_broken` (một dòng bị xóa, hoặc dòng trước bị viết lại kèm hash tính lại), `hash_mismatch` (dòng bị sửa). Hàm này dùng trong test và lệnh CLI `ogk_admin verify-audit` của bên vận hành (T-085, T-047); lệnh chỉ in số dòng, `seq` và hash cuối (mã thoát 0 nếu nguyên vẹn, 1 nếu hỏng). `--anchor SEQ:HASH` kiểm tra thêm một `seq:hash` đã in ở lần chạy trước, nhờ đó phát hiện đuôi bị viết lại hoặc bị cắt. Triển khai: chạy bằng cron và gửi dòng kết quả sang một máy hoặc kho bất biến do tổ chức sở hữu, không chỉ để trên server (cùng ý tưởng với digest của SQL Server Ledger).

### 3.5 Retention 90 ngày

```python
class RetentionWorker:
    async def run(self) -> None:
        while True:
            cutoff = now_utc() - timedelta(days=90)
            while True:  # xóa theo lô, không khóa DB lâu
                async with self.session() as s:
                    ids = (await s.scalars(select(EventRow.eid).where(EventRow.ts < cutoff).limit(5000))).all()
                    if not ids:
                        break
                    await s.execute(delete(EventRow).where(EventRow.eid.in_(ids)))
                    await s.commit()
                await asyncio.sleep(0.1)
            await asyncio.sleep(3600)
```

### 3.6 WebSocket hub

- 1 worker Uvicorn → `dict[device_id, WebSocket]` trong RAM là đủ (≤ vài trăm thiết bị).
- Muốn nhiều worker / nhiều server: thay `InMemoryHub` bằng `RedisHub` (pub/sub) — cùng interface `CommandHub`.
- Xác thực WS (T-044): agent gửi access token trong header `Authorization` lúc handshake (thư viện `websockets` hỗ trợ `additional_headers`); server kiểm **trước** `accept()` (từ chối = HTTP 403, không đăng ký gì). Chỉ xác thực lúc bắt tay: **không** đóng khi token hết hạn, vì agent dùng lại token đã lưu và chỉ xoay sau HTTP 401, nên đóng lúc hết hạn sẽ để máy mất kênh 10–20 s mỗi 15 phút (phá G3 p99) và tốn thêm 96 lần bắt tay TLS mỗi ngày. Thay vào đó: thu hồi máy → đóng ngay `4403` (gắn vào commit thu hồi, cùng chỗ xóa cache thiết bị); kết nối mới của cùng máy thay kết nối cũ, đóng cũ bằng `4000`; agent gửi dữ liệu → `1008`. CLI vận hành chạy ở tiến trình riêng nên không có hub: một tác vụ nền (`workers/socket_sweeper.py`) cứ 30 s tra lại `device.status` của các máy đang nối (bỏ qua cache) và đóng `4403` máy đã thu hồi; việc này cũng vá khoảng trống giữa lúc kiểm tra bắt tay và lúc đăng ký vào hub.

### 3.7 Dashboard (HTMX)

> Mọi chuỗi qua `t()`; đổi VI/EN bằng `POST /web/prefs/locale` rồi HTMX thay `body`, giữ URL. Chi tiết [08 §5](08_I18N.md).

```html
<!-- templates/child_report.html -->
<section hx-get="/web/children/{{ child.id }}/today" hx-trigger="load, every 60s" hx-swap="innerHTML">
  {{ t('common.loading') }}
</section>
<button hx-post="/web/devices/{{ d.id }}/lock" hx-confirm="{{ t('dash.confirm.lock', name=child.name) }}"
        hx-headers='{"X-CSRF-Token": "{{ csrf }}"}'>🔒 {{ t('dash.lock_now') }}</button>
<canvas id="week" data-series='{{ week_json | tojson }}'></canvas>
<script src="/static/chart.umd.min.js"></script>  <!-- tự host, không CDN -->
```

Mobile-first: một cột, nút ≥ 44 px, biểu đồ cuộn ngang. Danh sách yêu cầu của trẻ có nút Duyệt/Từ chối ngay trên thẻ.

## 4. Agent Windows (tuần 2–5)

### 4.1 Service host (pywin32)

```python
# apps/agent/ogk_agent/service/host.py
import asyncio, threading, win32serviceutil, win32service, win32event, servicemanager


class OGKService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKService"
    _svc_display_name_ = "OGK – Hỗ trợ quản lý thời gian dùng máy (hiển thị công khai)"
    _svc_description_ = (
        "Áp dụng luật do phụ huynh đặt. Biểu tượng khay luôn hiển thị. Xem C:\\ProgramData\\OGK\\README.txt"
    )

    def __init__(self, args):
        super().__init__(args)
        self.stop_evt = win32event.CreateEvent(None, 0, 0, None)
        self.loop = asyncio.new_event_loop()
        self.agent = None

    def GetAcceptedControls(self):  # nhận đổi phiên (lock/unlock/logon) và nguồn điện
        return (
            super().GetAcceptedControls()
            | win32service.SERVICE_ACCEPT_SESSIONCHANGE
            | win32service.SERVICE_ACCEPT_POWEREVENT
        )

    def SvcOtherEx(self, control, event_type, data):
        if control == win32service.SERVICE_CONTROL_SESSIONCHANGE:
            self.loop.call_soon_threadsafe(self.agent.bus.publish_nowait, SessionChanged(event_type, data))
        elif control == win32service.SERVICE_CONTROL_POWEREVENT:
            self.loop.call_soon_threadsafe(self.agent.bus.publish_nowait, PowerEvent(event_type))

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("OGK started")
        self.agent = build_agent(platform=WindowsPlatform())  # composition root
        t = threading.Thread(target=self.loop.run_until_complete, args=(self.agent.run(),), daemon=True)
        t.start()
        win32event.WaitForSingleObject(self.stop_evt, win32event.INFINITE)
        self.loop.call_soon_threadsafe(self.agent.request_stop)
        t.join(timeout=10)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_evt)
```

Mã sự kiện session: `WTS_SESSION_LOCK = 7`, `WTS_SESSION_UNLOCK = 8`, `WTS_SESSION_LOGON = 5`, `WTS_SESSION_LOGOFF = 6`.

### 4.2 Supervisor

```python
class Supervisor:
    def __init__(self, modules: list[Module]):
        self.modules = modules

    async def run(self) -> None:
        async with asyncio.TaskGroup() as tg:
            for m in self.modules:
                tg.create_task(self._keep_alive(m))

    async def _keep_alive(self, m: Module) -> None:
        attempt = 0
        while True:
            try:
                await m.start()
                attempt = 0
                while (await m.health()).ok:
                    await asyncio.sleep(5)
                raise RuntimeError(f"{m.name} unhealthy")
            except asyncio.CancelledError:
                await m.stop()
                raise
            except Exception:
                log.exception("module_crashed", module=m.name)
                with suppress(Exception):
                    await m.stop()
                await asyncio.sleep(backoff(attempt, base=0.5, cap=30))
                attempt += 1
```

**Bản thực tế (T-013).** Mã giả ở trên chỉ minh hoạ ý tưởng; `Supervisor` thật (`ogk_agent/service/supervisor.py`) khác có chủ đích:
- **Kiểm tra sức khoẻ mỗi 2 s, quá hạn 1 s**, `start()` tối đa 10 s, `stop()` tối đa 3 s (`SupervisorConfig`). Tệ nhất từ lúc module chết đến lúc lệnh khởi động lại được phát là 2 + 1 + 3 = 6 s; lần khởi động lại đầu tiên không chờ. Mục tiêu của PDD (DNS trở lại < 5 s) vì vậy được **đo** trên máy thử, không hứa bằng phép cộng.
- **Bộ đếm backoff chỉ về 0 sau khi module khoẻ liên tục 30 s** (`stable_after`). Đặt lại ngay sau `start()` (như trên) khiến module khởi động được nhưng chết ở lần kiểm tra đầu cứ khởi động lại ở độ trễ nhỏ nhất mãi mãi. Lần đầu khởi động lại ngay, sau đó 0,5 · 1 · 2 ... tối đa 30 s, cộng nhiễu tới 20 % trước khi chặn trần.
- **Mỗi module có bộ theo dõi riêng** (chạy ngay sau lần start đầu của module đó), có thời hạn cho `start`, `health`, `stop`; `CancelledError` phát ra từ bên trong lời gọi module được tính là lỗi trừ khi chính Supervisor bị huỷ.
- **Tắt có điều phối:** huỷ các bộ theo dõi trước, rồi dừng module theo thứ tự ngược lại, mỗi module có thời hạn, nên một `stop()` treo không làm bỏ sót module đứng trước.
- Agent khởi động **không có module cưỡng chế nào** cho đến khi tray sẵn sàng (NT1); `ServiceHost` không phụ thuộc nền tảng, phần pywin32 chỉ là lớp mỏng trong `platform/windows/`.

### 4.3 AppGuard — WMI event + SHA-256 có cache

```python
# platform/windows/process_monitor.py — chạy trong 1 thread riêng, đẩy vào asyncio queue
import pythoncom, win32com.client


class WmiProcessMonitor(ProcessMonitor):
    def _thread(self, loop, q):
        pythoncom.CoInitialize()
        service = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
        # Không dùng wmi.WMI().Win32_ProcessStartTrace.watch_for(): watcher đó cần TargetInstance
        # mà lớp sự kiện này không có (đã đo trên Windows). Cần SYSTEM/Admin.
        source = service.ExecNotificationQuery("SELECT * FROM Win32_ProcessStartTrace")
        while not self._stop.is_set():
            try:
                e = source.NextEvent(1000)  # timeout tính bằng ms; hết hạn cũng đến dưới dạng lỗi COM
            except pythoncom.com_error as err:
                if is_wmi_timeout(err):  # "nothing happened yet"; any other COM error is real
                    continue
                raise
            loop.call_soon_threadsafe(q.put_nowait, (int(e.ProcessID), e.ProcessName))
```

```python
class AppGuard(Module):
    async def on_process(self, pid: int, name: str) -> None:
        path = await self.platform.exe_path(pid)  # psutil.Process(pid).exe()
        if not path or self.policy.is_system_path(path):  # không động vào C:\Windows\System32 (an toàn)
            return
        digest = await self.hasher.sha256(path)  # cache theo (path, size, mtime_ns, ctime_ns, inode)
        decision = self.policy.evaluate_app(ProcessInfo(name=name, path=path, sha256=digest))
        if decision.verdict is Verdict.BLOCK:
            self.platform.terminate(pid)
            await self.bus.publish(BlockedApp(subject=name_from_hash(digest) or name, decision=decision))
```

- Băm file trong `asyncio.to_thread` (đọc 1 MB/lần) để không chặn event loop.
- Tên tiến trình trong sự kiện WMI có thể bị cắt còn khoảng 15 ký tự, nên agent đọc tên đầy đủ bằng `psutil.Process(pid).name()`.
- Khóa cache băm là `(path, size, mtime_ns, ctime_ns, inode)`; việc kiểm tra đường dẫn hệ thống do `SystemPathGuard` làm (đường dẫn dưới `%SystemRoot%` chỉ được bảo vệ khi tài khoản tin cậy sở hữu file).
- `psutil` polling 2 s là **fallback** nếu WMI lỗi (Supervisor tự chọn).
- **Phương án mạnh hơn (ghi trong báo cáo):** Windows **AppLocker/WDAC** chặn *trước khi* chạy theo hash/publisher — OGK có thể sinh chính sách AppLocker từ policy; nhưng cần Windows Pro/Enterprise.

### 4.4 Cấu hình DNS hệ thống

```python
class WindowsDnsConfigurator(SystemDnsConfigurator):
    def point_all_adapters_to_loopback(self) -> None:
        # Lưu cấu hình cũ để khôi phục khi gỡ
        self.store.save("dns_backup", self._snapshot())
        ps = (
            "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
            "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('127.0.0.1','::1') }"
        )
        run_powershell(ps)
        ctypes.windll.dnsapi.DnsFlushResolverCache()
```

Upstream của DnsGuard do `select_upstreams` (`ogk_agent/modules/dns_config.py`) chọn theo thứ tự sau, không bao giờ là `127.0.0.1` hay `::1`, và không dùng địa chỉ cố định:

1. máy chủ DNS gõ tay trên adapter đang hoạt động (đọc từ bản sao lưu DNS, mục có `dhcp = False`), để máy dùng IP tĩnh kèm DNS tĩnh, hoặc phụ huynh đã chọn dịch vụ DNS cho gia đình, vẫn giữ được bộ phân giải của mình;
2. máy chủ DNS do DHCP cấp;
3. cổng mặc định (default gateway).

Adapter mới (cắm USB Wi-Fi, VPN) không được theo dõi bằng thông báo thay đổi. `DnsConfigModule` áp lại cấu hình adapter mỗi 30 giây (và thêm cấu hình gốc của adapter mới vào bản sao lưu trước), nên adapter mới trỏ về loopback trong vòng 30 giây.

### 4.5 DnsGuard

Code tham chiếu đã test: [`reference/dnsguard.py`](../reference/dnsguard.py) — UDP + TCP :53, pipeline `Validate → AlwaysAllow(NT6) → DoHCanary → Policy → SafeSearch → Cache → Upstream` (luật chặn phải đứng TRƯỚC SafeSearch: nếu không, `www.site` được trả CNAME SafeSearch và lọt qua luật chặn `site`; file tham chiếu vẫn giữ thứ tự cũ), ID/cổng nguồn ngẫu nhiên, EDNS0 1232, TC→TCP, trả 0.0.0.0/`::` TTL 60.

Khởi tạo trong agent:

```python
upstream = UdpUpstream([(ip, 53) for ip in dns_cfg.upstreams()])
pipeline = Pipeline(
    [
        ValidateFilter(),
        AlwaysAllowFilter(nt6_allowlist + [settings.server_host]),
        DohCanaryFilter(),
        PolicyFilter(policy.domain_trie(), on_block=tray_notifier.blocked_domain),  # TRƯỚC SafeSearch
        SafeSearchFilter(upstream),
        CacheFilter(max_items=5000),
    ],
    terminal=upstream,
)
await DnsServer(pipeline, "127.0.0.1", 53).start()
await DnsServer(pipeline, "::1", 53).start()
```

Policy mới → `PolicyFilter.rules` được thay **nguyên khối** (gán tham chiếu mới — atomic trong asyncio) + xóa `CacheFilter` + `DnsFlushResolverCache()`.

### 4.6 Firewall (installer, chạy quyền Admin)

Các luật tường lửa và policy trình duyệt **không** phải một script cố định trong installer. `ogk-service doh-apply` (Windows, quyền Admin) tạo ra chúng (`ogk_agent/platform/windows/firewall.py`). Mọi luật đều là luật chặn chiều ra, tên bắt đầu bằng `OGK block ...`:

| Tên luật | Chặn gì | Chương trình |
|----------|---------|--------------|
| `OGK block DoH <host> <TCP\|UDP> 443` | Chỉ cổng 443, tới các địa chỉ không phải loopback của host đó trong danh sách được chọn (`%ProgramData%\OGK\doh_endpoints.csv` nếu có, nếu không thì `data/doh_endpoints.csv`) | tất cả |
| `OGK block DoT <TCP\|UDP> 853` | Cổng 853 tới mọi địa chỉ ngoài loopback (một cặp luật toàn cục) | tất cả |
| `OGK block DNS <exe> <TCP\|UDP> 53` | Cổng 53 tới mọi địa chỉ ngoài loopback | mỗi luật một đường dẫn chương trình |

Luật theo chương trình áp dụng cho Chrome, Edge, Firefox và Brave (trong `Program Files` và `Program Files (x86)`), cùng `nslookup.exe`, `curl.exe` và `powershell.exe` ở cả `System32` lẫn `SysWOW64`. Chỉ tạo luật cho tệp thực sự tồn tại. Tên hiển thị dùng tên tệp, nên hai đường dẫn của cùng một chương trình cho ra hai luật trùng tên. Ví dụ:

```powershell
New-NetFirewallRule -DisplayName 'OGK block DNS nslookup.exe UDP 53' -Direction Outbound -Action Block `
  -Protocol UDP -RemotePort 53 -Program 'C:\Windows\SysWOW64\nslookup.exe' `
  -RemoteAddress ('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
```

Policy trình duyệt cấp máy (`HKLM\SOFTWARE\Policies`):

- Chrome, Edge và Brave: `DnsOverHttpsMode="off"`, `BuiltInDnsClientEnabled=0`, `ProxySettings={"ProxyMode":"direct"}`.
- Firefox: `DNSOverHTTPS\Enabled=0` và `Locked=1`; `Proxy\Mode="none"` và `Locked=1`.

Mặc định là 13 giá trị. Khi đặt `allow_proxy = true` trong `%ProgramData%\OGK\config.toml` (cho mạng bắt buộc dùng proxy, ví dụ trường học), 5 giá trị proxy không được đặt (còn 8), và các giá trị proxy mà lần chạy trước đã thay được trả lại như cũ.

`doh-apply` làm theo thứ tự: đọc danh sách endpoint và `config.toml` (config không hợp lệ thì in mã lỗi và không thay đổi gì); kiểm tra mọi tên, địa chỉ và đường dẫn chương trình; lưu giá trị policy cũ vào `doh_backup.json` (ghi trước, qua mô hình kiểm tra chặt); xóa các luật `OGK block *` cũ; thêm luật mới; ghi policy và đọc lại từng giá trị. `ogk-service doh-restore` xóa các luật `OGK block *`, trả lại các giá trị đã lưu, xóa những giá trị trước đó không có, và xóa các khóa do OGK tạo nếu chúng rỗng. Địa chỉ DoH là địa chỉ CDN mà tên miền phân giải ra trong một ngày, nên các luật này chỉ là lớp thứ hai sau việc chặn tên miền DoH ở tầng DNS; lệnh `doh-refresh` để làm mới chúng mới ở mức kế hoạch (T-081 P2), chưa được xây dựng. Installer (T-060) cần gọi `doh-apply` khi cài và `dns-restore` cùng `doh-restore` khi gỡ.

> ⚠ Windows Firewall: **Block thắng Allow** khi cả hai cùng khớp (trừ trường hợp "override block rules" chỉ dùng với IPsec). Vì vậy **không** viết được "Allow service + Block mọi thứ khác" bằng 2 luật thường. Do đó OGK chặn cổng 53 theo từng đường dẫn chương trình: bộ chuyển tiếp của chính agent không bị luật nào chặn, nhưng cùng công cụ đó chạy từ đường dẫn khác cũng không bị chặn (xem các giới hạn đã biết ở [03 §5.7](03_NETWORK_ANALYSIS.md)). Cách toàn diện là WFP trực tiếp (sub-layer riêng, filter PERMIT có trọng số cao cho `FWPM_CONDITION_ALE_APP_ID = ogk-service.exe`, filter BLOCK trọng số thấp cho cổng 53/853), hiện chưa xây dựng; làm được thì là điểm cộng. Xem [03 §8.6](03_NETWORK_ANALYSIS.md). Nhóm phải **kiểm chứng trên VM** bằng `nslookup example.com 8.8.8.8` (phải thất bại) và DnsGuard vẫn hỏi upstream được. Ghi kết quả vào báo cáo.

### 4.7 SyncClient — httpx keep-alive, HTTP/2, ghim CA và SPKI

`make_client()` tạo HTTPX client trực tiếp đến `/api/v1/`, dùng lại kết nối và dùng HTTP/2 khi
máy chủ hỗ trợ. Client bỏ qua proxy từ môi trường và không đi theo chuyển hướng. `make_tls_context()`
chỉ nạp CA từ `ca_file`, yêu cầu TLS 1.2 trở lên và kiểm tra tên máy chủ. HTTP thường chỉ dành cho
máy chủ loopback khi bật `allow_insecure_dev`.

HTTPX chờ hoàn tất bắt tay TLS trước khi ghi yêu cầu. Ngay trong bước bắt tay, đối tượng TLS kiểm tra
SHA-256 của SPKI trong chứng chỉ máy chủ với `spki_pins`. Nếu giá trị không khớp, bước bắt tay báo
`tls_pin_mismatch` và tầng vận chuyển đóng kết nối trước khi ghi dữ liệu HTTP. Hook phản hồi của HTTPX
chạy sau khi yêu cầu đã được gửi nên quá muộn để bảo vệ token. Kênh WebSocket bất đồng bộ dùng chung
`make_tls_context()` để kiểm tra pin trước yêu cầu nâng cấp kết nối.

Heartbeat giới hạn 2 KiB, mặc định 50–60 giây, và gửi mỗi 10 giây khi mất kênh lệnh. Khoảng thời gian
do máy chủ đề xuất được giới hạn trong 10–300 giây. Heartbeat hợp lệ phát `ServerContact`. Khi có phiên bản
chính sách mới hơn, client gửi `If-None-Match` với phiên bản đang áp dụng và chỉ phát `PolicyReceived`
khi nhận 200. Lệnh chờ được chuyển cho bộ xử lý lệnh. Mỗi lô gửi tối đa 500 sự kiện và chỉ xóa các ID
trong lô mà máy chủ xác nhận là `accepted` hoặc `duplicate`.

`SyncApi` giới hạn kích thước phản hồi. `TokenStore` chỉ giữ access token trong bộ nhớ. Các yêu cầu
cùng gặp 401 với một access token dùng chung một lần làm mới. Refresh token mới được lưu qua
`SecretStore` trước khi dùng access token mới. Nếu lần gửi lại vẫn gặp 401, client báo
`sync_unauthorized` và chờ theo cơ chế backoff. Nếu chính kho bí mật bị lỗi (`SecretStoreError`, ví dụ tệp
token sao chép từ máy khác mà DPAPI không giải mã được, hoặc thư mục secrets không đọc hay ghi được), client
báo `sync_secret_unavailable`, đây là lỗi cục bộ chứ không phải lỗi mạng, và dùng cùng cơ chế backoff nên lỗi
thoáng qua sẽ tự hết ở lần thử sau. Token không giải mã được cần một thông tin xác thực mới (ghép đôi lại
thiết bị, khi bộ cài đặt T-060 đã có); lỗi thư mục cần khôi phục thư mục và quyền truy cập của nó.

### 4.8 CommandChannel — WebSocket

```python
async def run(self) -> None:
    attempt = 0
    while True:
        try:
            async with websockets.connect(
                f"wss://{s.server_host}/ws/agent",
                ssl=self.ssl_ctx,
                additional_headers={"Authorization": f"Bearer {await self.tokens.access()}"},
                ping_interval=25,
                ping_timeout=20,
                max_size=64 * 1024,
                open_timeout=10,
            ) as ws:
                self.state.ws_connected, attempt = True, 0
                async for raw in ws:
                    cmd = self.verifier.verify_command(json.loads(raw))  # Ed25519, device_id, not_after, cmd_id mới
                    await self.bus.publish(CommandReceived(cmd))
        except InvalidCommand as e:
            log.warning("command_rejected", reason=str(e))
        except (OSError, websockets.ConnectionClosed, TimeoutError):
            pass
        finally:
            self.state.ws_connected = False
        await asyncio.sleep(backoff(attempt))
        attempt += 1
```

### 4.9 Outbox (SQLite cục bộ)

```sql
CREATE TABLE outbox (
  eid TEXT PRIMARY KEY,            -- UUIDv7, tăng theo thời gian
  body TEXT NOT NULL,              -- JSON 7 trường (+eid)
  created_mono REAL NOT NULL
);
PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
```

`flush_outbox()`: `SELECT … ORDER BY eid LIMIT 500` → gzip → POST → `DELETE WHERE eid IN (accepted ∪ duplicate)`. Lỗi giữa chừng → lần sau gửi lại, server bỏ qua trùng.

### 4.10 IPC named pipe + framing

```python
# Khung tin: 4 byte độ dài big-endian + JSON UTF-8 (giống TCP DNS dùng 2 byte độ dài)
def frame(msg: BaseModel) -> bytes:
    b = msg.model_dump_json().encode()
    if len(b) > 64 * 1024:
        raise ValueError("message too large")
    return struct.pack("!I", len(b)) + b
```

Service gửi cho tray các thông điệp `StatusUpdate`, `Warn(minutes)`, `ShowBlocked(decision)`, `GraceStart(seconds, decision)`, `LockNow(decision)`, `TodayReport`, `RequestUpdate`, `RulesSummary`, `PolicyChanges`, `ShowLockScreen` và `ClearLockScreen`. Tray gửi cho service các thông điệp `Hello(session_id)`, `InputActivity(idle_sec)`, `ForegroundApp(exe)`, `ChildRequest(kind, subject, minutes, reason)`, `QueryView(view)` và `LockScreenShown`.

Để tạo pipe có ACL bằng pywin32, gọi `win32pipe.CreateNamedPipe(r"\\.\pipe\ogk", PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, …, sa)`. `sa` là `SECURITY_ATTRIBUTES` tạo từ SDDL `D:(A;;GA;;;SY)(A;;0x12019b;;;IU)`. SYSTEM có toàn quyền, còn Interactive Users chỉ được đọc và ghi dữ liệu. Quyền ghi chung (`GW`) bao gồm `FILE_CREATE_PIPE_INSTANCE`, cho phép tạo thêm một instance của pipe. Nếu được cấp quyền này, chương trình chạy dưới tài khoản của trẻ có thể giả làm service. Client mở pipe với quyền `0x12008b`.

#### Nhiệm vụ của tray (hợp đồng cho SV-UI)

- Khi mở pipe, yêu cầu quyền `0x12008b` với các cờ `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. Trước khi gửi hoặc xử lý thông điệp, kiểm tra chủ sở hữu pipe. Nếu không đọc được thông tin chủ sở hữu hoặc chủ sở hữu không phải SYSTEM hay nhóm Administrators, đóng handle và báo `pipe_server_untrusted`.
- Gửi `Hello` làm khung đầu tiên trong vòng 5 giây kể từ khi service nhận kết nối (`BridgeTimings.hello_sec`). Dùng mã phiên Windows thực của tiến trình tray. Service đối chiếu mã này với phiên của tiến trình do Windows báo và với phiên console đang hoạt động.
- Khi phiên chưa khóa, gửi ít nhất một thông điệp với khoảng cách giữa các lần gửi nhỏ hơn `BridgeTimings.silent_sec` (15 giây). Khi phiên của tray đang khóa, service không yêu cầu khung tin. Từ lúc mở khóa, tray có trọn 15 giây để gửi thông điệp tiếp theo.
- Ở chế độ lớp phủ, hiện màn hình khóa toàn màn hình khi nhận `ShowLockScreen` (`lock_screen`). Chỉ gửi `LockScreenShown` (`lock_shown`) khi màn hình khóa đã hiện, kèm đúng `generation` của yêu cầu. `generation` là số thứ tự tăng dần do service gán cho mỗi lần thông báo khóa mới. Service chỉ ghi nhận xác nhận cho lần khóa hiện tại nếu số này và phiên của tray đều khớp. Khi nhận `ClearLockScreen` (`lock_clear`), gỡ lớp phủ có `generation` nhỏ hơn hoặc bằng giá trị trong thông điệp. Service dùng `0` khi chưa từng phát yêu cầu khóa.
- Service chấp nhận `QueryView`. Với `today` service trả `TodayReport` (T-090), với `changes` trả `PolicyChanges` dựng từ nhật ký thay đổi luật cục bộ (T-098), chỉ gửi cho kết nối đang hỏi, tối đa một lần cho mỗi loại view trong mỗi khoảng chờ. Với `rules` service trả `RulesSummary` dựng từ policy đã ký của trẻ đang ngồi máy (T-115): `sites` và `apps` liệt kê luật từng trang và ứng dụng, tên thuộc nhóm `adult` không bao giờ được gửi mà chỉ đếm trong `sites_hidden`/`apps_hidden`; chưa có luật của phụ huynh thì không trả lời. Nhật ký không đọc được thì không trả lời gì, không bao giờ trả danh sách rỗng.

### 4.11 Khởi chạy và giám sát tray (NT1)

Dịch vụ LocalSystem khởi chạy `ogk-tray.exe` đã cài đặt trong phiên console vật lý. Khi dịch vụ khởi động, phiên phải đang hoạt động và đã có người dùng đăng nhập. Sự kiện đăng nhập hoặc kết nối vào console cũng có thể bắt đầu giám sát. Việc tạo tiến trình Windows chạy trên luồng riêng. Bộ khởi chạy kiểm tra token chính của người dùng thuộc đúng phiên, chưa nâng quyền và có mức toàn vẹn tối đa là medium. Tray chạy trên màn hình nền hiển thị, giữ thông tin hồ sơ và ngôn ngữ của người dùng, đồng thời giới hạn đường dẫn plugin Qt vào bộ cài.

Bộ cài cố định tệp tại `%ProgramW6432%\OGK\ogk-tray\ogk-tray.exe`, dùng `%ProgramFiles%` nếu thiếu `ProgramW6432`. Bộ khởi chạy kiểm tra reparse point trên từng thành phần đường dẫn gốc và trong cả thư mục tray. Nó kiểm tra chủ sở hữu và quyền ghi của tệp thực thi, bộ cài tray và các thư mục cha đến Program Files. Trong lúc tạo tiến trình, tệp thực thi được giữ mở, chặn chia sẻ quyền ghi hoặc xóa, và đường dẫn cuối được kiểm tra qua handle. Sau khi khởi chạy, ACL của thư mục cài đặt bảo vệ bộ tệp. Phải dừng dịch vụ trước khi nâng cấp. Named pipe kiểm tra đường dẫn tệp thực thi của tiến trình kết nối qua handle trước khi đọc khung dữ liệu, đồng thời vẫn yêu cầu đúng phiên console.

`TraySupervisor` phụ trách khởi chạy trong cả hai chế độ khóa. Nó chờ tối đa 10 giây để tiến trình được chọn gửi `Hello`. Nếu token hoặc môi trường chưa sẵn sàng, nó thử lại sau các khoảng chờ 1, 2 và 4 giây. Lỗi khởi chạy được tính ngay, còn tiến trình thoát sớm được thử lại sau 2 giây. Nếu tray ngừng phản hồi hoặc quá hạn gửi lời chào, bộ giám sát kiểm tra lại tệp thực thi qua handle trước khi kết thúc tiến trình và khởi chạy bản thay thế. Sau ba lần thất bại liên tiếp, nó phát `TrayUnavailable("tray_unavailable")` một lần rồi thử lại mỗi 30 giây. Lời chào hợp lệ hoặc sự kiện đăng nhập hay kết nối console đặt lại bộ đếm lỗi. Đăng xuất, ngắt kết nối console và dừng dịch vụ hủy các khoảng chờ. `LockCoordinator` điều khiển màn hình phủ và yêu cầu bộ giám sát khôi phục khi mất tray.

Cổng thực thi mở khi nhận `Hello` hợp lệ. Khi cổng đóng, việc thực thi chính sách tạm dừng (`SUSPENDED_NO_UI`). Explorer có thể khởi động lại làm mất biểu tượng trong khi pipe vẫn hoạt động. Cần một giao thức báo trạng thái sẵn sàng riêng để đóng cổng trong tình huống này. Trước khi T-084 ánh xạ tài khoản vào hồ sơ, chính sách áp dụng cho phiên console, kể cả khi phụ huynh đang đăng nhập tại đó. Xem [danh sách kiểm thử trên Windows](guides/WINDOWS_TESTING.md#t-101-tray-launch-and-recovery).

### 4.12 Tray UI (PySide6)

- `QSystemTrayIcon` với tooltip "Còn 42 phút hôm nay"; menu: *Hôm nay con đã dùng gì*, *Luật của bố mẹ*, *Bố mẹ đã thay đổi gì*, *Xin thêm giờ*, *Con nghĩ trang bị chặn nhầm*.
- Cảnh báo: toast `showMessage()`; 1 phút cuối: cửa sổ nhỏ góc phải luôn-trên-cùng có đếm ngược và nút "Con lưu bài xong rồi".
- Khóa: mặc định (`lock_mode = "overlay"`), service gửi `ShowLockScreen`, tray hiện màn hình khóa toàn màn hình của OGK và trả lời `LockScreenShown`; tray tự gỡ màn hình khóa sau 15 s nếu không nhận được khung tin nào từ service, và khóa lại khi service hồi phục nếu lệnh khóa còn hiệu lực. Ở chế độ `lock_mode = "windows"`, tray gọi `ctypes.windll.user32.LockWorkStation()` và tiếp tục khóa lại chừng nào lệnh khóa còn hiệu lực (nếu trẻ mở khóa trong thời gian bị khóa, service phát `LockRequested` lại ngay, ≤ 1 s).
- Đo idle: `GetLastInputInfo` mỗi 5 s → gửi `InputActivity`.
- Ngôn ngữ trẻ em: câu ngắn, tích cực ("Hôm nay con đã học 45 phút, giỏi quá!"), icon minh họa cho 6 nhóm.

### 4.12b Đa ngôn ngữ trong tray (F6)

- Khởi động: `locale = prefs.get("locale") or windows_ui_language() or "vi"`, với `windows_ui_language()` = `locale.windows_locale[ctypes.windll.kernel32.GetUserDefaultUILanguage()]`.
- Menu "Ngôn ngữ / Language" (tiêu đề song ngữ để ai cũng tìm được) gồm *Tiếng Việt* / *English*.
- `Translator.on_change` → `retranslate()` mọi widget và cửa sổ đang mở; cửa sổ giữ Decision dạng mã nên dịch lại không mất trạng thái (đếm ngược ân hạn vẫn chạy).
- Lưu vào `%APPDATA%\OGK\prefs.json` của tài khoản trẻ; không gửi lên service/server.
- Code mẫu và test: [`reference/i18n.py`](../reference/i18n.py); thiết kế: [`08_I18N.md`](08_I18N.md).

### 4.13 Đóng gói và cài đặt

```bash
uv run pyinstaller --noconfirm --onedir --name ogk-service apps/agent/ogk_agent/service/__main__.py \
   --hidden-import win32timezone
uv run pyinstaller --noconfirm --onedir --windowed --name ogk-tray apps/agent/tray/__main__.py \
   --add-data "packages/ogk_core/ogk_core/locales:ogk_core/locales" --collect-data babel
iscc apps/agent/installer/ogk.iss         # Inno Setup → OGK-Setup-1.0.0.exe
```

Installer (chạy Admin) làm theo thứ tự: kiểm tra tài khoản trẻ không phải Admin → màn hình đồng ý → copy file → ACL `ProgramData\OGK` → nhúng CA → `ogk-service.exe install` + recovery → firewall + registry policy → nhập mã ghép đôi → start service → tray tự hiện. Gỡ cài đặt: dừng service, **khôi phục DNS**, xóa luật firewall/registry, xóa dữ liệu cục bộ.

## 5. Kế hoạch 7 tuần

Kế hoạch theo từng vai (Client / Server / UI) và mốc demo cuối tuần: [`10_ASSIGNMENTS.md §4`](10_ASSIGNMENTS.md).

**Definition of Done cho mỗi story:** code + test (đơn vị hoặc tích hợp) + cập nhật tài liệu liên quan + review bởi 1 thành viên khác + chạy được trên VM Windows (nếu là agent) + ghi ID yêu cầu trong commit.

## 6. Quy trình Git & GitHub

Toàn bộ quy trình (issue → nhánh → PR → review → squash merge → release, 3 máy, xử lý xung đột) nằm ở [`09_TEAM_WORKFLOW.md`](09_TEAM_WORKFLOW.md). Tóm tắt: không commit thẳng `main`; nhánh `feat/T-xxx-…` tạo từ issue; Conventional Commits có ID; PR nhỏ có `Closes #N`; CI `python tools/dev.py check` trên ubuntu + windows; 1 approve CODEOWNER; tag `v0.<tuần>.0` mỗi cuối tuần.

## 7. Vận hành server

> Hướng dẫn đầy đủ từng lệnh, đã chạy trên một VPS thật: [`SERVER_DEPLOY.md`](guides/SERVER_DEPLOY.md) (server) và [`RELEASE_INSTALLER.md`](guides/RELEASE_INSTALLER.md) (bộ cài). Khi hai nơi khác nhau, làm theo hướng dẫn đó; phần dưới là bản tóm tắt.

```bash
# systemd unit
sudo tee /etc/systemd/system/ogk.service >/dev/null <<'EOF'
[Unit]
Description=OGK server
After=network.target
[Service]
User=ogk
WorkingDirectory=/opt/ogk
EnvironmentFile=/etc/ogk/env          # OGK_TOKEN_KEY_FILE/_KID, OGK_POLICY_KEY_FILE/_KID, OGK_DATA_KEY_FILE, OGK_LOOKUP_KEY_FILE, OGK_DATABASE_URL, OGK_TRUSTED_PROXIES (chmod 600)
# --forwarded-allow-ips phải trùng OGK_TRUSTED_PROXIES (xem §3.1)
ExecStart=/opt/ogk/.venv/bin/uvicorn ogk_server.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1 --workers 1 --ws-ping-interval 120 --ws-ping-timeout 20 --ws-max-size 16384
Restart=always
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/ogk
[Install]
WantedBy=multi-user.target
EOF
# Backup hằng ngày (an toàn khi đang chạy nhờ API backup của SQLite)
echo '15 2 * * * ogk sqlite3 /var/lib/ogk/ogk.db ".backup /var/backups/ogk/ogk-$(date +\%F).db"' | sudo tee /etc/cron.d/ogk-backup
```

Firewall server: `ufw allow 443/tcp; ufw allow 443/udp; ufw deny 8000`.
