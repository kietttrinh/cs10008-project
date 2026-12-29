<!-- source: docs/05_IMPLEMENTATION.md sha256: 3844bfbbd49e081c68213f4b16924b357bfde4242c5c94a7ce5efe85062a9137 — update this file whenever the source changes -->
# 05 — Detailed implementation guide

> From a blank machine to the demo. Each step has concrete commands, skeleton code and a "Definition of Done". The core has been moved into `packages/` and `apps/` and **its tests already pass** (the originals are still kept in [`reference/`](../../reference/)) (pytest, Linux) for the core: domain (schedule, time counting, clock-tamper protection), DnsGuard (UDP+TCP, pipeline, SafeSearch, cache) and server (idempotent ingest, anti-IDOR, command signing, WebSocket). The parts that call Windows APIs (service, WMI, DPAPI, firewall, tray) are skeletons that **must be tried out on Windows** during implementation.

---

## 0. Role split for the 3-person team

| Role | Responsible for | Sections in this document |
|-----|-----------|------------------------|
| **SV-Client** | Agent service on the child's PC + `ogk_core/domain` | §2 (domain core), §4.1–4.11 (service, AppGuard, DNS, firewall, SyncClient, WS, outbox, service-side IPC), §4.13 (packaging) |
| **SV-Server** | Backend, DB, security, infrastructure | §1.3 (Caddy), §3.1–3.6 (server, use cases, ingest, audit, retention, WS hub), §7 (operations) |
| **SV-UI** | Tray + dashboard + i18n | §3.7 (HTMX dashboard), §4.12–4.12b (tray, multilingual support) |

Folder ownership, tasks and the weekly plan: [`10_ASSIGNMENTS.md`](10_ASSIGNMENTS.md). The code skeleton is already set up in `packages/` and `apps/`; each file states `Owner: … · Task: …`.

## 1. Environment setup

### 1.1 Dev machine (Windows/Linux/macOS)

```bash
# Install uv (Python + package manager)
curl -LsSf https://astral.sh/uv/install.sh | sh        # Windows: powershell -c "irm https://astral.sh/uv/install.ps1 | iex"
uv python install 3.12

git init ogk && cd ogk
uv init --lib packages/ogk_core
uv init --app apps/server
uv init --app apps/agent
```

Root `pyproject.toml`:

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
select = ["E", "F", "I", "B", "UP", "S", "ASYNC", "RUF"]   # S = bandit (security)

[tool.mypy]
strict = true
packages = ["ogk_core"]

[tool.pytest.ini_options]
asyncio_mode = "auto"

[tool.importlinter]
root_packages = ["ogk_core", "ogk_server", "ogk_agent"]
[[tool.importlinter.contracts]]
name = "Core independent of framework/OS"
type = "forbidden"
source_modules = ["ogk_core"]
forbidden_modules = ["fastapi", "sqlalchemy", "win32api", "win32service", "PySide6", "httpx"]
```

Dependencies:

```bash
uv add --package ogk-core pydantic cryptography tldextract babel
uv add --package ogk-server fastapi "uvicorn[standard]" "sqlalchemy[asyncio]" aiosqlite alembic \
       argon2-cffi pyjwt pyotp jinja2 pydantic-settings structlog python-multipart
uv add --package ogk-agent httpx[http2] websockets dnslib psutil structlog pydantic-settings
uv add --package ogk-agent "pywin32; sys_platform == 'win32'" "PySide6-Essentials; sys_platform == 'win32'" "wmi; sys_platform == 'win32'"
uv add --dev pytest pytest-asyncio hypothesis respx dnspython ruff mypy import-linter pre-commit detect-secrets
```

### 1.2 Lab machines

| Machine | Role | Configuration |
|-----|---------|----------|
| Windows 11 VM "child-pc" | Agent | 2 accounts: `ParentAdmin` (Administrators), `An` (**Standard**). Snapshot before installing |
| Linux VM / physical machine / VPS | Server | Ubuntu 24.04, Caddy, Python 3.12, fixed IP (DHCP reservation) `192.168.1.10`, name `ogk.lan` |
| Phone | Dashboard | Same Wi-Fi, or over the Internet if on a VPS |

Naming `ogk.lan`: add a static DNS record on the router, **or** configure the agent with `server_host = 192.168.1.10` and a certificate with an IP SAN.

### 1.3 Caddy + lab certificates

```caddy
# /etc/caddy/Caddyfile
{
  # Caddy's internal CA — export the root CA to embed in the agent installer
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
    stream_close_delay 5m   # a `caddy reload` keeps WebSockets for up to 5 more minutes instead of closing them all at once (T-044)
  }
  import security_headers   # see 04_SECURITY_CIA §5.7
}
```

```bash
sudo caddy trust                               # create/write the root CA
sudo cp /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt apps/agent/installer/ogk_ca.crt
# Compute the leaf certificate's SPKI pin to embed in the agent:
openssl s_client -connect ogk.lan:443 -servername ogk.lan </dev/null 2>/dev/null \
 | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

> Caddy renews `tls internal` leaf certificates automatically (default ~12 hours) and **may change the key**. So by default the agent **pins the OGK CA** (trusts only this CA, not the system store); leaf SPKI pinning is an extra layer enabled only when the team issues its own long-lived leaf certificate with a fixed key (`tls /etc/ogk/leaf.crt /etc/ogk/leaf.key`, created with `mkcert`/`step-ca`).

## 2. Domain core `ogk_core` (weeks 1–2)

Full code and tests: [`reference/core.py`](../../reference/core.py), [`reference/test_core.py`](../../reference/test_core.py).

### 2.1 7×48 schedule as a bitmask

```python
class Schedule:
    """336 bits = 42 bytes. bit i = cell (weekday*48 + slot), slot = hour*2 + (minute >= 30)."""

    def is_open(self, weekday: int, slot: int) -> bool:
        i = weekday * 48 + slot
        return bool(self._bits[i // 8] >> (7 - i % 8) & 1)
```

Property-based test (hypothesis): set any cell → reads back correctly; base64 encode → decode → equal.

### 2.2 Trusted time and clock-tamper protection

Idea: **never use `datetime.now()` for counting**. Count with `time.monotonic()` (Windows: `QueryPerformanceCounter`/`GetTickCount64` — cannot be changed by the user). The current day = *server time anchor* (received with every heartbeat) + elapsed monotonic time.

`TrustedTime.sync()` accepts a timestamp from the authenticated server channel only if it is newer than the last one accepted. Only the first accepted sync can set trusted time back, for example when the wall clock was set ahead before boot. Later syncs update the anchor while trusted time stays monotonic. Once the server sets the clock, saved time no longer sets a lower bound. The meter saves immediately after any backward correction. If the correction exceeds 120 seconds and the accounting day is ahead of the server's day, the meter corrects the day in the policy time zone and recalculates that day's quota; without a policy the day correction waits until one arrives. Used time, extra minutes and warnings carry over until the next daily reset.

```python
class TrustedTime:
    def now(self) -> datetime:
        t = self._anchor_wall + timedelta(seconds=self.clock.monotonic() - self._anchor_mono)
        self._high_water = max(self._high_water, t)
        return self._high_water

    def tampered(self) -> bool:  # off by > 2 minutes from trusted time
        return abs((self.clock.wall() - self.now()).total_seconds()) > 120
```

Remaining problems and how they are handled:

| Situation | Handling |
|-----------|-------|
| Reboot (monotonic reset) | Save `(last_trusted_time, used_today, boot_id)` every 30 s; when starting offline: `trusted = max(last_trusted_time, wall_clock)` → moving the clock back has no effect; moving it forward only makes the child *lose* their own quota (but reaching a new day early would reset it!) → blocked by the rule: **reset the day only when confirmed online**, or once ≥ 20 monotonic hours have passed since the previous reset |
| Sleep/hibernate | Each tick's `dt` is clamped to ≤ 5 s → sleep time is not counted; plus `PBT_APMSUSPEND/RESUME` events from the SCM |
| Slight drift from NTP | 120 s tamper threshold, warning only |

### 2.3 UsageMeter (State machine)

See `reference/core.py` — already tested: a 3-minute quota locks after a 60 s grace period (F1.1), warnings at exactly 10/5/1 minutes (F1.4), idle > 300 s or a locked screen is not counted (F1.3), turning the clock back 3 hours does not increase the quota (F1.5), sleep is not counted, adding time unlocks.

**±30 s/hour accuracy**: 1 Hz tick, each tick adds the real `dt` measured from monotonic (not a fixed 1 s) → the error comes only from idle-detection latency (≤ 1 tick). Verified with `tools/accuracy_test.py` running 1 hour against a stopwatch.

### 2.4 Per-category budgets (F1.6)

A total `UsageMeter` + `dict[Category, UsageMeter]` for categories with limits. The app in the **foreground** decides which category is charged (the tray reports `GetForegroundWindow → PID → exe`). Only the exe name is sent, never the window title (NT2).

## 3. Server (weeks 1–4)

Reference code: [`reference/server.py`](../../reference/server.py) + tests.

### 3.1 Composition root

```python
# apps/server/ogk_server/main.py
from contextlib import asynccontextmanager


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()  # pydantic-settings, reads env
    engine = create_async_engine(settings.db_url, connect_args={"check_same_thread": False})
    async with engine.begin() as c:  # SQLite: enable WAL + foreign keys
        await c.exec_driver_sql("PRAGMA journal_mode=WAL")
        await c.exec_driver_sql("PRAGMA foreign_keys=ON")
    app.state.container = Container(settings, engine)  # DI: repos, signer, hub, rate limiter
    tasks = [asyncio.create_task(w.run()) for w in app.state.container.workers()]  # retention, rollup
    yield
    for t in tasks:
        t.cancel()
    await engine.dispose()


dev = os.getenv("OGK_ENV") == "dev"  # closed by default: an unset OGK_ENV behaves like prod
# Never /docs or /redoc: Swagger UI/ReDoc load scripts from a CDN (forbidden list #3)
app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url="/openapi.json" if dev else None)
app.include_router(auth.router, prefix="/api/v1")
app.include_router(agent_api.router, prefix="/api/v1")
app.include_router(parent_api.router, prefix="/api/v1")
app.include_router(web.router)  # HTMX dashboard
app.add_middleware(RateLimitMiddleware)
app.add_middleware(CSRFMiddleware, exempt_prefixes=("/api/v1/heartbeat", "/api/v1/events", "/ws"))
```

Run: `uv run uvicorn ogk_server.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1 --workers 1 --ws-ping-interval 120 --ws-ping-timeout 20 --ws-max-size 16384`

`--proxy-headers` (on by default in Uvicorn) already replaces the client address with the value from `X-Forwarded-For` before the app reads it, so `--forwarded-allow-ips` must list **exactly the addresses** in `OGK_TRUSTED_PROXIES` (default `127.0.0.1`, i.e. Caddy). With `'*'`, a client could choose the IP used for rate limiting and audit.

### 3.2 Sample use case: publishing a policy

```python
class PublishPolicy:
    """Application service: 1 transaction = version check + sign + store + audit; the nudge comes after the commit."""

    def __init__(self, uow: UnitOfWork, signer: PolicySigner, nudger: PolicyNudger, clock: Clock): ...

    async def __call__(
        self, actor: Actor, child_id: UUID, edit: PolicyEdit, base_version: int, ip: str | None
    ) -> PublishResult:
        if actor.role != "parent":
            raise NotFound  # only a parent sets rules (NT4)
        async with self.uow as u:
            child = await u.children.get_owned(child_id, actor)  # anti-IDOR, before any version is revealed
            latest = await u.policies.latest(child.id, actor)
            current = latest.version if latest else 0
            unchanged = latest is not None and same_settings(latest.body, edit)
            if base_version > current or (base_version < current and not unchanged):
                raise PolicyConflict(current)  # 409: someone saved first
            if unchanged:  # resent form, or a retry after a lost 200
                return PublishResult(current, changed=False)
            body = next_body(base, edit, policy_id=uuid4(), version=current + 1, issued_at=now, display=actor.display)
            new = NewPolicy(id=..., version=current + 1, body=body, signature=self.signer.sign(body), kid=self.signer.kid, ...)
            await u.policies.add(child, new)  # UNIQUE(child_id, version): the last line of defence
            for action, old, changed in audit_changes(latest_body, body):  # one row per changed group
                await u.audit.append(actor, ip, action, f"child:{child.id}", old, changed)
            await u.commit()
        await self._nudge(child.id, new.version)  # after the commit; 1 s limit, errors logged, never raised
        return PublishResult(new.version, changed=True)
```

- `base_version` is the version the dashboard page holds (`GetScheduleSettings` returns it as `policy_version`; 0 if the child has no policy). A stale one is a conflict, unless the request equals the settings already in force.
- `next_body` copies the latest body, replaces only the quotas and the two grids, stamps `set_by` and the times, and validates the result with the agent's own strict `PolicyBody` **before** it is signed. Everything the task does not edit is carried over unchanged.
- Where the database has no `BEGIN IMMEDIATE` (PostgreSQL), a lost race ends in `VersionTaken` from `policies.add`, which the use case turns into the same `PolicyConflict`.
- **Renewal (F4.7).** A signed policy ends 7 days after it was issued, and a family that never edits its rules would otherwise have every PC report `policy_expired` from day 8. `RenewPolicies` (run hourly by `workers/policy_renewal.py`, started in the server's lifespan; `OGK_POLICY_RENEWAL_SEC`, 0 turns it off) takes every child whose latest policy ends within 3 days and stores `version + 1` with **the same rules**: `renewed_body` changes only `policy_id`, `version`, `issued_at` and `expires_at`, so `set_by` and `created_by` stay the parent's and nothing is audited as a rule change. It is a new version, never a re-sign, so the agent's rollback floor holds. It runs per child whether or not a PC is online: a PC that was offline sees the higher `latest_policy_version` at its next heartbeat. One transaction per child; a parent who saved first wins (`VersionTaken` → skipped); one broken child is logged by id and does not stop the rest. If the job stays down for 7 days every policy expires.

### 3.3 Idempotent event ingest

```python
stmt = sqlite_insert(EventRow).values(**e.model_dump()).on_conflict_do_nothing(index_elements=["eid"])
# PostgreSQL: from sqlalchemy.dialects.postgresql import insert → identical syntax
```

The server **overrides** `device_id`/`child_id` from the token (or rejects the request if they differ) — an agent may not claim to be another device.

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

`verify_chain()` walks from the start in `seq` order, 1 000 rows at a time, and recomputes with the same `row_content()` / `row_hash()`; it names the first broken row and why: `bad_genesis` (rows cut from the start), `link_broken` (a row deleted, or the row before it rewritten with a recomputed hash), `hash_mismatch` (the row edited). It is used in tests and by the operator's CLI command `ogk_admin verify-audit` (T-085, T-047), which prints only counts, `seq` numbers and the last hash (exit 0 intact, 1 broken). `--anchor SEQ:HASH` also checks a `seq:hash` printed by an earlier run, which catches a rewritten or cut-off tail. Deployment: run it from cron and send the printed line to a host or immutable store the organization owns, never only on the server (the same idea as a SQL Server Ledger digest).

### 3.5 90-day retention

```python
class RetentionWorker:
    async def run(self) -> None:
        while True:
            cutoff = now_utc() - timedelta(days=90)
            while True:  # delete in batches, never lock the DB for long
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

- 1 Uvicorn worker → an in-RAM `dict[device_id, WebSocket]` is enough (≤ a few hundred devices).
- For several workers / several servers: replace `InMemoryHub` with `RedisHub` (pub/sub) — same `CommandHub` interface.
- WS authentication (T-044): the agent sends the access token in the `Authorization` header during the handshake (the `websockets` library supports `additional_headers`); the server checks it **before** `accept()` (a refusal is HTTP 403, nothing is registered). Authenticated at the handshake only: the socket is **not** closed when the token expires, because the agent reuses its stored token and rotates it only after an HTTP 401, so closing at expiry would leave the PC without a channel for 10–20 s every 15 minutes (breaking the G3 p99) and cost 96 extra TLS handshakes a day. Instead: revoking a device closes it at once with `4403` (hooked to the revoking commit, next to the device-cache eviction); a new connection of the same device replaces the old one, which is closed with `4000`; data from the agent closes with `1008`. The operator CLI runs in its own process and has no hub, so a background task (`workers/socket_sweeper.py`) re-reads `device.status` of the connected devices every 30 s (bypassing the cache) and closes revoked ones with `4403`; it also covers the gap between the handshake check and the hub registration.

### 3.7 Dashboard (HTMX)

> Every string goes through `t()`; switching VI/EN is `POST /web/prefs/locale`, then HTMX swaps `body` and keeps the URL. Details in [08 §5](08_I18N.md).

```html
<!-- templates/child_report.html -->
<section hx-get="/web/children/{{ child.id }}/today" hx-trigger="load, every 60s" hx-swap="innerHTML">
  {{ t('common.loading') }}
</section>
<button hx-post="/web/devices/{{ d.id }}/lock" hx-confirm="{{ t('dash.confirm.lock', name=child.name) }}"
        hx-headers='{"X-CSRF-Token": "{{ csrf }}"}'>🔒 {{ t('dash.lock_now') }}</button>
<canvas id="week" data-series='{{ week_json | tojson }}'></canvas>
<script src="/static/chart.umd.min.js"></script>  <!-- self-hosted, no CDN -->
```

Mobile-first: one column, buttons ≥ 44 px, charts scroll horizontally. The child's request list has Approve/Reject buttons right on the card.

## 4. Windows agent (weeks 2–5)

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

    def GetAcceptedControls(self):  # accept session changes (lock/unlock/logon) and power events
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

(The service display name and description are the product's Vietnamese strings: "OGK – Computer-time management support (publicly visible)" / "Applies the rules set by the parents. The tray icon is always visible. See C:\ProgramData\OGK\README.txt".)

Session event codes: `WTS_SESSION_LOCK = 7`, `WTS_SESSION_UNLOCK = 8`, `WTS_SESSION_LOGON = 5`, `WTS_SESSION_LOGOFF = 6`.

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


**As built (T-013).** The pseudo-code above shows the idea; the real `Supervisor` (`ogk_agent/service/supervisor.py`) differs on purpose:
- **Health every 2 s, timeout 1 s**, `start()` timeout 10 s, `stop()` timeout 3 s (`SupervisorConfig`). The worst case from "the module died" to "the restart is issued" is 2 + 1 + 3 = 6 s; the first restart has no backoff. The PDD target (DNS back in < 5 s) is therefore **measured** on the test machine, not promised by the arithmetic.
- **Backoff counter resets only after the module was healthy for 30 s** (`stable_after`). Resetting right after `start()` (as above) makes a module that starts fine and dies at its first health check restart at the minimum delay for ever. The first restart is immediate, then 0.5, 1, 2 ... capped at 30 s, with up to 20 % jitter applied before the cap.
- **Each module has its own watcher** (started right after that module's first start) with timeouts on `start`, `health` and `stop`; a `CancelledError` from inside a module call counts as a failure unless the Supervisor itself is cancelled.
- **Shutdown is central:** watchers are cancelled first, then modules are stopped in reverse start order, each under its timeout, so one hung `stop()` never skips the earlier modules.
- The agent starts with **no enforcing module** until the tray is ready (NT1); the service host (`ServiceHost`) is platform-neutral and the pywin32 part is a thin adapter in `platform/windows/`.

### 4.3 AppGuard — WMI events + cached SHA-256

```python
# platform/windows/process_monitor.py — runs in its own thread, pushes into an asyncio queue
import pythoncom, win32com.client


class WmiProcessMonitor(ProcessMonitor):
    def _thread(self, loop, q):
        pythoncom.CoInitialize()
        service = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
        # Not wmi.WMI().Win32_ProcessStartTrace.watch_for(): that watcher needs a TargetInstance
        # which this event class does not have (measured on Windows). Needs SYSTEM/Admin.
        source = service.ExecNotificationQuery("SELECT * FROM Win32_ProcessStartTrace")
        while not self._stop.is_set():
            try:
                e = source.NextEvent(1000)  # timeout in ms; a timeout also arrives as a COM error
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
        if not path or self.policy.is_system_path(path):  # never touch C:\Windows\System32 (safety)
            return
        digest = await self.hasher.sha256(path)  # cached by (path, size, mtime_ns, ctime_ns, inode)
        decision = self.policy.evaluate_app(ProcessInfo(name=name, path=path, sha256=digest))
        if decision.verdict is Verdict.BLOCK:
            self.platform.terminate(pid)
            await self.bus.publish(BlockedApp(subject=name_from_hash(digest) or name, decision=decision))
```

- Hash files in `asyncio.to_thread` (reading 1 MB at a time) so the event loop is not blocked.
- The process name in the WMI event can be cut to about 15 characters, so the agent reads the full name with `psutil.Process(pid).name()`.
- The hash cache key is `(path, size, mtime_ns, ctime_ns, inode)`; the system-path check is `SystemPathGuard` (a path under `%SystemRoot%` counts only when a trusted account owns the file).
- `psutil` polling every 2 s is the **fallback** if WMI fails (the Supervisor picks it automatically).
- **Stronger option (mention in the report):** Windows **AppLocker/WDAC** blocks *before* execution by hash/publisher — OGK could generate an AppLocker policy from its policy; but it requires Windows Pro/Enterprise.

### 4.4 System DNS configuration

```python
class WindowsDnsConfigurator(SystemDnsConfigurator):
    def point_all_adapters_to_loopback(self) -> None:
        # Save the old configuration to restore on uninstall
        self.store.save("dns_backup", self._snapshot())
        ps = (
            "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
            "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('127.0.0.1','::1') }"
        )
        run_powershell(ps)
        ctypes.windll.dnsapi.DnsFlushResolverCache()
```

The upstream of DnsGuard is chosen by `select_upstreams` (`ogk_agent/modules/dns_config.py`) in this order, never `127.0.0.1` or `::1`, and never a fixed address:

1. servers typed by hand on an adapter that is up (read from the DNS backup, entries with `dhcp = False`), so a PC with a static IP and static DNS, or a parent who chose a family DNS service, keeps its resolver;
2. servers given by DHCP;
3. the default gateway.

New adapters (plugging in USB Wi-Fi, VPN) are not watched through a change notification. `DnsConfigModule` re-applies the adapter settings every 30 s (and adds the original settings of any new adapter to the backup first), so a new adapter points at loopback within 30 s.

### 4.5 DnsGuard

Tested reference code: [`reference/dnsguard.py`](../../reference/dnsguard.py) — UDP + TCP :53, pipeline `Validate → AlwaysAllow(NT6) → DoHCanary → Policy → SafeSearch → Cache → Upstream` (the policy comes BEFORE SafeSearch: otherwise `www.site` is answered with a SafeSearch CNAME and escapes a block on `site`; the reference file still has the old order), random ID/source port, EDNS0 1232, TC→TCP, returns 0.0.0.0/`::` TTL 60.

Wiring inside the agent:

```python
upstream = UdpUpstream([(ip, 53) for ip in dns_cfg.upstreams()])
pipeline = Pipeline(
    [
        ValidateFilter(),
        AlwaysAllowFilter(nt6_allowlist + [settings.server_host]),
        DohCanaryFilter(),
        PolicyFilter(policy.domain_trie(), on_block=tray_notifier.blocked_domain),  # BEFORE SafeSearch
        SafeSearchFilter(upstream),
        CacheFilter(max_items=5000),
    ],
    terminal=upstream,
)
await DnsServer(pipeline, "127.0.0.1", 53).start()
await DnsServer(pipeline, "::1", 53).start()
```

New policy → `PolicyFilter.rules` is replaced **as a whole** (assigning a new reference — atomic in asyncio) + `CacheFilter` cleared + `DnsFlushResolverCache()`.

### 4.6 Firewall (installer, runs as Admin)

The rules and browser policies are **not** a fixed script in the installer. `ogk-service doh-apply` (Windows, elevated) creates them (`ogk_agent/platform/windows/firewall.py`). Every rule is an outbound block named `OGK block ...`:

| Rule name | What it blocks | Programs |
|-----------|----------------|----------|
| `OGK block DoH <host> <TCP\|UDP> 443` | Port 443 only, to the non-loopback addresses of that host in the selected endpoint list (`%ProgramData%\OGK\doh_endpoints.csv` if present, otherwise `data/doh_endpoints.csv`) | all |
| `OGK block DoT <TCP\|UDP> 853` | Port 853 to every non-loopback address (one global pair) | all |
| `OGK block DNS <exe> <TCP\|UDP> 53` | Port 53 to every non-loopback address | one program path per rule |

The per-program rules cover Chrome, Edge, Firefox and Brave (under `Program Files` and `Program Files (x86)`), and `nslookup.exe`, `curl.exe` and `powershell.exe` from both `System32` and `SysWOW64`. A rule is created only for a file that exists. The display name uses the file name, so two paths of one program give two rules with the same name. Example:

```powershell
New-NetFirewallRule -DisplayName 'OGK block DNS nslookup.exe UDP 53' -Direction Outbound -Action Block `
  -Protocol UDP -RemotePort 53 -Program 'C:\Windows\SysWOW64\nslookup.exe' `
  -RemoteAddress ('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
```

Machine-wide browser policies (`HKLM\SOFTWARE\Policies`):

- Chrome, Edge and Brave: `DnsOverHttpsMode="off"`, `BuiltInDnsClientEnabled=0`, `ProxySettings={"ProxyMode":"direct"}`.
- Firefox: `DNSOverHTTPS\Enabled=0` and `Locked=1`; `Proxy\Mode="none"` and `Locked=1`.

That is 13 values by default. With `allow_proxy = true` in `%ProgramData%\OGK\config.toml` (for a network that needs a proxy, such as a school), the 5 proxy values are not set (8 remain), and proxy values that an earlier run replaced are put back.

`doh-apply` works in this order: read the endpoint list and `config.toml` (an invalid config prints its error code and changes nothing); check every name, address and program path; save the previous policy values in `doh_backup.json` (written first, through a strict model); remove the old `OGK block *` rules; add the new rules; write the policies and read each one back. `ogk-service doh-restore` removes the `OGK block *` rules, puts the saved values back, deletes the values that did not exist before, and removes the keys OGK created if they are empty. The DoH addresses are CDN addresses that the names resolved to on one day, so these rules are a second layer behind the DNS block of the host names; a `doh-refresh` command to renew them is planned (T-081 P2), not built. The installer (T-060) is expected to call `doh-apply` on install and `dns-restore` plus `doh-restore` on uninstall.

> ⚠ Windows Firewall: **Block wins over Allow** when both match (except for "override block rules", which only works with IPsec). So you **cannot** write "Allow the service + Block everything else" with 2 ordinary rules. OGK therefore blocks port 53 per program path: the agent's own forwarder has no rule, but the same tool run from another path is not blocked either (see the known limits in [03 §5.7](03_NETWORK_ANALYSIS.md)). The comprehensive approach is WFP directly (own sub-layer, a high-weight PERMIT filter for `FWPM_CONDITION_ALE_APP_ID = ogk-service.exe`, a low-weight BLOCK filter for ports 53/853), which is not built; bonus points if achieved. See [03 §8.6](03_NETWORK_ANALYSIS.md). The team must **verify on the VM** with `nslookup example.com 8.8.8.8` (must fail) and that DnsGuard can still query upstream. Record the result in the report.

### 4.7 SyncClient — httpx keep-alive, HTTP/2, CA and SPKI pinning

`make_client()` creates an HTTPX client that talks directly to `/api/v1/`, reuses connections and uses
HTTP/2 when the server supports it. The client ignores proxies from the environment and does not follow
redirects. `make_tls_context()` loads CAs only from `ca_file`, requires TLS 1.2 or later and checks the
server name. Plain HTTP is allowed only for a loopback server when `allow_insecure_dev` is on.

HTTPX waits for the TLS handshake to finish before it writes the request. During that handshake the TLS
object checks the SHA-256 of the SPKI in the server certificate against `spki_pins`. If the value does
not match, the handshake reports `tls_pin_mismatch` and the transport layer closes the connection before
any HTTP data is written. The HTTPX response hook runs after the request has been sent, so it is too late
to protect the token. The asynchronous WebSocket channel shares `make_tls_context()` so the pin is checked
before the upgrade request.

The heartbeat is limited to 2 KiB, defaults to 50–60 seconds, and is sent every 10 seconds when the
command channel is down. The interval proposed by the server is clamped to 10–300 seconds. A valid
heartbeat publishes `ServerContact`. When a newer policy version is available, the client sends
`If-None-Match` with the version in force and publishes `PolicyReceived` only on a 200. Pending commands
are passed to the command handler. Each batch carries at most 500 events, and only the IDs in the batch
that the server confirms as `accepted` or `duplicate` are deleted.

`SyncApi` limits the size of responses. `TokenStore` keeps the access token in memory only. Requests that
get a 401 with the same access token share one refresh. The new refresh token is saved through
`SecretStore` before the new access token is used. If the retry still gets a 401, the client reports
`sync_unauthorized` and waits according to the backoff. If the secret store itself fails (a
`SecretStoreError`, for example a token file copied from another PC that DPAPI cannot decrypt, or a secrets
folder that cannot be read or written), the client reports `sync_secret_unavailable`, a local fault and not
a network one, and uses the same backoff, so a passing fault heals on a later attempt. A token that cannot be
decrypted needs a fresh credential (pair the device again, once the installer of T-060 exists); a folder
fault needs the folder and its permissions restored.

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
                    cmd = self.verifier.verify_command(json.loads(raw))  # Ed25519, device_id, not_after, new cmd_id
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

### 4.9 Outbox (local SQLite)

```sql
CREATE TABLE outbox (
  eid TEXT PRIMARY KEY,            -- UUIDv7, increases with time
  body TEXT NOT NULL,              -- 7-field JSON (+eid)
  created_mono REAL NOT NULL
);
PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
```

`flush_outbox()`: `SELECT … ORDER BY eid LIMIT 500` → gzip → POST → `DELETE WHERE eid IN (accepted ∪ duplicate)`. Failure midway → resent next time, the server ignores duplicates.

### 4.10 Named-pipe IPC + framing

```python
# Frame: 4-byte big-endian length + UTF-8 JSON (like DNS over TCP using a 2-byte length)
def frame(msg: BaseModel) -> bytes:
    b = msg.model_dump_json().encode()
    if len(b) > 64 * 1024:
        raise ValueError("message too large")
    return struct.pack("!I", len(b)) + b
```

The service sends `StatusUpdate`, `Warn(minutes)`, `ShowBlocked(decision)`, `GraceStart(seconds, decision)`, `LockNow(decision)`, `TodayReport`, `RequestUpdate`, `RulesSummary`, `PolicyChanges`, `ShowLockScreen` and `ClearLockScreen` to the tray. The tray sends `Hello(session_id)`, `InputActivity(idle_sec)`, `ForegroundApp(exe)`, `ChildRequest(kind, subject, minutes, reason)`, `QueryView(view)` and `LockScreenShown` to the service.

To create the pipe with an ACL using pywin32, call `win32pipe.CreateNamedPipe(r"\\.\pipe\ogk", PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, …, sa)`. Build `sa`, a `SECURITY_ATTRIBUTES` value, from the SDDL `D:(A;;GA;;;SY)(A;;0x12019b;;;IU)`. SYSTEM has full control, and Interactive Users may only read and write data. Generic write (`GW`) includes `FILE_CREATE_PIPE_INSTANCE`, which allows creating another pipe instance. With this right, a program running under the child's account could impersonate the service. The client opens the pipe with access `0x12008b`.

#### Duties of the tray (contract for SV-UI)

- Open the pipe with access `0x12008b` and the flags `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. Check the pipe's owner before sending or handling messages. If the owner cannot be read or is neither SYSTEM nor the Administrators group, close the handle and report `pipe_server_untrusted`.
- Send `Hello` as the first frame within 5 seconds of the service accepting the connection (`BridgeTimings.hello_sec`). Use the tray process's actual Windows session ID. The service checks that it matches both the process session reported by Windows and the active console session.
- While the session is unlocked, send at least one message at intervals shorter than `BridgeTimings.silent_sec` (15 seconds). The service requires no frames while the tray's session is locked. From the moment the session unlocks, the tray has a full 15 seconds to send its next message.
- In overlay mode, show the full-screen lock when `ShowLockScreen` (`lock_screen`) arrives. Send `LockScreenShown` (`lock_shown`) only once the lock screen is visible, with the same `generation` as the request. The service assigns an increasing `generation` to each new lock announcement. It confirms the current lock only when both the number and the tray's session match. On `ClearLockScreen` (`lock_clear`), dismiss an overlay whose `generation` is at or below the value in the message. The service uses `0` when it has never issued a lock request.
- The service accepts `QueryView`. It answers `today` with `TodayReport` (T-090) and `changes` with `PolicyChanges` built from the local rule-change log (T-098), to the asking connection only, at most once per view per interval. For `rules` it sends `RulesSummary`, built from the signed policy of the child at the PC (T-115): `sites` and `apps` list the website and app rules, names in the `adult` category are never sent and only counted in `sites_hidden`/`apps_hidden`, and there is no reply while no parent has set rules. An unreadable log gets no reply at all, never an empty list.

### 4.11 Launching and supervising the tray (NT1)

The LocalSystem service starts the installed `ogk-tray.exe` on the physical console. On service start, the session must be active and have a logged-on user. A console logon or connect can also start supervision. Windows process creation runs on a worker thread. The launcher checks that the user's primary token belongs to that session, is non-elevated and has at most medium integrity. It launches on the visible desktop with the user's profile and locale and restricts Qt's plugin paths to the installed bundle.

The installer pins the image at `%ProgramW6432%\OGK\ogk-tray\ogk-tray.exe`, using `%ProgramFiles%` if `ProgramW6432` is absent. The launcher checks for reparse points along the unresolved path and throughout the tray bundle. It checks the owner and write permissions on the executable, its bundle and its parents through Program Files. The executable stays open without write or delete sharing during process creation, and its final path is checked by handle. The installer folder's ACL protects the bundle after launch. Stop the service before upgrading. The named pipe checks the connecting process's image by handle before reading a frame and still requires a matching console session.

`TraySupervisor` owns launches in both lock modes. It waits up to 10 seconds for a `Hello` from the selected process. A token or environment that is still becoming ready is retried after waits of 1, 2 and 4 seconds. A launch fault counts immediately, and an early process exit is retried after 2 seconds. If a tray stops responding or misses its greeting, the supervisor checks its image again by handle before terminating it and starting a replacement. After three consecutive failures it publishes `TrayUnavailable("tray_unavailable")` once and retries every 30 seconds. An accepted greeting or a console logon or connect resets the failure count. Logoff, console disconnect and service stop cancel pending waits. `LockCoordinator` drives the overlay and asks the supervisor to recover after a tray loss.

The gate opens on an accepted `Hello`. A closed gate suspends enforcement (`SUSPENDED_NO_UI`). Explorer can restart and leave a healthy pipe but remove the icon. A separate readiness contract is needed to close the gate in that case. Until T-084 maps accounts to profiles, enforcement follows the console session, including when the parent is logged on there. See the [Windows acceptance checklist](../guides/WINDOWS_TESTING.md#t-101-tray-launch-and-recovery).

### 4.12 Tray UI (PySide6)

- `QSystemTrayIcon` with the tooltip "42 minutes left today"; menu: *What I used today*, *My parents' rules*, *What my parents changed*, *Ask for more time*, *I think this site was blocked by mistake*.
- Warnings: `showMessage()` toast; in the last minute: a small always-on-top window in the right corner with a countdown and an "I've saved my work" button.
- Locking: by default (`lock_mode = "overlay"`), the service sends `ShowLockScreen` and the tray shows the full-screen OGK lock screen and replies with `LockScreenShown`; the tray removes the lock screen after 15 s without a frame from the service, and shows it again once the service recovers if the lock still holds. In `lock_mode = "windows"`, the tray calls `ctypes.windll.user32.LockWorkStation()` and the lock repeats while it holds (if the child unlocks during the locked period, the service emits `LockRequested` again immediately, ≤ 1 s).
- Idle measurement: `GetLastInputInfo` every 5 s → send `InputActivity`.
- Child-friendly language: short, positive sentences ("You studied for 45 minutes today, great job!"), illustrative icons for the 6 categories.

### 4.12b Multilingual tray (F6)

- Startup: `locale = prefs.get("locale") or windows_ui_language() or "vi"`, with `windows_ui_language()` = `locale.windows_locale[ctypes.windll.kernel32.GetUserDefaultUILanguage()]`.
- The "Ngôn ngữ / Language" menu (bilingual title so anyone can find it) contains *Tiếng Việt* / *English*.
- `Translator.on_change` → `retranslate()` every widget and open window; windows keep the Decision as codes, so retranslating loses no state (the grace-period countdown keeps running).
- Saved to `%APPDATA%\OGK\prefs.json` of the child's account; never sent to the service/server.
- Sample code and tests: [`reference/i18n.py`](../../reference/i18n.py); design: [`08_I18N.md`](08_I18N.md).

### 4.13 Packaging and installation

```bash
uv run pyinstaller --noconfirm --onedir --name ogk-service apps/agent/ogk_agent/service/__main__.py \
   --hidden-import win32timezone
uv run pyinstaller --noconfirm --onedir --windowed --name ogk-tray apps/agent/tray/__main__.py \
   --add-data "packages/ogk_core/ogk_core/locales:ogk_core/locales" --collect-data babel
iscc apps/agent/installer/ogk.iss         # Inno Setup → OGK-Setup-1.0.0.exe
```

The installer (run as Admin) works in this order: check that the child's account is not an Admin → consent screen → copy files → ACL on `ProgramData\OGK` → embed the CA → `ogk-service.exe install` + recovery → firewall + registry policy → enter the pairing code → start the service → the tray appears on its own. Uninstall: stop the service, **restore DNS**, remove firewall/registry rules, delete local data.

## 5. The 7-week plan

Plan per role (Client / Server / UI) and end-of-week demo milestones: [`10_ASSIGNMENTS.md §4`](10_ASSIGNMENTS.md).

**Definition of Done for each story:** code + tests (unit or integration) + related documentation updated + reviewed by 1 other member + runs on the Windows VM (if agent) + requirement ID in the commit.

## 6. Git & GitHub workflow

The whole workflow (issue → branch → PR → review → squash merge → release, 3 machines, conflict handling) is in [`09_TEAM_WORKFLOW.md`](09_TEAM_WORKFLOW.md). Summary: never commit directly to `main`; `feat/T-xxx-…` branches created from issues; Conventional Commits with IDs; small PRs with `Closes #N`; CI `python tools/dev.py check` on ubuntu + windows; 1 CODEOWNER approval; tag `v0.<week>.0` at the end of every week.

## 7. Server operations

> Full command-by-command guides, followed on a real VPS: [`SERVER_DEPLOY.md`](../guides/SERVER_DEPLOY.md) (server) and [`RELEASE_INSTALLER.md`](../guides/RELEASE_INSTALLER.md) (installer). Where they differ, follow the guides; the text below is a summary.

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
# --forwarded-allow-ips must equal OGK_TRUSTED_PROXIES (see §3.1)
ExecStart=/opt/ogk/.venv/bin/uvicorn ogk_server.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1 --workers 1 --ws-ping-interval 120 --ws-ping-timeout 20 --ws-max-size 16384
Restart=always
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/ogk
[Install]
WantedBy=multi-user.target
EOF
# Daily backup (safe while running thanks to SQLite's backup API)
echo '15 2 * * * ogk sqlite3 /var/lib/ogk/ogk.db ".backup /var/backups/ogk/ogk-$(date +\%F).db"' | sudo tee /etc/cron.d/ogk-backup
```

Server firewall: `ufw allow 443/tcp; ufw allow 443/udp; ufw deny 8000`.
