# 10 — Phân công: Client · Server · UI

| Vai | Phụ trách | Chạy ở đâu | Yêu cầu đề bài chính |
|-----|-----------|-----------|----------------------|
| **SV-Client** | Agent service trên máy trẻ + lõi nghiệp vụ | Windows, tài khoản SYSTEM | F1 (thời gian), F2 (lọc app/web), phần agent của F4 |
| **SV-Server** | Backend, CSDL, bảo mật, hạ tầng, CI | Server Linux/VPS | F3 (sự kiện, báo cáo, lưu trữ), F4 (policy, lệnh, audit), F5 (bảo mật) |
| **SV-UI** | Tray cho trẻ + dashboard web cho phụ huynh + song ngữ | Phiên người dùng Windows · trình duyệt | F3.2–F3.3, NT1/NT3/NT4/NT5 (giao diện minh bạch), F6 (VI/EN) |

---

## 1. Ai giữ thư mục nào

### SV-Client

```
packages/ogk_core/ogk_core/domain/
├── policy.py               Policy, AppRule, DomainRule, Decision
├── schedule.py             Lịch 7×48                                   ✅ có code + test
├── screen_time.py          Bộ đếm giờ (Idle/Active/Warning/Grace/Locked) ✅
├── clock.py                Giờ tin cậy, chống chỉnh đồng hồ             ✅
├── domain_matcher.py       Khớp tên miền và mọi miền con                 ✅
└── events.py               Sự kiện 7 trường (cả nhóm duyệt)              ✅

apps/agent/ogk_agent/
├── service/                Windows service, Supervisor, EventBus ✅
├── modules/
│   ├── policy_engine.py    Kiểm chữ ký, áp dụng luật
│   ├── screen_time.py      Đếm giờ, cảnh báo, khóa
│   ├── app_guard.py        Chặn ứng dụng theo SHA-256
│   ├── dns_guard/          Proxy DNS lọc web, SafeSearch, chặn DoH      ✅ pipeline
│   ├── sync_client.py      Heartbeat, tải policy, gửi sự kiện
│   └── command_channel.py  Nhận lệnh khẩn qua WebSocket
├── platform/windows/       WMI/ETW, firewall/WFP, DPAPI, WTS, cấu hình DNS
├── platform/fake/          Bản giả để test trên Linux/macOS             ✅ FakeClock
├── ipc/                    Named pipe phía service (UI duyệt)
└── store/                  SQLite cục bộ: cache policy, hàng đợi sự kiện
apps/agent/installer/       Bộ cài: service, firewall, phân quyền thư mục
apps/agent/tests/service/
data/doh_endpoints.csv
```

### SV-Server

```
packages/ogk_core/ogk_core/
├── protocol/messages.py    Heartbeat, lô sự kiện, lệnh (Client duyệt)   ✅ bản đầu
├── protocol/canonical.py   Chuẩn hóa JSON (JCS) trước khi ký            ✅
└── crypto/signing.py       Ký và kiểm Ed25519                           ✅

apps/server/
├── ogk_server/
│   ├── api/                API cho agent (REST + WebSocket)
│   ├── application/        Use case: phát policy, gửi lệnh, duyệt yêu cầu, báo cáo
│   ├── auth/               Mật khẩu Argon2, phiên, CSRF, TOTP, token thiết bị
│   ├── infra/              Model DB, repository (chống IDOR), WS hub, rate limit, audit
│   ├── workers/            Tổng hợp báo cáo, xóa dữ liệu quá 90 ngày
│   ├── web/routes.py       Route dashboard (UI duyệt)
│   └── main.py             Lắp ráp ứng dụng                             ✅ /healthz
├── migrations/             Alembic (chỉ SV-Server tạo migration)
└── tests/api/
tools/                      dev.py, guards, github, latency_probe.py
.github/                    CI, mẫu issue/PR, CODEOWNERS
```

### SV-UI

```
packages/ogk_core/ogk_core/
├── i18n/                   Dịch VI/EN, dịch lý do chặn                  ✅
└── locales/vi.json, en.json                                            ✅

apps/agent/tray/            Ứng dụng khay cho trẻ (PySide6)
├── app.py                  Icon, tooltip, menu, đổi ngôn ngữ
├── windows/                Ân hạn, lý do chặn, "Hôm nay con…", xin giờ, "Bố mẹ đã thay đổi gì"
├── bridge.py               Client named pipe (Client duyệt)
├── fake_bridge.py          Kịch bản thông điệp giả để làm tray trước    ✅
└── assets/                 Icon, hình minh họa 6 nhóm
apps/agent/tests/tray/

apps/server/ogk_server/web/ Dashboard phụ huynh
├── templates/              Trang HTML + partial HTMX (đã có file khung)
├── static/                 CSS, JS tự host (HTMX, Alpine, Chart.js)
└── fixtures/               JSON giả để làm giao diện trước              ✅ child_today.json
apps/server/tests/web/

data/categories.csv         ≥ 200 mục phân loại (Client duyệt)
data/test_domains.csv       60 tên miền kiểm thử (Client duyệt)
```

### Giáp ranh: hai bên cùng làm, cùng duyệt

| File | Ai | Nội dung |
|------|----|---------|
| `ogk_core/protocol/ipc.py` ✅ | Client + UI | **Hợp đồng A**: thông điệp tray ↔ service |
| `apps/server/ogk_server/web/viewmodels.py` ✅ | Server + UI | **Hợp đồng B**: dữ liệu server đưa cho từng trang |
| `apps/agent/ogk_agent/ipc/` ↔ `apps/agent/tray/bridge.py` | Client ↔ UI | Hai đầu của named pipe |
| `ogk_core/domain/events.py` ✅ | Client viết, cả nhóm duyệt | Lược đồ 7 trường bắt buộc |
| `PRIVACY.md`, `CLAUDE.md`, `.claude/`, `data/nt6_allowlist.json` | Cả nhóm | Luật chung |

GitHub tự yêu cầu đúng người review theo `.github/CODEOWNERS`; nhãn `owner:client|server|ui` và `contract` được gắn tự động theo thư mục thay đổi.

---

## 2. Công việc của từng người

### SV-Client

1. **Lõi nghiệp vụ:** hoàn thiện `Policy` (AppRule, DomainRule, evaluate), tách `UsageMeter` thành State pattern, ngân sách theo nhóm, chiến lược offline sau 7 ngày.
2. **Service Windows:** service host, Supervisor, các module, đăng ký sự kiện khóa/mở phiên và ngủ/thức máy.
3. **Mạng trên máy trẻ:** DnsGuard chạy cổng 53 trên Windows, cấu hình DNS mọi card mạng (IPv4 + IPv6), firewall/WFP, chặn DoH; SyncClient (HTTP/2, ghim CA), CommandChannel (WebSocket), outbox.
4. **Bảo vệ cục bộ:** DPAPI, phân quyền `ProgramData\OGK`, ACL named pipe, khởi chạy lại tray khi bị kill (NT1).
5. **Đóng gói:** PyInstaller onedir, Inno Setup, gỡ sạch (khôi phục DNS).
6. **Kiểm chứng:** test với bản giả, test trên VM, `dns_suite.py` (tỷ lệ chặn ≥ 95%), đo sai số đếm giờ.
7. **Báo cáo:** `03_NETWORK_ANALYSIS` §5 DNS, §8 IP/NAT/DHCP/firewall, §9 Ethernet/ARP/Wi-Fi; lab L1–L3, L8, L9.

### SV-Server

1. **Hợp đồng và mật mã:** hoàn thiện `protocol/messages.py` + test vector; ký/kiểm Ed25519; AES-GCM.
2. **CSDL:** model, migration, ràng buộc, chỉ mục, WAL.
3. **API cho agent:** ghép đôi, token thiết bị, heartbeat, policy (ETag), nhận sự kiện (chống trùng), lệnh + ack, yêu cầu của trẻ, WebSocket hub.
4. **Logic cho dashboard:** use case phát policy, gửi lệnh, duyệt yêu cầu, báo cáo, audit, xóa dữ liệu; route trả đúng view model trong `viewmodels.py`.
5. **Bảo mật:** Argon2id, khóa tạm, rate limit, phiên cookie, CSRF, TOTP, chống IDOR; Caddy TLS 1.3.
6. **Hạ tầng:** GitHub (repo, ruleset, CI), systemd, backup.
7. **Kiểm chứng:** test API, pen-test S1–S12, `latency_probe.py` (lệnh ≤ 5 s, policy ≤ 60 s).
8. **Báo cáo:** `03` §2 đóng gói, §3 HTTP, §4 WebSocket, §6 TLS, §7 TCP, §10 độ trễ; `04_SECURITY_CIA`; lab L4–L7, L10.

### SV-UI

1. **Song ngữ:** giữ `vi.json`/`en.json` đồng bộ, đọc lại giọng văn cho trẻ, `check_i18n.py` xanh.
2. **Tray:** icon luôn hiện, tooltip "Còn X phút", menu; toast 10/5/1 phút; cửa sổ ân hạn 60 s; cửa sổ lý do chặn (cái gì, vì sao, ai đặt, em làm được gì); "Hôm nay con đã dùng gì"; "Bố mẹ đã thay đổi gì"; xin giờ và báo chặn nhầm; đổi ngôn ngữ khi đang chạy.
3. **Phía tray của IPC:** `bridge.py`; đo idle, báo tên exe đang mở, gọi `LockWorkStation` khi service yêu cầu.
4. **Dashboard:** đăng nhập, thêm trẻ/thiết bị, form quota, **lưới lịch 7×48**, danh sách app/miền, nút Khóa ngay/Cộng 15 phút, duyệt yêu cầu, biểu đồ, audit, xóa dữ liệu, nút VI/EN. Ưu tiên màn hình 360 px.
5. **Dữ liệu:** `categories.csv` (≥ 200 mục), `test_domains.csv` (60 miền, không dùng miền người lớn thật).
6. **QA và demo:** checklist UX + accessibility, ảnh VI/EN, chạy test plan, dàn dựng D1–D5, quay video dự phòng.
7. **Báo cáo:** `06_TEST_PLAN`, `08_I18N`, `PRIVACY.md`; `03` §3.4b content negotiation.

**Quy tắc quan trọng:**
- Tray **không quyết định** gì: không tự khóa, không tự cộng giờ. Mọi quyết định đến từ service.
- Dashboard **không viết SQL**; chỉ hiển thị view model và gửi form tới route.

---

## 3. Làm song song không phải chờ nhau

```
SV-UI ──cần dữ liệu tray──▶ SV-Client   giải bằng: hợp đồng A + tray/fake_bridge.py
SV-UI ──cần dữ liệu web───▶ SV-Server   giải bằng: hợp đồng B + web/fixtures/*.json
SV-Client ──cần API──────▶ SV-Server    giải bằng: protocol/messages.py + test vector + respx mock
```

- **Tuần 1 chốt hai hợp đồng** (T-007, T-008). Bản nháp đã có trong repo, kèm test.
- Đổi hợp đồng sau đó: PR riêng, nhãn `contract`, cả hai bên duyệt.
- Mỗi người làm với **bản giả** của phía bên kia, rồi ghép thật trên VM vào cuối tuần.
- Bị chặn thì gắn nhãn `status:blocked` lên issue và tag người liên quan.

---

## 4. Kế hoạch 7 tuần

| Tuần | SV-Client | SV-Server | SV-UI | Demo cuối tuần |
|------|-----------|-----------|-------|----------------|
| 1 | State pattern, property test lịch, DnsGuard thành Module | GitHub + CI, model DB + Alembic | **Chốt hợp đồng A, B** cùng hai bạn; wireframe | Hợp đồng được merge; `dev.py check` xanh trên 3 máy |
| 2 | Service host, Supervisor, SyncClient, outbox; pipe phía service | Ghép đôi, token, heartbeat, policy ký | Tray khung với FakeServiceBridge; tích hợp i18n; `bridge.py` | **Ghép đôi + heartbeat** trên VM |
| 3 | Sự kiện phiên, idle, chống chỉnh đồng hồ | PublishPolicy, API quota/lịch | Dashboard: đăng nhập, quota, **lưới 7×48**; tray: toast, ân hạn, khóa; đổi ngôn ngữ | **F1**: quota 3 phút khóa đúng |
| 4 | AppGuard, DnsGuard trên Windows, cấu hình DNS, SafeSearch | Phân loại, API danh sách app/miền | Cửa sổ lý do chặn; trang danh sách app/miền; `categories.csv`, `test_domains.csv` | **F2**: đổi tên exe vẫn bắt được; chặn ≥ 95% |
| 5 | CommandChannel, purge | Ingest, rollup, báo cáo, WS hub, lệnh, audit, retention, yêu cầu của trẻ | Biểu đồ, Khóa/Cộng giờ, xin giờ trọn vòng, "Hôm nay con…", trang audit | **Lệnh ≤ 5 s**; xin giờ đi trọn vòng |
| 6 | DoH, DPAPI, ghim chứng chỉ, ngân sách nhóm, offline; lab DNS/ARP | Argon2, rate limit, CSRF, TOTP, AES-GCM, `Accept-Language`; lab TLS/WS | Bản EN đầy đủ, nút VI/EN, UX + accessibility; lab content negotiation | **F5 + F6**; pen-test nội bộ |
| 7 | Installer, gỡ sạch, đo CPU/RAM | Pen-test S1–S12, backup, đo độ trễ | Chạy test plan, ảnh VI/EN, quay demo D1–D5, slide | Nộp bài |

Danh sách việc chi tiết có ID: [`tasks/BACKLOG.md`](../tasks/BACKLOG.md).

**Cân bằng khối lượng:**
- **SV-Client nặng nhất.** Nếu trễ, SV-Server nhận installer và lab DNS.
- **SV-UI nhẹ hơn ở tuần 1–2**, nên kiêm dữ liệu kiểm thử, `PRIVACY.md` và điều phối Project board.
- **SV-Server review phần bảo mật** của mọi PR.

---

## 5. Chuẩn bị vấn đáp cá nhân

Mỗi người review **ít nhất một PR mỗi tuần** của từng bạn còn lại, và "giảng lại" module của mình 10 phút vào cuối tuần.

| Vai | Câu hỏi chắc chắn bị hỏi |
|-----|--------------------------|
| Client | Vì sao lọc ở DNS mà không ở HTTP? Định dạng gói DNS? Vì sao agent phải chủ động kết nối (NAT)? Chống chỉnh đồng hồ thế nào? |
| Server | TLS 1.3 và ghim chứng chỉ? Vì sao Ed25519 mà không HMAC? Chống trùng sự kiện? Chống IDOR? |
| UI | Vì sao tray không có quyền quyết định? Vì sao gửi mã thay vì câu đã dịch (tầng 6, `Vary`)? HTMX gửi request ra sao? CSRF là gì? |
