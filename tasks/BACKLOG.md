# BACKLOG — phân công theo vai

> **Vai:** `Client` = agent service trên máy trẻ · `Server` = backend, DB, bảo mật · `UI` = tray + dashboard web.
> `A+B` = việc giáp ranh, hai vai cùng làm và cùng duyệt. Phân công thư mục: [`docs/10_ASSIGNMENTS.md`](../docs/10_ASSIGNMENTS.md).
>
> File này là **danh sách gốc** để sinh GitHub Issues (`python tools/github/backlog_to_issues.py`). Sau khi tạo issue, trạng thái theo dõi trên **GitHub Project** — không sửa trạng thái ở đây.
> ✅ = đã có code chạy được + test trong repo (port từ `reference/`), còn lại là việc hoàn thiện.

| Task | Req | Tuần | Vai | Mô tả | Phụ thuộc |
|------|-----|------|-----|-------|-----------|
| T-000 | — | 1 | Server | Thiết lập GitHub: `tools/github/setup_repo.sh` (repo, ruleset, nhãn, milestone, Project, issue); cả 3 máy chạy `dev.py doctor/setup/check` | — |
| T-001 | — | 1 | Server | Xác nhận workspace uv + ruff/mypy/import-linter/pytest đã dựng sẵn chạy xanh trên cả 3 máy | T-000 |
| T-002 | — | 1 | Server | Bật CI (`ci.yml`, `pr-checks.yml`) làm required checks, Dependabot | T-000 |
| T-003 | F1.2 | 1 | Client | `Schedule` ✅ — thêm property test (hypothesis) và `next_change()` | T-001 |
| T-004 | F1.1,F1.3,F1.4 | 1 | Client | `UsageMeter` ✅ — tách mỗi Phase thành lớp `SessionState` (State pattern) | T-001 |
| T-005 | F2.3 | 1 | Client | DnsGuard pipeline ✅ — bọc thành `Module` (start/stop/health) và thêm lớp cơ sở `Module` | T-001 |
| T-006 | F4.1 | 1 | Server | Model SQLAlchemy + migration Alembic đầu tiên theo ERD (CHECK, UNIQUE, CASCADE, chỉ mục) | T-001 |
| T-007 | NT1,NT3,NT4 | 1 | Client+UI | Chốt **hợp đồng A** `ogk_core/protocol/ipc.py` ✅ (bản nháp có test) — rà soát, bổ sung thông điệp còn thiếu | — |
| T-008 | F3.2 | 1 | Server+UI | Chốt **hợp đồng B** `web/viewmodels.py` ✅ — thêm view model + fixture cho mọi trang dashboard | — |
| T-009 | F3.2,F3.3 | 1 | UI | Wireframe tray (5 cửa sổ) và dashboard (7 trang), mobile-first 360 px | — |
| T-010 | F2.1,F4.3 | 2 | Client | `AppRule`, `DomainRule`, `Policy.evaluate_*`, `PolicyEngine` kiểm chữ ký (dùng `ogk_core.crypto` ✅) + chống rollback | T-012 |
| T-011 | F4.5 | 2 | Server | `POST /enroll`, `POST /token/refresh`, token thiết bị (JWT EdDSA + refresh xoay vòng), use case tạo mã + CLI dev (`/enroll-codes` chuyển sang T-050) | T-006 |
| T-012 | F4.6 | 2 | Server | `POST /heartbeat`, `GET /policy` (ETag/304), hoàn thiện `protocol/messages.py` + test vector | T-006 |
| T-013 | F4.6 | 2 | Client | Host dịch vụ pywin32 + `Supervisor` (EventBus ✅) | T-005 |
| T-014 | F4.6 | 2 | Client | `SyncClient` (httpx HTTP/2, CA pinning, heartbeat 55±5 s) + outbox SQLite + policy cache | T-012 |
| T-015 | NT1 | 2 | Client+UI | Named pipe: Client làm phía service (ACL, FIRST_PIPE_INSTANCE), UI làm `tray/bridge.py` | T-007 |
| T-016 | NT1 | 2 | UI | Tray khung PySide6 chạy với `FakeServiceBridge` ✅: icon, tooltip "Còn X phút", menu | T-007 |
| T-070 | F6.1,F6.5,F6.6 | 2 | UI | i18n ✅ — tích hợp `Translator` vào tray, đưa `check_i18n.py` vào CI | T-016 |
| T-020 | F1.1,F1.2 | 3 | Server | Use case `PublishPolicy` + API sửa quota/lịch (tăng version, ký, audit, nudge WS) | T-012 |
| T-025 | F1.1,F1.2 | 3 | UI | Dashboard: đăng nhập, form quota ngày thường/cuối tuần, **lưới lịch 7×48** | T-008 |
| T-021 | F1.3 | 3 | Client | Session events (lock/unlock/logon) + PowerEvent → EventBus | T-013 |
| T-022 | F1.3 | 3 | UI | Tray: đo idle (`GetLastInputInfo`), báo foreground exe, gọi `LockWorkStation` khi nhận `LockNow` | T-015 |
| T-023 | F1.4 | 3 | UI | Toast 10/5/1 phút + cửa sổ ân hạn 60 s | T-016 |
| T-024 | F1.5 | 3 | Client | Lưu trạng thái đếm giờ qua reboot, quy tắc reset ngày, cờ `clock_tamper` | T-004 |
| T-071 | F6.2,F6.4,F6.7 | 3 | UI | Tray: menu Ngôn ngữ/Language, `retranslate()` mọi cửa sổ, đoán theo Windows UI language | T-070 |
| T-030 | F2.1,F2.2 | 4 | Client | AppGuard: WMI/ETW, SHA-256 có cache, kill, phát `ShowBlocked` | T-013 |
| T-031 | F2.3 | 4 | Client | Cấu hình DNS adapter IPv4+IPv6, upstream từ DHCP, khôi phục khi gỡ | T-005 |
| T-032 | F2.4 | 4 | Server | Import `categories.csv` vào policy, API quản lý danh sách app/miền | T-020 |
| T-033 | F2.5 | 4 | Client | SafeSearch ✅ — kiểm chứng trên Windows bằng `nslookup` và trình duyệt | T-031 |
| T-034 | F2.3,F2.4 | 4 | UI | `data/categories.csv` (≥ 200 mục) + `data/test_domains.csv` (60 dòng: 20 giáo dục + 10 giải trí + 8 MXH + 7 game + 5 DoH + 10 mô phỏng) — Client duyệt | — |
| T-035 | F2.2,NT4 | 4 | UI | Cửa sổ lý do chặn (tray) + trang quản lý danh sách app/miền (dashboard) | T-016, T-032 |
| T-040 | F3.1 | 5 | Server | `POST /events:batch` idempotent, gzip, ghi đè device/child theo token | T-012 |
| T-041 | F3.2 | 5 | Server | Rollup worker + use case báo cáo ngày/tuần, top 10 → view model | T-040 |
| T-042 | F3.3,NT5 | 5 | UI | Tray "Hôm nay em đã dùng gì" (từ `TodayReport`) | T-016 |
| T-043 | F3.2 | 5 | UI | Dashboard: biểu đồ Chart.js, top 10, số lần chặn, danh sách yêu cầu | T-041 |
| T-044 | F4.2 | 5 | Server | WS hub, `POST /devices/{id}/commands`, ký lệnh, nudge `refresh_policy` | T-012 |
| T-045 | F4.2 | 5 | Client | `CommandChannel` WS: verify lệnh (chữ ký, device_id, not_after, cmd_id), ack | T-044 |
| T-046 | F3.4 | 5 | Server | Retention 90 ngày + `DELETE /children/{id}/data` + lệnh `purge` (Client xử lý purge trong T-045); lệnh CLI `ogk_admin delete-account --email` xóa hai bước: gỡ mọi hồ sơ trẻ khỏi các máy (máy dọn dữ liệu theo T-084 D10.2, không bao giờ khi gặp `401`), rồi mới xóa tài khoản khi mọi máy đã bị thu hồi (máy xác nhận, hoặc quá 30 ngày); xóa dòng `password_reset` sau 24 giờ (spec T-085 §3.10, §3.13) | T-040 |
| T-047 | F4.4,NT5 | 5 | Server+UI | Audit hash chain + API (Server); trang audit dashboard + tray "Bố mẹ đã thay đổi gì" (UI); lệnh CLI `ogk_admin verify-audit` (spec T-085 §3.10) | T-006 |
| T-048 | NT3 | 5 | Server | Use case xin giờ / báo chặn nhầm: tạo, duyệt, từ chối → `override_granted` | T-044 |
| T-049 | NT3 | 5 | UI | Hộp thoại xin giờ (tray) + nút Duyệt/Từ chối (dashboard) + hiển thị kết quả cho trẻ | T-048, T-015 |
| T-050 | F5,F4.1,F4.5 | 6 | Server | Đăng nhập phụ huynh (spec `docs/specs/T-050.md` rev 2): Argon2id, khóa tạm 15 phút sau 5 lần sai, cookie phiên 12 giờ, CSRF (token theo phiên + kiểm `Origin` = `OGK_PUBLIC_ORIGIN`; form đăng nhập dùng CSRF trước phiên `__Host-ogk_pre` của T-085); chỉ tạo phiên nếu `pw_hash` chưa đổi (so trong transaction); `normalise_email` + HMAC tra cứu email (`OGK_LOOKUP_KEY_FILE`); rate limit `/auth/login` 10/phút/IP, parent API theo IP trước xác thực và theo phiên sau đăng nhập, IPv6 theo /64; giới hạn kích thước body (413); cấu hình structlog (allowlist key, `OGK_LOG_LEVEL`). Theo spec T-085: gỡ vai trò admin trong cùng PR với đăng nhập (nhánh admin của `get_owned`, `SqlDeviceRepo.revoke`, `IssueEnrollCode`, `Actor.admin`, test cũ), đăng nhập từ chối role khác `parent`. Thay `current_parent` (hiện luôn trả 401) bằng phiên thật và **bắt buộc CSRF + kiểm `Origin` cho `PUT /children/{cid}/policy` (T-020, PR #83)** trước khi route này hoạt động, kèm bộ đếm theo phiên sau đăng nhập. Route `POST /children` (T-084, ký policy v1) và `POST /enroll-codes` (từ T-011, ghi `consent_version` vào audit); lệnh CLI `list-devices`, `revoke-device`, `unlock-parent --email` (chỉ mở khóa đăng nhập, không mở khóa máy của trẻ). TOTP và mã khôi phục chuyển sang T-099; `DELETE /devices/{did}/profiles/{cid}` chuyển sang T-094 | T-006, T-011, T-020 |
| T-051 | F5 | 6 | Server | AES-GCM trường nhạy cảm: adapter AES-256-GCM cho port `FieldCipher` của T-050 và migration các dòng đang ghi dạng rõ, gồm `child.birth_year` (T-084 D7). HMAC tra cứu email đã chuyển sang T-050 (quyết định D2, spec T-050 §1) | T-006, T-050 |
| T-052 | F2.6 | 6 | Client | Chặn DoH: canary ✅, registry policy trình duyệt, firewall/WFP | T-031 |
| T-053 | F5 | 6 | Client | DPAPI cho khóa thiết bị/refresh token; ACL ProgramData; ghim SPKI | T-014 |
| T-054 | F1.6 | 6 | Client | Ngân sách theo nhóm ứng dụng | T-030 |
| T-055 | F4.7 | 6 | Client | `OfflinePolicyStrategy` Degraded-safe sau 7 ngày | T-010 |
| T-072 | F6.2,F6.3 | 6 | Server+UI | Dashboard VI/EN: `Accept-Language`, `parent.locale`, cookie `ogk_lang` (Server); mọi template qua `t()` + nút VI/EN (UI) | T-025 |
| T-073 | F6.1 | 6 | UI | Bản tiếng Anh đầy đủ, đọc lại giọng văn cho trẻ; checklist UX + accessibility | T-071, T-072 |
| T-056 | — | 6 | Client | Lab Wireshark L1–L3, L8, L9 (DNS, SafeSearch, ARP, DoH) | T-031 |
| T-064 | F2.3 | 6 | Client | DNS-over-TLS tới resolver upstream: `dot_mode` off/opportunistic/strict, pin SPKI, fail-closed, NT6 vẫn truy cập được | T-031 |
| T-057 | — | 6 | Server | Lab Wireshark L4–L7, L10 (TCP/TLS, giải mã, WebSocket, keep-alive, offline) | T-044 |
| T-058 | — | 6 | UI | Lab content negotiation (`Accept-Language`, `Vary`) + HTMX request/response | T-072 |
| T-060 | — | 7 | Client | Đóng gói PyInstaller onedir + installer Inno Setup + gỡ sạch | all |
| T-101 | #112 | 7 | Client | Khởi chạy và giám sát tray trong phiên console Windows để bảo đảm NT1 | all |
| T-061 | — | 7 | Server | Pen-test nội bộ S1–S12, backup, đo độ trễ (`latency_probe.py`) | all |
| T-062 | — | 7 | UI | Chạy toàn bộ test plan, ảnh VI/EN 360 px, dàn dựng và quay video demo D1–D5 | all |
| T-063 | F1.7 | 7 | Server+UI | (Có thì tốt) Thưởng giờ theo nhiệm vụ | T-044 |
| T-075 | F4.4,NT5 | 5 | Client | Log thay đổi luật cục bộ: so sánh hai chính sách đã ký (quota, lịch 7×48, ngân sách, tên miền, ứng dụng và danh mục bị chặn, mức SafeSearch) → file JSON Lines chỉ-thêm-vào, idempotent theo version, giữ ảnh chụp luật cũ, giới hạn 100 mục; nguồn cho `PolicyChanges` (spec `docs/specs/T-075.md`) | T-010 |
| T-076 | F4.4 | 5 | Server | **(ĐỀ XUẤT, chờ SV-Server xác nhận)** `audit_log` ghi cả luật lẫn lệnh tức thời (khóa ngay, thêm giờ, mở khóa); gộp hoặc mở rộng T-047; dùng chung danh sách mã thay đổi của T-078 | T-047 |
| T-077 | NT5 | 5 | UI | **(ĐỀ XUẤT, chờ SV-UI xác nhận)** Hiển thị log thay đổi: tab tray "Bố mẹ đã thay đổi gì" (từ `PolicyChanges`) + trang audit dashboard | T-075, T-047 |
| T-078 | F4.4 | 5 | Client+Server+UI | **(ĐỀ XUẤT, thay đổi hợp đồng: skill `ogk-protocol-change`, nhãn `contract`, cả hai bên duyệt)** Danh sách mã thay đổi dùng chung và kiểu trường trong `ipc.py`/`viewmodels.py` (khớp PR #11) kèm test hợp đồng | T-075 |
| T-079 | NT1,NT3,NT6 | 5 | Client | Màn hình khóa toàn màn hình (phương án B): trạng thái khóa trong agent, lệnh `ShowLockScreen`, dựng lại tray khi bị tắt, bản giả cho demo; có cổng `LockPresenter` để sau này thay bằng lớp khóa mạnh hơn (phương án C) mà không đổi phần còn lại (spec `docs/specs/T-079.md`) | T-021, T-013, WP-E |
| T-080 | NT3,NT4,NT6 | 5 | UI | **(ĐỀ XUẤT, chờ SV-UI xác nhận)** Cửa sổ khóa toàn màn hình trong tray (dùng lại hộp thoại xin giờ T-049 và cửa sổ lý do T-035; số khẩn cấp và 111; mọi chuỗi qua `t()`) | T-079, T-049 |
| T-081 | F2.6 | 6 | Client | Chống lách luật: DoT 853, DNS cứng, chính sách DoH/proxy của trình duyệt, nhóm VPN/proxy, phát hiện card mạng ảo, bảng giới hạn đã biết (spec `docs/specs/T-081.md`) | T-031, T-052 |
| T-083 | F2.6 | 7 | Client | `apply()` của tường lửa an toàn khi lỗi giữa chừng: dựng thế hệ luật mới (tắt), kiểm từng trường, bật rồi mới gỡ bộ cũ, khoá một người ghi | T-081 |
| T-084 | F4.1,F4.5,NT1,NT4 | 3–6 | Client+Server+UI | **(ĐÃ DUYỆT, quyết định ở spec §8; thay đổi hợp đồng: skill `ogk-protocol-change`, nhãn `contract`, cả hai bên duyệt; code nằm ở các task theo sau: T-094, T-095 và các task ở spec §3.8)** Nhiều hồ sơ trẻ trên một máy (mỗi trẻ một tài khoản Windows Standard, ánh xạ SID → trẻ chỉ nằm trên máy) và một trẻ dùng nhiều máy: `device.parent_id` + bảng `device_profile`, `child_id` trong lệnh đã ký, `POST /devices/{did}/profiles`, chính sách/ETag theo từng trẻ, hạn mức nằm ở hồ sơ từng trẻ (tính theo từng máy ở bản đầu), DNS theo hồ sơ của phiên console đang hoạt động, log đổi luật theo từng trẻ (spec `docs/specs/T-084.md`) | T-006, T-010, T-011, T-075 |
| T-085 | F5,NT4 | — | Server (+UI, +Client) | **(ĐỀ XUẤT, issue #78)** Phụ huynh tự đăng ký, xác minh email trước (đăng ký mở, `OGK_REGISTRATION` = `open`/`closed`, cần SMTP): nhập email → link dùng một lần, hạn 15 phút (bảng `signup_request`) → chọn tên hiển thị và mật khẩu; `GET /register`, `GET /complete-signup`, `POST /auth/register`, `POST /auth/register/confirm`, CSRF trước phiên, 10 yêu cầu/giờ/IP, quy tắc tên hiển thị dùng chung `validate_display_name` (nhãn `contract`); quên mật khẩu: link gửi email dùng một lần, hạn 5 phút, yêu cầu mới không xóa link còn hạn, mọi việc chạy nền (bảng `password_reset`); hạn mức mail theo luồng (đăng ký 50/ngày, tối đa 3/địa chỉ; đặt lại 100/ngày), ô bẫy ẩn và bẫy thời gian 2 giây; bản demo gửi mail qua Gmail SMTP (ngoại lệ duy nhất về bên thứ ba); đặt lại giữ nguyên TOTP và token thiết bị, xóa phiên và mã ghép nối chưa dùng. Không có tài khoản admin: bên vận hành dùng CLI `ogk_admin` chạy bằng `sudo -u ogk`; task này thêm lệnh `reset-limit --email` (xóa bộ đếm mail của một địa chỉ) (spec `docs/specs/T-085.md` §3.10); lệnh `disable-totp --email` và các test về TOTP chuyển sang T-099 (làm sau task này) | T-050, T-051 |
| T-090 | F3.3,NT5,NT2,F1.6 | 5 | Client | Emitter `TodayReport`: sổ thời gian theo chương trình trong ngày (`TodayUsage` trong `ScreenTime`, trường tùy chọn trong `state.json`, tối đa 100 khóa), báo cáo ≤ 50 mục khớp với ngân sách và đồng hồ, gửi sau `StatusUpdate` khi tray kết nối, khi có `QueryView("today")` và theo nhịp trạng thái khi có thay đổi; cập nhật `PRIVACY.md`. Phụ thuộc T-022 (UI) để có dữ liệu thật | T-015, T-054 |
| T-094 | F4.1,F4.5 | — | Server | Migration nhiều hồ sơ theo T-084 §3.1: `device.parent_id`, bảng `device_profile`, `command.child_id`; sửa repository, `Actor`, `/enroll` ghi liên kết đầu tiên; bảng `device_removal` và lệnh `deprovision` có chữ ký (ký lại mỗi lần gửi, kết quả `done`); gỡ liên kết cuối cùng hoặc xóa trẻ cuối cùng của máy thì máy thành **idle**, chỉ thu hồi khi mọi `deprovision` đã xong hoặc sau 30 ngày idle (D10.2, T-084 §3.10); route phụ huynh `DELETE /devices/{did}/profiles/{cid}` (chuyển từ T-050, spec T-050 D9). Không gồm `POST /devices/{did}/profiles` (issue riêng, sau T-094, giới hạn 3 hồ sơ, D9) | T-006, T-011, T-084, T-050 |
| T-095 | F4.1,F3.2 | — | UI+Server | Màn hình dashboard "Hồ sơ trẻ": danh sách và tạo trẻ, cấp mã ghép đôi, xem và gỡ các máy của từng trẻ (view model + màn hình, dùng các route `POST /children`, `POST /enroll-codes` của T-050 và `DELETE /devices/{did}/profiles/{cid}` của T-094) | T-050, T-094 |
| T-096 | F5,F6 | — | UI | **(ĐỀ XUẤT, chờ SV-UI xác nhận)** Trang đăng ký phụ huynh (bước 1 nhập email, bước 2 `/complete-signup` chọn tên và mật khẩu), quên mật khẩu và đặt mật khẩu mới; ô bẫy ẩn `homepage` trên hai form gửi mail; một script đọc token trong `#` dùng chung cho hai trang mở từ link; ẩn liên kết "Tạo tài khoản" khi đăng ký đóng (`LoginVM.registration_open`); HTMX hiện lỗi 400/403/422/429; chuỗi VI/EN (spec `docs/specs/T-085.md` §10) | T-025, T-085 |
| T-097 | F5,NT4 | — | Client (+UI) | **(ĐỀ XUẤT, chờ SV-Client xác nhận)** Agent không bao giờ bỏ chính sách đã ký chỉ vì `set_by.display` không hợp lệ: kiểm chữ ký trước, tên sai (kể cả rỗng) thành dấu hiệu dự phòng hiển thị `t("rule.set_by.fallback")`, kể cả mục lịch sử cũ, không ghi chuỗi lạ vào log hay `rule_diff`; `lock_now` hiện người ra lệnh đã ký thay cho tác giả chính sách (đụng T-078, T-045, T-080; đổi `ipc.py` thì nhãn `contract`) (spec `docs/specs/T-085.md` §9 mục 1–2) | T-085 |
| T-099 | F5 | — | Server (+UI) | TOTP và mã khôi phục cho phụ huynh (tách khỏi T-050 ngày 2026-12-17, làm sau T-085): bật/tắt TOTP (RFC 6238, không nhận lại mã của một bước đã dùng), 10 mã khôi phục dùng một lần (chỉ lưu SHA-256, tạo bộ mới thì bộ cũ hết hiệu lực); đăng nhập hai bước (hàng phiên `mfa_pending`, cookie riêng hạn 5 phút); bộ đếm lỗi TOTP và thời gian khóa **tách riêng** khỏi `failed_logins`/`locked_until` (đặt lại mật khẩu và `unlock-parent` không đụng tới); compare-and-set `pw_hash` khi tạo hàng `mfa_pending`, bước nhập mã nâng hàng pending thành phiên trong một transaction, chỉ khi hàng còn tồn tại (spec T-085 §3.14); lệnh CLI `disable-totp --email` (chuyển từ T-085, dùng mail `mail.totp_disabled` của T-085); các test TOTP của spec T-085 §2.2 và §2.3 | T-050, T-085 |
| T-103 | F3.1,F3.2,NT2,NT5 | 5 | Client | Agent gửi sự kiện sử dụng (spec `docs/specs/T-103.md`, đã duyệt 2026-12-20): Giai đoạn 1 `app_stop` (giây tiền cảnh theo chương trình, khung giờ kết thúc ở giờ UTC tròn hoặc nửa đêm giờ địa phương, ngữ cảnh trẻ/chính sách cố định lúc đếm, chỉ đếm khi đồng hồ đã gặp máy chủ), Giai đoạn 2 `domain_query` (phút có truy vấn × 60 theo eTLD+1, bảng public-suffix đóng gói sẵn); đổi khóa nén outbox theo `ts`; `PRIVACY.md` + `CONSENT_VERSION` | T-090, T-014 (T-040/T-041 cho thử nghiệm đầu-cuối) |
