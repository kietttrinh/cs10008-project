# OGK — Ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em

> *"Công cụ đồng hành, không phải phần mềm theo dõi lén."* · Đồ án môn **Mạng máy tính** · Nhóm 3 người · 7 tuần

## Bắt đầu nhanh (mỗi thành viên)

```bash
gh repo clone <owner>/ogk && cd ogk
python tools/dev.py doctor     # kiểm tra git, uv, gh, Python 3.12
python tools/dev.py setup      # cài môi trường + git hooks
python tools/dev.py check      # phải ra "RESULT: OK"
claude                         # mở Claude Code → /sync → /feature <số issue>
```

Người tạo repo chạy một lần: `bash tools/github/setup_repo.sh <owner> ogk <client_user> <server_user> <ui_user>` ([docs/09 §3](docs/09_TEAM_WORKFLOW.md)).

## Phân công

| Vai | Làm gì | Thư mục chính |
|-----|-------|--------------|
| **SV-Client** | Agent service trên máy trẻ: đếm giờ, chặn app, lọc DNS, đồng bộ server, bộ cài | `packages/ogk_core/ogk_core/domain/` · `apps/agent/ogk_agent/` · `apps/agent/installer/` |
| **SV-Server** | Backend: API, CSDL, bảo mật, lệnh khẩn, báo cáo, hạ tầng, CI | `apps/server/` · `ogk_core/protocol/` · `ogk_core/crypto/` · `tools/` · `.github/` |
| **SV-UI** | Tray cho trẻ, dashboard cho phụ huynh, song ngữ VI/EN, QA, demo | `apps/agent/tray/` · `apps/server/ogk_server/web/{templates,static,fixtures}/` · `ogk_core/i18n/`, `locales/` |

Chi tiết từng thư mục, công việc, kế hoạch 7 tuần: **[`docs/10_ASSIGNMENTS.md`](docs/10_ASSIGNMENTS.md)** · Danh sách việc: [`tasks/BACKLOG.md`](tasks/BACKLOG.md)

## Cấu trúc thư mục

```
ogk/
├── packages/ogk_core/ogk_core/     LÕI DÙNG CHUNG (Python thuần)
│   ├── domain/                     [Client] policy, lịch 7×48, đếm giờ, giờ tin cậy, khớp miền, sự kiện
│   ├── protocol/                   [Server] messages, JCS · [Client+UI] ipc.py (hợp đồng A)
│   ├── crypto/                     [Server] Ed25519, AES-GCM
│   ├── i18n/  locales/             [UI] dịch VI/EN
│   └── tests/
├── apps/agent/
│   ├── ogk_agent/                  [Client] Windows service (SYSTEM)
│   │   ├── service/  modules/  platform/{windows,fake}/  ipc/  store/
│   ├── tray/                       [UI] ứng dụng khay (PySide6)
│   ├── installer/                  [Client] bộ cài Inno Setup
│   └── tests/{service,tray}/
├── apps/server/
│   ├── ogk_server/
│   │   ├── api/ application/ auth/ infra/ workers/ main.py   [Server]
│   │   └── web/
│   │       ├── routes.py viewmodels.py                       [Server+UI] hợp đồng B
│   │       └── templates/ static/ fixtures/                  [UI]
│   ├── migrations/                 [Server] Alembic
│   └── tests/{api,web}/
├── data/                           [UI] categories.csv, test_domains.csv · [Client] doh_endpoints.csv · [Chung] nt6_allowlist.json
├── tools/                          [Server] dev.py, guards/, github/
├── reference/                      Code mẫu ban đầu (chỉ đọc)
├── docs/                           Tài liệu báo cáo (01–10, adr/, specs/)
├── tasks/BACKLOG.md
├── CLAUDE.md, .claude/             Cấu hình Claude Code (lệnh, subagent, skill, hook)
├── PRIVACY.md
└── .github/                        CI, mẫu issue/PR, CODEOWNERS
```

Mỗi thư mục chính có `README.md` ghi owner và task. Mọi file khung có docstring `Owner: … · Task: …`.

## Trạng thái hiện tại

Đã có code chạy được và test (30 test, ruff + mypy strict + import-linter xanh):

| Phần | File | Owner |
|------|------|-------|
| Lịch 7×48, giờ tin cậy, bộ đếm giờ | `ogk_core/domain/{schedule,clock,screen_time}.py` | Client |
| Khớp tên miền, sự kiện 7 trường | `ogk_core/domain/{domain_matcher,events}.py` | Client |
| DnsGuard (UDP+TCP, SafeSearch, chặn DoH, cache, dự phòng upstream) | `apps/agent/ogk_agent/modules/dns_guard/pipeline.py` | Client |
| EventBus, FakeClock | `ogk_agent/service/event_bus.py`, `platform/fake/clock.py` | Client |
| JCS, ký/kiểm Ed25519, message agent ↔ server (bản đầu) | `ogk_core/protocol/`, `ogk_core/crypto/` | Server |
| Server khung (`/healthz`, route demo) | `apps/server/ogk_server/main.py`, `web/routes.py` | Server |
| Hợp đồng A (tray ↔ service) + khung tin 4 byte | `ogk_core/protocol/ipc.py` | Client + UI |
| Hợp đồng B (view model dashboard) + fixture | `web/viewmodels.py`, `web/fixtures/child_today.json` | Server + UI |
| i18n VI/EN, kịch bản tray giả | `ogk_core/i18n/`, `locales/`, `tray/fake_bridge.py` | UI |

Còn lại là các file khung `TODO(T-xxx)` theo `tasks/BACKLOG.md`.

## Tài liệu

| # | Tài liệu | Nội dung |
|---|----------|---------|
| 1 | [`docs/01_PDD.md`](docs/01_PDD.md) | Product Design Document: mục tiêu, persona, yêu cầu F1–F6, tiêu chí nghiệm thu |
| 2 | [`docs/02_ARCHITECTURE.md`](docs/02_ARCHITECTURE.md) | Kiến trúc Hexagonal, OOP, mô hình dữ liệu, API, giao thức |
| 3 | [`docs/03_NETWORK_ANALYSIS.md`](docs/03_NETWORK_ANALYSIS.md) | **Trọng tâm môn học**: phân tích theo tầng OSI/TCP-IP, đóng gói byte, DNS, TCP, TLS, NAT… |
| 4 | [`docs/04_SECURITY_CIA.md`](docs/04_SECURITY_CIA.md) | STRIDE, CIA, checklist bảo mật |
| 5 | [`docs/05_IMPLEMENTATION.md`](docs/05_IMPLEMENTATION.md) | Hướng dẫn triển khai từng module |
| 6 | [`docs/06_TEST_PLAN.md`](docs/06_TEST_PLAN.md) | Kế hoạch test, kịch bản demo D1–D5 |
| 7 | [`docs/07_KNOWLEDGE_MAP.md`](docs/07_KNOWLEDGE_MAP.md) | Kiến thức cần có, câu hỏi vấn đáp |
| 8 | [`docs/08_I18N.md`](docs/08_I18N.md) | Song ngữ VI/EN |
| 9 | [`docs/09_TEAM_WORKFLOW.md`](docs/09_TEAM_WORKFLOW.md) | GitHub flow, làm việc 3 máy |
| 10 | [`docs/10_ASSIGNMENTS.md`](docs/10_ASSIGNMENTS.md) | **Phân công Client / Server / UI** |
| — | [`docs/guides/SERVER_DEPLOY.md`](docs/guides/SERVER_DEPLOY.md) | Chạy server trên máy mình, và triển khai lên VPS từng lệnh (tiếng Anh) |
| — | [`docs/guides/RELEASE_INSTALLER.md`](docs/guides/RELEASE_INSTALLER.md) | Đóng gói `OGK-Setup.exe`, phát hành `OGK.zip`, cài lên máy của trẻ (tiếng Anh) |
| — | [`GUIDE.md`](GUIDE.md) | Cách dùng Claude Code trong dự án |
| — | [`PRIVACY.md`](PRIVACY.md) | Dữ liệu thu thập, mục đích, thời hạn, ai xem (bắt buộc nộp) |

## Phạm vi sử dụng hợp pháp

Chỉ cài trên thiết bị mà phụ huynh/người giám hộ hợp pháp sở hữu, **với sự biết của trẻ** (biểu tượng khay luôn hiển thị). Không có chế độ ẩn, không đọc nội dung, không gửi dữ liệu cho bên thứ ba.
