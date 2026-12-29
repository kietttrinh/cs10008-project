# 01 — Product Design Document (PDD)

**Sản phẩm:** OGK (Oversight-Guided Kids) — ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em
**Phiên bản tài liệu:** 1.0 · **Trạng thái:** Approved for build · **Nhóm:** 3 sinh viên · **Thời lượng:** 7 tuần
**Nền tảng:** Agent Windows 10/11 x64 · Server Linux/Windows (LAN hoặc VPS lab) · Dashboard web (mobile-first)

> PDD trả lời câu hỏi **"xây cái gì và vì sao"**. Câu hỏi **"xây như thế nào"** nằm ở [`02_ARCHITECTURE.md`](02_ARCHITECTURE.md). Mọi thay đổi phạm vi phải cập nhật tài liệu này trước khi code (agent coding được cấu hình để kiểm tra điều đó).

---

## 1. Bối cảnh và vấn đề

Phụ huynh cần một công cụ giúp con dùng máy tính có giới hạn (thời gian, nội dung phù hợp lứa tuổi), nhưng các phần mềm "parental control" phổ biến thường:

- **Theo dõi lén** (ẩn tiến trình, chụp màn hình, keylogger) → vi phạm quyền riêng tư của trẻ, trái Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 (thu thập dữ liệu phải được đồng ý trước, Điều 11; người đại diện theo pháp luật thay mặt trẻ, Điều 24; dữ liệu theo dõi hành vi trên mạng là dữ liệu nhạy cảm, Điều 4 Nghị định 356/2025/NĐ-CP).
- **Gửi dữ liệu lên cloud bên thứ ba** → mất kiểm soát dữ liệu.
- **Chặn "im lặng"** (giả lỗi mạng) → trẻ không hiểu, tìm cách lách, mất lòng tin.

**OGK** giải quyết bằng cách: kiểm soát ở mức **siêu dữ liệu tối thiểu**, **minh bạch hai chiều**, trẻ **có tiếng nói**, dữ liệu nằm trên **máy chủ do gia đình/nhà trường tự vận hành**.

## 2. Mục tiêu (Goals) và Phi mục tiêu (Non-goals)

### 2.1 Mục tiêu đo được

| ID | Mục tiêu | Chỉ số | Ngưỡng nghiệm thu |
|----|----------|--------|-------------------|
| G1 | Giới hạn thời gian chính xác | Sai số đồng hồ sử dụng | ≤ ±30 s / giờ |
| G2 | Phản hồi cấu hình nhanh | Thay đổi chính sách → hiệu lực trên máy trẻ | ≤ 60 s (p99) |
| G3 | Lệnh khẩn gần tức thời | Khóa ngay / cộng giờ → hiệu lực | ≤ 5 s (p99), thực tế LAN < 500 ms |
| G4 | Lọc web hiệu quả | Tỷ lệ chặn 30 miền cần chặn của bộ 60 miền / dương tính giả bộ 20 miền giáo dục | ≥ 95% / 0 |
| G5 | Nhẹ | CPU trung bình agent khi rảnh / RAM service | < 1% / < 60 MB |
| G6 | Tiết kiệm mạng | Lưu lượng nền agent ↔ server | < 3 MB/ngày |
| G7 | Bảo mật | Không có lỗ hổng mức High trong review (IDOR, CSRF, MITM, giả mạo policy) | 0 |
| G8 | Minh bạch | Mọi lần chặn đều có thông báo lý do + người đặt luật | 100% |

### 2.2 Phi mục tiêu (không làm — và nói rõ trong vấn đáp)

- Không đọc nội dung tin nhắn, email, tài liệu; không chụp màn hình; không ghi phím; không lưu URL đầy đủ hay tiêu đề cửa sổ.
- Không ẩn tiến trình/dịch vụ, không rootkit, không chống gỡ kiểu mã độc.
- Không gửi dữ liệu tới bên thứ ba (không analytics, không crash reporter cloud). Ngoại lệ duy nhất (cả nhóm quyết định 2026-12-13): thư đăng ký và thư đặt lại mật khẩu của phụ huynh trong bản demo được gửi qua Gmail SMTP; lý do và dữ liệu ghi trong `PRIVACY.md`. Dữ liệu của trẻ không bao giờ nằm trong các thư này.
- Không hỗ trợ macOS/Android/iOS trong phạm vi đồ án.
- Không giải mã HTTPS (không MITM proxy) — lọc ở tầng DNS là đủ cho mục tiêu và tôn trọng quyền riêng tư.
- Không thử nghiệm trên trẻ thật hay máy người khác khi chưa có đồng ý; không dùng tên miền người lớn thật trong dữ liệu kiểm thử.

## 3. Người dùng (Personas)

| Persona | Mô tả | Nhu cầu chính | Thiết bị |
|---------|-------|---------------|----------|
| **Phụ huynh – chị Lan, 38 tuổi** | Bận rộn, không rành kỹ thuật | Cài đặt 5 phút, xem báo cáo trên điện thoại, duyệt "xin thêm giờ" bằng 1 chạm | Điện thoại Android, trình duyệt Chrome |
| **Trẻ – bé An, 9 tuổi** | Học lớp 4, dùng máy học online và chơi game | Biết còn bao nhiêu phút, hiểu vì sao bị chặn, xin thêm giờ khi đang làm bài | Laptop Windows 11, tài khoản Standard |
| **Trẻ – bé Minh, 13 tuổi** | Rành máy, thử lách luật | Muốn được tôn trọng, có quyền khiếu nại "chặn nhầm" | PC Windows 10 |
| **Admin – thầy Hùng** | Quản trị server phòng lab/trường | Cài server, sao lưu, xem audit, thu hồi thiết bị (qua CLI trên server, không có tài khoản trên dashboard) | Linux VPS |

## 4. Nguyên tắc thiết kế bắt buộc (NT1–NT6) → Biểu hiện trong sản phẩm

| NT | Nguyên tắc | Biểu hiện cụ thể (UX + kỹ thuật) | Kiểm chứng |
|----|-----------|----------------------------------|-----------|
| NT1 | Trẻ biết mình đang được hỗ trợ | Icon khay luôn hiện; toast "OGK đang bật — bố mẹ đã đặt 90 phút/ngày" khi đăng nhập; **nếu tray không thể hiện, service ngừng cưỡng chế** và báo phụ huynh | Kill tray → service khởi động lại tray; thất bại 3 lần → chế độ `SUSPENDED_NO_UI` |
| NT2 | Tối thiểu dữ liệu | Lược đồ sự kiện cố định 7 trường; `subject` là tên ứng dụng hoặc **eTLD+1** (vd `youtube.com`, không phải `m.youtube.com/watch?v=...`) | Unit test chặn mọi trường thừa (Pydantic `extra="forbid"`) |
| NT3 | Trẻ có tiếng nói | Nút "Xin thêm giờ" và "Con nghĩ trang này bị chặn nhầm"; mọi yêu cầu có trạng thái và phản hồi | Yêu cầu → dashboard ≤ 5 s; phản hồi → tray ≤ 5 s |
| NT4 | Mọi hành động giải thích được | Cửa sổ chặn: *"Ứng dụng Game.exe bị tạm dừng vì nhóm **Trò chơi** đã dùng hết 45 phút hôm nay. Luật do **Mẹ** đặt ngày 12/10."* | 100% sự kiện `blocked_*` có thông báo |
| NT5 | Minh bạch hai chiều | Màn hình "Hôm nay con đã dùng gì" + tab "Bố mẹ đã thay đổi gì" (đọc audit log) | Vai trò `child-view` xem được audit của chính mình |
| NT6 | An toàn tuyệt đối ưu tiên | Danh sách miễn chặn vĩnh viễn **hard-coded + ký**: cổng trường, 111, dịch vụ khẩn cấp. Khi máy bị khóa, tray hiện màn hình khóa toàn màn hình với lý do, người đặt luật, nút "Xin thêm giờ" và các số khẩn cấp. Quản trị viên có thể chọn màn hình khóa của Windows để thay thế (`lock_mode = "windows"`), khi đó các thông tin này không hiển thị. Ở mọi chế độ, Ctrl+Alt+Del và các tính năng khẩn cấp luôn dùng được. | Test: policy cố chặn `111.gov.vn`-style mục miễn trừ → bị bỏ qua |

## 5. Phạm vi chức năng

Ký hiệu mức: **[M]** Bắt buộc · **[S]** Nên có · **[C]** Có thì tốt. Mỗi yêu cầu có ID để truy vết sang code, test và backlog.

### F1 — Quản lý thời gian sử dụng

| ID | Mức | User story | Tiêu chí nghiệm thu (Given/When/Then) |
|----|-----|-----------|----------------------------------------|
| F1.1 | M | Là phụ huynh, tôi đặt hạn mức theo ngày riêng cho ngày thường và cuối tuần | Given quota 3 phút; When trẻ dùng liên tục; Then máy khóa ở phút 3 ± 5 s (sau ân hạn 60 s) |
| F1.2 | M | Là phụ huynh, tôi đặt lịch tuần cho phép/khóa độ phân giải 30 phút (ma trận 7×48) | Given ô hiện tại = khóa; Then máy khóa trong ≤ 5 s kể từ đầu ô |
| F1.3 | M | Hệ thống chỉ đếm thời gian dùng thực | Không tính khi màn hình khóa, phiên ngắt, hoặc không thao tác > 5 phút; sai số ≤ ±30 s/giờ so với đồng hồ bấm tay |
| F1.4 | M | Là trẻ, em được cảnh báo trước 10, 5, 1 phút và có 60 s ân hạn để lưu bài | Quan sát toast ở 3 mốc; thẻ đếm ngược 60 s luôn nổi trên cùng (thu gọn/kéo thả được để không che hộp thoại lưu bài) có nút "Con lưu bài xong rồi" |
| F1.5 | M | Hệ thống chống chỉnh đồng hồ | Lùi đồng hồ 3 giờ: quota không tăng; ghi sự kiện (ghi qua `type=locked`/audit `clock_tamper` ở heartbeat status) |
| F1.6 | S | Ngân sách theo nhóm ứng dụng (học tập không giới hạn, trò chơi 45 phút) | Hai bộ đếm độc lập; dùng game không trừ quota học tập |
| F1.7 | C | Thưởng giờ khi hoàn thành nhiệm vụ | Phụ huynh tạo nhiệm vụ → đánh dấu hoàn thành → +N phút |

### F2 — Lọc và kiểm soát ứng dụng/website theo độ tuổi

| ID | Mức | User story | Tiêu chí nghiệm thu |
|----|-----|-----------|---------------------|
| F2.1 | M | Danh sách cho phép/chặn ứng dụng theo tên tiến trình **và SHA-256** tệp thực thi | Đổi tên `notepad.exe` → `game.exe` vẫn nhận diện đúng là Notepad |
| F2.2 | M | Khi chặn: kết thúc tiến trình và hiện cửa sổ giải thích | Quan sát trong demo; sự kiện `blocked_app` |
| F2.3 | M | Lọc web bằng DNS proxy cục bộ 127.0.0.1:53 (và `[::1]:53`), chặn theo miền và mọi miền con | ≥ 95% trong 30 miền cần chặn của bộ 60 miền (10 mô phỏng + 8 mạng xã hội + 7 trò chơi + 5 DoH, dưới chính sách demo đã ký; chặt: ≥ 29/30); 0/20 miền giáo dục bị chặn |
| F2.4 | M | Phân loại 6 nhóm: giáo dục, giải trí, mạng xã hội, trò chơi, không phù hợp lứa tuổi, chưa phân loại; preset 6–11 tuổi | Bảng ≥ 200 mục nộp kèm (`data/categories.csv`) |
| F2.5 | M | Cưỡng chế SafeSearch bằng DNS (CNAME tới `forcesafesearch.google.com`, `strict.bing.com`, `restrict.youtube.com`, `safe.duckduckgo.com`) | `nslookup www.google.com 127.0.0.1` trả CNAME forcesafesearch; trình duyệt hiện "SafeSearch bật" |
| F2.6 | S | Phát hiện và vô hiệu DNS-over-HTTPS (DoH) / DNS-over-TLS (DoT) | 5 endpoint DoH trong bộ test bị chặn; canary `use-application-dns.net` → NXDOMAIN; policy trình duyệt tắt DoH |
| F2.7 | S | Trẻ báo "chặn nhầm" từ thông báo chặn | Yêu cầu chứa `subject` (miền), không chứa URL |

### F3 — Ghi nhận và báo cáo hoạt động (minh bạch)

| ID | Mức | Yêu cầu | Nghiệm thu |
|----|-----|---------|-----------|
| F3.1 | M | Lược đồ sự kiện **chỉ gồm** `ts, device_id, child_id, type, subject, duration_sec, policy_id`; `type ∈ {app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted}` | Schema validation `extra=forbid`; test gửi trường lạ → 422 |
| F3.2 | M | Dashboard phụ huynh: biểu đồ ngày/tuần, top 10 app, top 10 miền, số lần chặn, danh sách yêu cầu | Render < 1 s với 90 ngày dữ liệu (đã tổng hợp sẵn) |
| F3.3 | M | Màn hình trẻ "Hôm nay con đã dùng gì" — cùng dữ liệu, ngôn ngữ đơn giản, hình minh họa | Review UX với checklist ngôn ngữ trẻ em |
| F3.4 | M | Lưu 90 ngày, job tự xóa; nút "Xóa toàn bộ dữ liệu của con tôi" xóa server + bộ đệm agent | Sau xóa: truy vấn DB = 0 dòng; agent nhận lệnh `purge` và xóa outbox |
| F3.5 | M | `PRIVACY.md` dạng bảng | Mỗi trường có mục đích; trường không giải thích được → loại |

> **Ghi chú `domain_query`:** để tiết kiệm (NT2 + tài nguyên), agent **không** gửi mỗi truy vấn DNS. Agent gộp theo `(subject, giờ)` và gửi 1 sự kiện `domain_query` với `duration_sec` = số giây có hoạt động ước lượng trong giờ đó. Xem [`03_NETWORK_ANALYSIS.md §5.6`](03_NETWORK_ANALYSIS.md).

### F4 — Agent, dashboard và cấu hình từ xa

| ID | Mức | Yêu cầu | Nghiệm thu |
|----|-----|---------|-----------|
| F4.1 | M | Mô hình 1 phụ huynh : n trẻ : m thiết bị; một máy có thể do nhiều trẻ dùng chung (mỗi trẻ một tài khoản Windows) và một trẻ có thể dùng nhiều máy (T-084) | ERD + test: 2 trẻ × 2 máy, một máy gắn với 2 trẻ, một trẻ gắn với 2 máy |
| F4.2 | M | Thay đổi chính sách hiệu lực ≤ 60 s; lệnh khẩn ≤ 5 s | Đo bằng script `tools/latency_probe.py` |
| F4.3 | M | Chính sách có `version` tăng dần và chữ ký toàn vẹn; agent từ chối policy bị sửa hoặc cũ hơn | Sửa 1 byte → agent từ chối, giữ policy cũ, báo lỗi ở heartbeat |
| F4.4 | M | Audit log mọi thay đổi: ai, lúc nào, IP nào, giá trị cũ/mới; trẻ xem được | Audit append-only, có chuỗi băm (hash chain) |
| F4.5 | M | Ghép đôi bằng mã 8 ký tự, hạn 10 phút (ghi nhận đồng ý của cha mẹ — Luật 91/2025/QH15, NĐ 356/2025/NĐ-CP); cùng loại mã này cũng dùng để thêm một hồ sơ trẻ khác vào máy đã ghép đôi (T-084) | Mã dùng 1 lần; hết hạn → 410 Gone |
| F4.6 | M | Heartbeat 60 s; lệnh khẩn qua WebSocket; chế độ ngoại tuyến + đồng bộ lô idempotent | Rút dây mạng 10 phút → cắm lại → không trùng, không mất sự kiện |
| F4.7 | M | Chính sách hết hạn sau N ngày mất kết nối: nhóm chọn **Degraded-safe** (xem §7) | Giả lập 8 ngày offline → chuyển chế độ đúng thiết kế |

### F6 — Đa ngôn ngữ Tiếng Việt / English

| ID | Mức | Yêu cầu | Nghiệm thu |
|----|-----|---------|-----------|
| F6.1 | M | Tray, cửa sổ chặn/cảnh báo, màn hình trẻ, dashboard có tiếng Việt và tiếng Anh | 100% chuỗi từ catalog; `check_i18n.py` xanh |
| F6.2 | M | Đổi ngôn ngữ lúc đang chạy, không khởi động lại, không mất trạng thái | Cửa sổ đang mở đổi ≤ 1 s; dashboard giữ URL/bộ lọc |
| F6.3 | M | Trẻ và phụ huynh chọn ngôn ngữ độc lập | Phụ huynh EN + trẻ VI cùng lúc |
| F6.4 | M | Lý do chặn hiển thị theo ngôn ngữ người xem (server chỉ gửi mã + tham số) | Đổi tray sang EN → lý do chặn tiếp theo bằng EN |
| F6.5 | M | Số nhiều, ngày giờ, số đúng quy tắc từng ngôn ngữ (CLDR) | "1 minute"/"5 minutes", "1,234.5" / "1.234,5" |
| F6.6 | M | Thiếu bản dịch → fallback tiếng Việt, không lỗi | Test fallback |
| F6.7 | S | Tự đoán ngôn ngữ lần đầu (Windows UI language / `Accept-Language`) | Windows EN → tray EN |
| F6.8 | C | Thêm ngôn ngữ thứ ba chỉ bằng 1 file catalog | — |

Thiết kế chi tiết: [`08_I18N.md`](08_I18N.md).

### F5 — Bảo mật và quyền riêng tư

Chi tiết ở [`04_SECURITY_CIA.md`](04_SECURITY_CIA.md). Tóm tắt yêu cầu tối thiểu:

| Hạng mục | Yêu cầu |
|----------|---------|
| Xác thực phụ huynh | Phụ huynh tự đăng ký bằng email + mật khẩu, sau khi xác minh email bằng link gửi qua email (15 phút, dùng một lần; đăng ký mở, tổ chức vận hành server có thể đóng; cần SMTP; T-085); quên mật khẩu thì đặt lại qua link gửi email (5 phút, dùng một lần; T-085); Argon2id; mật khẩu ≥ 10 ký tự; khóa 15 phút sau 5 lần sai; rate-limit theo IP; TOTP (điểm cộng) |
| Phiên | Cookie `HttpOnly; Secure; SameSite=Lax`; hạn 12 h; logout hủy phiên server-side; CSRF cho mọi request ghi |
| Kênh truyền | TLS 1.2+ (khuyến nghị 1.3); agent **ghim SPKI** của server, sai → từ chối |
| Định danh thiết bị | Access token 15 phút + refresh token xoay vòng; gắn `device_id`; danh sách thu hồi |
| Lưu trữ | AES-GCM cho trường nhạy cảm; khóa từ biến môi trường (server) / DPAPI (agent); băm bí mật thiết bị |
| Phân quyền | `parent`, `child-view`; kiểm tra sở hữu **ở tầng truy vấn** (chống IDOR). Không có tài khoản admin: bên vận hành dùng CLI trên server, chạy bằng user hệ thống `ogk` qua `sudo`, và ứng dụng không trả dữ liệu của trẻ cho bên vận hành (T-085) |
| Đặc quyền cục bộ | Trẻ dùng tài khoản Standard; `C:\ProgramData\OGK` ACL chỉ SYSTEM + Administrators ghi |
| Chống lạm dụng | Không chế độ ẩn; không có icon → agent tự dừng cưỡng chế |

## 6. Luồng người dùng chính (User journeys)

### 6.1 Cài đặt và ghép đôi (≤ 5 phút)

```mermaid
sequenceDiagram
    autonumber
    actor P as Phụ huynh
    participant D as Dashboard
    participant S as Server
    participant A as Agent (máy trẻ)
    actor C as Trẻ
    P->>D: Lần đầu: nhập email, mở link trong thư (15 phút), chọn tên con sẽ thấy và mật khẩu — T-085
    P->>D: Đăng nhập, "Thêm thiết bị cho An"
    D->>S: POST /api/v1/enroll-codes {child_id}
    S-->>D: code = "K7QM-2XPA" (hạn 10 phút, 1 lần)
    P->>A: Chạy bộ cài (quyền Admin), nhập mã
    A->>S: POST /api/v1/enroll {code, fingerprint, agent_pubkey}
    S-->>A: {device_id, child_id, access_token, refresh_token, server_pubkey, kid, server_time}
    A->>S: GET /api/v1/policy
    S-->>A: policy (đã ký)
    A->>C: Toast: "OGK đã bật. Bố mẹ đã đặt 90 phút/ngày. Bấm để xem luật."
    S->>S: audit: "consent_recorded" (ai, IP, lúc nào)
```

### 6.2 Một ngày bình thường của trẻ

1. Đăng nhập Windows → tray hiện "Còn 90 phút hôm nay".
2. Mở trình duyệt học bài → DNS cho `olm.vn` được cho phép (nhóm giáo dục, không trừ ngân sách trò chơi).
3. Mở game → AppGuard nhận diện SHA-256 thuộc nhóm "Trò chơi" → bộ đếm nhóm chạy.
4. Còn 10/5/1 phút → toast. Hết giờ → đếm ngược 60 s → khóa: tray hiện màn hình khóa toàn màn hình với lý do, người đặt luật, nút "Xin thêm giờ" và các số khẩn cấp. Quản trị viên có thể chọn màn hình khóa của Windows để thay thế (`lock_mode = "windows"`), khi đó các thông tin này không hiển thị. Ở mọi chế độ, Ctrl+Alt+Del và các tính năng khẩn cấp luôn dùng được.
5. Bấm "Xin thêm giờ (15 phút) — lý do: làm nốt bài tập" → phụ huynh nhận thông báo → Duyệt → WebSocket → mở khóa < 5 s.

### 6.3 Trẻ báo chặn nhầm

Bị chặn `thuvien.example.edu.vn` → thông báo: *"Trang này thuộc nhóm **Chưa phân loại**, bố mẹ đặt chặn nhóm này."* → bấm "Con nghĩ trang này bị chặn nhầm" → phụ huynh duyệt → miền vào allowlist → policy version mới → agent áp dụng ≤ 60 s.

## 7. Quyết định sản phẩm: chính sách khi mất kết nối lâu (fail-open hay fail-closed?)

Nhóm chọn **"Degraded-safe" — fail-closed cho nội dung, fail-soft cho thời gian**, với `N = 7 ngày` (trường `expires_at` trong policy đã ký):

| Thời gian offline | Lọc web/ứng dụng | Lịch tuần & quota | Lý do |
|-------------------|------------------|-------------------|-------|
| 0 – 7 ngày | Áp dụng policy cache đầy đủ | Áp dụng đầy đủ, đếm giờ, đệm sự kiện | Mất mạng ngắn là bình thường (đi du lịch, router hỏng) |
| > 7 ngày | **Giữ nguyên** (fail-closed) | Chuyển **mềm**: vẫn cảnh báo, không khóa cứng; lịch đêm (22h–6h) vẫn khóa | Lọc nội dung gần như không gây hại cho việc học; khóa cứng vĩnh viễn có thể ngăn trẻ làm bài khi server hỏng. Lịch đêm bảo vệ giấc ngủ. |
| Mọi lúc | NT6 allowlist luôn mở | — | An toàn ưu tiên tuyệt đối |

Lập luận khi vấn đáp: *Fail-open hoàn toàn* biến "rút dây mạng" thành cách lách luật dễ nhất. *Fail-closed hoàn toàn* biến sự cố server thành sự cố học tập của trẻ và vi phạm tinh thần "đồng hành". Phương án lai bảo toàn **Integrity** của luật nội dung và **Availability** của máy cho việc học. Trẻ được thông báo khi chuyển chế độ (NT4).

## 8. Yêu cầu phi chức năng (NFR)

| Nhóm | Yêu cầu | Cách đạt (tham chiếu) |
|------|---------|----------------------|
| Hiệu năng | Heartbeat ≤ 2 KB/lần; DNS proxy thêm ≤ 2 ms khi cache hit | Keep-alive + HTTP/2; cache TTL trong proxy ([03 §5](03_NETWORK_ANALYSIS.md)) |
| Ổn định | Service tự khởi động lại (SCM Recovery: restart sau 5 s, 3 lần); DNS proxy lỗi → watchdog nội bộ khởi động lại < 5 s (trong lúc đó fail-closed, không tự trả DNS về upstream gốc) | [05 §4](05_IMPLEMENTATION.md) |
| Tài nguyên | Service < 60 MB RAM, < 1% CPU rảnh; tray < 80 MB | Event-driven (WMI), không polling dày |
| Khả dụng server | 1 instance; SQLite WAL; backup hằng ngày | `sqlite3 .backup` qua cron |
| Bảo trì | Coverage ≥ 70% domain + application layer; ruff + mypy sạch | CI GitHub Actions |
| Khả năng mở rộng | Thêm loại luật mới không sửa engine (Open/Closed) | Strategy + Registry ([02 §4](02_ARCHITECTURE.md)) |
| UX | Dashboard dùng được ở màn hình 360 px; ngôn ngữ trẻ em lớp 3 đọc hiểu | Checklist UX [06 §7](06_TEST_PLAN.md) |
| Đa ngôn ngữ | Tiếng Việt + English cho mọi giao diện tương tác, đổi lúc chạy; catalog `ogk_core/locales/{vi,en}.json` | Nhóm yêu cầu F6 bên dưới, chi tiết [08_I18N.md](08_I18N.md) |

## 9. Danh mục cấm (bắt buộc — vi phạm là trượt)

1. Đọc nội dung tin nhắn, email, tài liệu.
2. Ẩn tiến trình, ẩn dịch vụ, rootkit, chống gỡ kiểu mã độc.
3. Gửi dữ liệu tới dịch vụ bên thứ ba. Ngoại lệ duy nhất: thư đăng ký và đặt lại mật khẩu trong bản demo qua Gmail SMTP (`PRIVACY.md`).
4. Thử nghiệm trên trẻ thật hoặc máy người khác khi chưa đồng ý.
5. Dùng tên miền nội dung người lớn thật trong bộ kiểm thử (dùng `*.example`, `*.test`, `*.invalid` theo RFC 2606/6761, hoặc miền nhóm tự đăng ký).

Agent coding được cấu hình trong [`CLAUDE.md`](../CLAUDE.md) để **từ chối** viết code thuộc danh mục này.

## 10. Rủi ro và giảm thiểu

| Rủi ro | Khả năng | Ảnh hưởng | Giảm thiểu |
|--------|----------|-----------|-----------|
| Trẻ đổi DNS / dùng DoH để lách lọc | Cao | Cao | Tài khoản Standard không đổi được DNS; firewall chặn 53/853 ra ngoài trừ service; policy trình duyệt tắt DoH; chặn endpoint DoH đã biết |
| Trẻ dùng VPN / proxy | Trung bình | Cao | Nhóm "VPN/Proxy" trong AppGuard; chặn miền nhà cung cấp VPN |
| Session 0 isolation khiến service không đọc được trạng thái người dùng | Chắc chắn | Cao | Tray báo idle qua named pipe; service nhận `SESSION_CHANGE` từ SCM |
| Lệch đồng hồ, ngủ máy (sleep/hibernate) | Cao | Trung bình | Đồng hồ đơn điệu + mốc giờ server; xử lý `PBT_APMRESUMEAUTOMATIC` |
| Server IP đổi (DHCP) | Trung bình | Trung bình | DHCP reservation hoặc tên miền nội bộ; ghim SPKI không phụ thuộc IP |
| Phạm vi quá rộng trong 7 tuần | Cao | Cao | Ưu tiên [M] tuần 1–5, [S] tuần 6, [C] chỉ khi dư |

## 11. Truy vết yêu cầu (Traceability)

Mỗi ID (F1.1 …) xuất hiện ở: `tasks/BACKLOG.md` (công việc), tên test (`test_f1_1_quota_locks_on_time`), commit message (`feat(F1.1): ...`), và bảng kết quả demo trong báo cáo. Agent coding dùng lệnh `/feature F1.1` để tự tạo spec → plan → test theo đúng ID.
