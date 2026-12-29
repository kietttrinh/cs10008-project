# 06 — Kế hoạch kiểm thử và kịch bản demo

## 1. Kim tự tháp kiểm thử

| Mức | Công cụ | Chạy ở | Phạm vi | Mục tiêu |
|-----|---------|--------|---------|----------|
| Đơn vị | pytest, hypothesis | CI Linux, < 30 s | `ogk_core` (lịch, đếm giờ, trie, ký/kiểm), use case server với repo giả | Coverage ≥ 80% domain |
| Hợp đồng (contract) | pytest + Pydantic schema dùng chung | CI | Agent và server cùng dùng `ogk_core.protocol` → không lệch định dạng | 100% message có test serialize/parse |
| Tích hợp | pytest-asyncio, TestClient, respx, dnspython | CI Linux | API + SQLite thật (file tạm); DnsGuard trên cổng cao với upstream giả | Mọi endpoint, mọi luồng 7.x |
| Tích hợp Windows | pytest trên `windows-latest` | CI Windows | Adapter pywin32 (pipe, DPAPI, registry) — phần không cần SYSTEM | Không lỗi import, pipe framing |
| Hệ thống (E2E) | Script PowerShell + Python, VM snapshot | Lab | Toàn bộ trên VM Windows + server | Nghiệm thu F1–F5 |
| Bảo mật | Script tấn công nội bộ, mitmproxy, `bandit` (ruff S) | Lab + CI | IDOR, CSRF, brute force, MITM, sửa policy | 0 lỗi High |
| Hiệu năng | `tools/latency_probe.py`, Performance Monitor, Wireshark | Lab | Độ trễ lệnh, CPU/RAM, băng thông | Đạt G2–G6 |

## 2. Ma trận nghiệm thu (đối chiếu đề bài)

| ID | Test | Cách làm | Kỳ vọng | Tự động? |
|----|------|---------|---------|----------|
| F1.1 | `test_f1_1_quota_3_minutes_locks_after_grace` + E2E | Đặt quota 3 phút, dùng liên tục, bấm giờ | Toast 1 phút; khóa ở 3:00 + 60 s ân hạn ± 5 s | Unit ✅ / E2E thủ công |
| F1.2 | `test_schedule_*` + E2E | Đặt ô hiện tại = khóa trên dashboard | Khóa ≤ 5 s | Unit + bán tự động |
| F1.3 | `test_f1_3_idle_not_counted` + đo 1 giờ | Dùng 30 phút, rời máy 10 phút, khóa màn hình 10 phút, dùng 10 phút | Đếm 40 phút ± 30 s | Unit ✅ / E2E |
| F1.4 | `test_f1_4_warnings` | — | 3 toast 10/5/1 + đếm ngược 60 s | Unit ✅ |
| F1.5 | `test_f1_5_clock_rollback…` + E2E | `Set-Date (Get-Date).AddHours(-3)` (bằng tài khoản Admin) | Quota không tăng; cờ `clock_tamper` trong heartbeat; audit | Unit ✅ / E2E |
| F1.6 | `test_budget_independent` | Dùng game 45 phút rồi mở app học | Game bị chặn, app học chạy | Unit |
| F2.1 | E2E | `copy C:\Windows\System32\notepad.exe C:\Users\An\game.exe`, chặn hash notepad | `game.exe` bị nhận diện là Notepad và xử lý theo luật Notepad | Bán tự động |
| F2.2 | E2E | Mở app bị chặn | Tiến trình bị kết thúc ≤ 1 s; cửa sổ lý do có nhóm + người đặt | Thủ công (quay video) |
| F2.3 | `apps/agent/devkit/dns_suite.py` | Chạy `data/test_domains.csv` (60 dòng) qua `127.0.0.1` với chính sách demo đã ký | ≥ 95% trong 30 miền cần chặn (10 mô phỏng + 8 MXH + 7 game + 5 DoH; chặt: ≥ 29/30) bị chặn; 0/20 giáo dục bị chặn | Tự động |
| F2.4 | `test_categories_csv` | Kiểm tra file | ≥ 200 dòng, 6 nhóm hợp lệ, không trùng | Tự động |
| F2.5 | `test_safesearch` + thủ công | `nslookup www.google.com 127.0.0.1`; mở Google tìm kiếm | CNAME `forcesafesearch.google.com`; trang hiện "SafeSearch đang bật" | Tự động + ảnh chụp |
| F2.6 | `tools/doh_check.py` | Firefox bật DoH; `curl --doh-url https://cloudflare-dns.com/dns-query` | Không lọt; canary NXDOMAIN | Bán tự động |
| F3.1 | `test_event_schema_forbids_extra` | Gửi trường `window_title` | 422 | Tự động ✅ |
| F3.2 | `test_report_top10` + Lighthouse mobile | Seed 90 ngày dữ liệu | Render < 1 s; đúng top 10 | Tự động |
| F3.4 | `test_purge_all_child_data` + E2E | Bấm "Xóa toàn bộ" | 0 dòng ở server; outbox agent rỗng sau ack | Tự động + E2E |
| F3.4 | `test_retention_90_days` | Chèn sự kiện 91 ngày trước, chạy worker | Bị xóa; 89 ngày còn | Tự động |
| F4.1 | `test_1_parent_n_children_m_devices` | 2 trẻ × 2 máy | Báo cáo tách đúng | Tự động |
| F4.1 | `test_f4_1_unbind_records_removal_and_pushes`, `test_f4_1_last_unbind_makes_device_idle_end_to_end`, `test_f4_1_unbind_heartbeat_ack_revokes_end_to_end`, `test_idle_device_expires` (T-094) | Gỡ một trong hai trẻ khỏi một máy; rồi gỡ trẻ cuối cùng; máy ack lệnh `deprovision` có chữ ký là `done`; một máy idle im lặng 30 ngày | Trẻ còn lại giữ nguyên; máy idle: map policy rỗng, lệnh `deprovision` của nó đứng đầu, không có policy, sự kiện bị từ chối; sau `done` thì yêu cầu kế tiếp nhận 401 và socket đóng 4403; 29 ngày 23 giờ thì giữ, 30 ngày thì thu hồi | Tự động ✅ |
| F4.2 | `tools/latency_probe.py` | Đổi policy 20 lần, gửi lock 20 lần, đo đến khi agent ack | p99 policy ≤ 60 s; p99 lệnh ≤ 5 s | Tự động |
| F4.3 | `test_policy_tamper_rejected`, `test_policy_rollback_rejected` | Sửa 1 byte / gửi version cũ | Từ chối, giữ policy cũ | Tự động |
| F4.4 | `test_audit_chain_detects_edit` | Sửa 1 dòng audit trong DB | `verify_chain()` báo vị trí | Tự động |
| F4.4 | `test_f4_4_audit_update_refused`, `…_delete_refused`, `…_replace_refused` | `UPDATE`, `DELETE`, `INSERT OR REPLACE` trên `audit_log` | Trigger từ chối, dòng không đổi (T-047) | Tự động |
| F4.4 | `test_f4_4_cli_verify_anchor` | Cắt đuôi sau khi đã ghi `seq:hash` | `ogk_admin verify-audit --anchor` thoát mã 1 (T-047) | Tự động |
| F4.4 | `test_f4_4_audit_page_not_owner_404`, `test_f4_4_audit_page_child_view_hides_ip` | Trẻ của gia đình khác; góc nhìn của trẻ | 404; trẻ không thấy IP (T-047) | Tự động |
| F4.5 | `test_enroll_code_expiry_and_single_use` | Dùng mã sau 10 phút / dùng 2 lần | 410 / 409 | Tự động |
| F4.6 | `test_offline_sync_no_duplicates` + E2E | Rút mạng 10 phút, dùng máy, cắm lại | Số sự kiện server = số sự kiện agent sinh; gửi lại không trùng | Tự động ✅ (idempotent) + E2E |
| F4.7 | `test_degraded_safe_after_7_days` | Giả lập 8 ngày | Lọc giữ; quota mềm; lịch đêm giữ | Tự động |
| NT3 | `test_nt3_end_to_end_more_time_approved`, `test_nt3_end_to_end_wrong_block_rejected`, `test_nt3_end_to_end_more_time_expired` + E2E | Trẻ bấm "xin thêm giờ" (15 phút, làm bài tập) trên tray; phụ huynh duyệt trên điện thoại; làm lại với từ chối, với không trả lời trong 30 phút, và với một báo "chặn nhầm" được duyệt | Yêu cầu hiện trên dashboard ≤ 5 s; tray nhận câu trả lời ≤ 5 s (+15 phút, hoặc "bị từ chối"/"hết hạn"); báo chặn nhầm được duyệt thì trang đó được cho phép từ chính sách kế tiếp (≤ 60 s) | Tự động ✅ (server, qua WebSocket thật) / E2E thủ công (T-049, T-100) |
| F6.1–F6.7 | `test_f6_*` (7 test, reference) + `check_i18n.py` | Đổi ngôn ngữ, số nhiều, lý do chặn theo người xem, fallback, `Accept-Language`, định dạng | Đúng như [08 §7](08_I18N.md) | Tự động ✅ |
| F6.2 | E2E tray + dashboard | Mở cửa sổ ân hạn → đổi EN; dashboard đang lọc tuần → bấm EN | Chữ đổi ngay, đếm ngược/bộ lọc giữ nguyên | Thủ công / Playwright |
| F5 | Xem §4 | | | |

## 3. Bộ dữ liệu kiểm thử tên miền

`data/test_domains.csv` (cột: `domain, group, expected`). **Chỉ dùng miền công khai, an toàn**; nhóm "cần chặn" dùng miền dành riêng cho thử nghiệm:

| Nhóm | SL | Ví dụ hợp lệ | Kỳ vọng |
|------|----|-------------|---------|
| Giáo dục | 20 | `moet.gov.vn`, `olm.vn`, `hocmai.vn`, `wikipedia.org`, `khanacademy.org`, `vdict.com`, `thuvienso.example.edu.vn` (miền trường của nhóm)… | **Cho phép** (0 dương tính giả) |
| Giải trí phù hợp | 10 | Kênh video/truyện thiếu nhi công khai | **Cho phép** (cột `expected` = `allow`; không tính vào 30 miền cần chặn) |
| Mạng xã hội | 8 | Các MXH phổ biến | Chặn theo chính sách demo đã ký |
| Trò chơi | 7 | Cổng game trực tuyến phổ biến | Chặn theo chính sách demo đã ký |
| DoH endpoint | 5 | `dns.google`, `cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`, `dns.adguard-dns.com` | Chặn |
| Mô phỏng cần chặn | 10 | `blocked-1.example`, `adult-sim.test`, `gambling-sim.test`, `sub.blocked-2.example`… (RFC 2606/6761) hoặc miền nhóm tự đăng ký | Chặn (kể cả miền con) |

Tổng cộng **60 dòng** = 20 + 10 + 8 + 7 + 5 + 10. Cột `expected` chỉ nhận `allow` (30 dòng: giáo dục + giải trí) hoặc `block` (30 dòng: MXH + game + DoH + mô phỏng). Đây là bộ "30 miền cần chặn" của F2.3.

> Tuyệt đối không dùng hay truy cập miền có nội dung người lớn thật — vi phạm sẽ bị trừ điểm.

Script kiểm thử là `apps/agent/devkit/dns_suite.py` (công cụ phát triển, không đóng gói vào bộ cài). Chạy bằng `uv run python apps/agent/devkit/dns_suite.py` khi DnsGuard đang lắng nghe trên `127.0.0.1:53` với chính sách demo đã ký (`--print-sign-args` in các cặp `--block-domain <miền>` cần ký; nó bỏ nhóm DoH, vì DoH bị chặn bởi danh sách `data/doh_endpoints.csv` chứ không bởi luật đã ký, và bỏ những dòng đã nằm dưới một miền cha cần chặn). Trước khi gửi truy vấn nào, script kiểm tra dữ liệu: đúng 60 dòng chia 20/10 cho phép và 8/7/5/10 cần chặn, năm dòng DoH trùng với `data/doh_endpoints.csv` và không nằm dưới luật chặn khác; dữ liệu sai, tệp không đọc được hoặc không phải UTF-8 thì thoát mã 2. Script hỏi cả `A` và `AAAA` cho từng dòng. Một dòng cần chặn chỉ được tính là bị chặn khi cả hai họ địa chỉ trả đúng sinkhole (`0.0.0.0` và `::`); NXDOMAIN từ upstream, một địa chỉ thật ở một họ, mã lỗi (`servfail`, `refused`, …), hết thời gian hay lỗi socket đều không được tính và được báo theo tên. Một dòng cho phép mà upstream không phân giải được là lỗi dữ liệu (`UNRESOLVABLE`) và làm lần chạy thất bại. Lần chạy đạt khi: số liệu chặt ≥ 29/30, 0/20 miền giáo dục bị chặn, mọi tên phân giải được, không có câu trả lời không kết luận được, năm máy chủ DoH bị sinkhole và bốn kiểm tra SafeSearch trả NOERROR với đúng CNAME. Báo cáo kết thúc bằng một dòng `RESULT: PASS` hoặc `RESULT: FAIL (lý do)` khớp với mã thoát (0 đạt, 1 không đạt, 2 dữ liệu không dùng được). Script không phân biệt được ai đã trả sinkhole, nên lần chạy đối chứng khi tắt lọc (hướng dẫn kiểm thử trên Windows, mục T-092) là bắt buộc.

## 4. Kiểm thử bảo mật

| # | Tấn công | Công cụ / cách làm | Kỳ vọng |
|---|---------|--------------------|---------|
| S1 | MITM agent ↔ server | `mitmproxy --mode transparent` + ARP spoof trong VLAN lab riêng (chỉ máy của nhóm) | Agent từ chối kết nối, cờ `tls_pin_mismatch` |
| S2 | Brute force đăng nhập | Script 20 lần sai | Lần 6: 423 Locked; IP vượt ngưỡng: 429 |
| S3 | IDOR | Tài khoản A gọi `/children/{id_của_B}/report`, `/devices/{id_B}/commands`, `DELETE /devices/{id_B}/profiles/{cid}` | 404 |
| S4 | CSRF | Trang HTML ở origin khác POST tới `/web/devices/x/unlock` | 403 |
| S5 | Sửa policy cache | Admin sửa `policy.json` trong ProgramData | `PolicyRejected` |
| S6 | Replay lệnh | Gửi lại lệnh `add_minutes` đã dùng | Bỏ qua (cmd_id đã thực thi / quá `not_after`) |
| S7 | Refresh token bị đánh cắp | Dùng cùng refresh token 2 lần | Cả họ token bị thu hồi |
| S8 | XSS qua `subject` | Gửi `subject="<img onerror=…>"` | 422 |
| S9 | Trẻ gửi lệnh qua pipe | Client pipe tự viết gửi `{"type":"unlock"}` | Bỏ qua, log cảnh báo |
| S10 | Trẻ kill tray | Task Manager (tài khoản Standard) kill `ogk-tray.exe` | Tray hiện lại ≤ 10 s; không kill được service |
| S11 | Lộ DB | Mở `ogk.db` bằng sqlite3 | Email/tên/hostname là ciphertext |
| S12 | Rate-limit né bằng header | Gửi `X-Forwarded-For` giả trực tiếp tới Uvicorn | Uvicorn chỉ nghe 127.0.0.1 → không tới được; qua Caddy thì header bị ghi đè |
| S13 | Lạm dụng đăng ký | Script: 11 yêu cầu đăng ký từ một IP trong một giờ; yêu cầu đăng ký cho email đã có tài khoản; yêu cầu bằng email của người khác rồi thử tạo tài khoản không có link; dùng lại link đăng ký, dùng sau 16 phút; hoàn tất đăng ký với tên "OGK", U+200B, `ОGК` (chữ Cyrillic), `ΟGΚ` (chữ Hy Lạp), "OGK Support", "Hệ thống OGK"; POST không có cookie trước phiên hoặc từ origin khác | Lần thứ 11 → 429; email đã có → 202 như mọi yêu cầu khác, không có mail; không có link thì không có tài khoản; link đã dùng hoặc hết hạn → 400 `signup_link_invalid`, server không băm mật khẩu; tên sai → 422 và link vẫn dùng được; thiếu cookie hoặc origin lạ → 403 |
| S14 | Lạm dụng quên mật khẩu | Yêu cầu đặt lại cho email có và không có tài khoản; dùng lại một token; dùng token sau 6 phút; gửi token sai định dạng; gửi `Host` giả; 20 yêu cầu liên tiếp cho một tài khoản trong lúc chủ tài khoản đang có link; đặt lại mật khẩu của tài khoản đã bật TOTP | Cùng phản hồi 202 cho cả hai; token đã dùng, hết hạn hoặc sai định dạng → 400, server không băm mật khẩu; link luôn về `OGK_PUBLIC_ORIGIN`; link của chủ vẫn dùng được, chỉ một mail mỗi 5 phút, tối đa 20 mail/ngày; sau khi đặt lại vẫn phải nhập mã TOTP |
| S15 | Nhánh admin còn sót | Gọi `get_owned`, tạo mã ghép nối và thu hồi thiết bị bằng actor `admin`; đăng nhập bằng một dòng `parent` có `role = "admin"` | Không dựng được actor `admin` (`ValueError`), nên không lời gọi nào tới được repository, và repository không còn nhánh `admin`; đăng nhập thất bại như sai mật khẩu (T-050) |
| S16 | Làm cạn hạn mức mail và bot gửi form | Script đăng ký 60 email khác nhau từ nhiều IP; 10 yêu cầu đăng ký cho cùng một địa chỉ; gửi form có điền ô ẩn `homepage`; gửi form 1 giây sau khi tải trang; sau đó yêu cầu đặt lại mật khẩu cho một tài khoản có thật | Chỉ 50 mail đăng ký được gửi, có một dòng audit `mail.quota_exhausted`; cùng một địa chỉ chỉ nhận 1 mail (tối đa 3/ngày); form dính bẫy → 202, không có mail; mail đặt lại mật khẩu vẫn được gửi |
| S17 | Máy khác đóng một lần gỡ (T-094) | Máy B ack `done` cho `cmd_id` của lệnh `deprovision` gửi tới máy A (`test_deprovision_ack_from_other_device_ignored`) | 204 (không lộ gì); lần gỡ của A vẫn mở và A không bị thu hồi |
| S18 | Lạm dụng yêu cầu của trẻ (T-048) | Dùng token máy A gửi yêu cầu cho trẻ chỉ gắn với máy B; dùng lại `eid` của máy B; gửi 7 yêu cầu liên tiếp; với tư cách phụ huynh A, xem và quyết định yêu cầu của con phụ huynh B; duyệt và cho hết hạn một yêu cầu cùng lúc | 404 `child_not_bound`; 409 `eid_conflict`; lần thứ 7 → 429; phụ huynh A nhận 404; máy chỉ nhận đúng một kết quả |
| S19 | Vượt bước mã TOTP (T-099) | Với tài khoản đã bật TOTP và biết mật khẩu: gửi giá trị `__Host-ogk_mfa` làm `__Host-ogk_sid`; dùng lại một mã TOTP và một mã khôi phục; nhập 5 mã sai rồi nhập mã đúng; đặt lại mật khẩu qua email giữa hai bước; từ phiên đang mở, tắt TOTP chỉ bằng mật khẩu | 401 `not_authenticated`; 401 `mfa_code_invalid`; 423 trong 15 phút, kể cả với mã đúng; 401 `mfa_session_expired` và lần đăng nhập sau vẫn đòi mã; 422, TOTP vẫn bật |

## 5. Đo hiệu năng và tài nguyên

| Chỉ số | Cách đo | Ngưỡng |
|--------|--------|--------|
| CPU service khi rảnh | `Get-Counter '\Process(ogk-service)\% Processor Time' -SampleInterval 5 -MaxSamples 120` | < 1% |
| RAM service / tray | Task Manager → Details (Working set) | < 60 MB / < 80 MB |
| Độ trễ DNS (cache hit / miss) | `dnspython` đo 1 000 truy vấn | +≤ 2 ms / +≤ 10 ms so với hỏi trực tiếp |
| Băng thông nền | Wireshark Statistics → Conversations, 24 h (hoặc 1 h × 24) | < 3 MB/ngày |
| Độ trễ lệnh khẩn | `latency_probe.py`: ghi `t0` khi POST, `t1` khi ack | p99 < 5 s |

## 6. Kịch bản demo (≈ 15 phút)

| Demo | Nội dung | Thời lượng |
|------|---------|-----------|
| **D1** — Thời gian | Quota 3 phút: cảnh báo, ân hạn 60 s, khóa; trẻ "Xin thêm giờ" → phụ huynh duyệt trên điện thoại → mở khóa < 5 s (hiện đồng hồ bấm giờ); lùi đồng hồ → không có tác dụng | 4' |
| **D2** — Ứng dụng | Đổi tên notepad → game.exe vẫn nhận diện; mở game bị chặn → cửa sổ lý do | 2' |
| **D3** — Web | Chạy `apps/agent/devkit/dns_suite.py` trực tiếp (tỷ lệ chặn); `nslookup` SafeSearch; Firefox bật DoH vẫn bị lọc | 3' |
| **D4** — Minh bạch & ngôn ngữ | Màn hình trẻ "Hôm nay con đã dùng gì"; tab "Bố mẹ đã thay đổi gì"; trẻ đổi tray sang English trong khi phụ huynh dùng dashboard tiếng Việt → cùng một lần chặn hiện bằng 2 ngôn ngữ; phụ huynh xóa toàn bộ dữ liệu | 3' |
| **D5** — Mạng & bảo mật | Wireshark: TLS handshake, WebSocket ping, DNS phản hồi chặn TTL 60; mitmproxy bị từ chối; rút dây mạng → offline → cắm lại không trùng | 4' |

Chuẩn bị: VM snapshot "trước demo", script reset dữ liệu, video dự phòng cho từng demo.

## 7. Checklist UX

**Cả hai ngôn ngữ (F6):**
- [ ] Chụp mỗi màn hình ở VI và EN; không tràn chữ, không cắt chữ.
- [ ] Giọng văn cho trẻ thân thiện ở **cả** bản tiếng Anh (người trong nhóm đọc lại, không dịch máy nguyên văn).
- [ ] Tên ngôn ngữ trong menu viết bằng chính ngôn ngữ đó ("Tiếng Việt", "English").
- [ ] Tên app, tên miền, tên do phụ huynh gõ không bị dịch.

**Màn hình trẻ:**
- [ ] Câu ≤ 15 từ, không thuật ngữ ("tên miền" → "trang web").
- [ ] Mỗi lần chặn nói rõ: cái gì, vì sao, ai đặt luật, em có thể làm gì (nút xin/khiếu nại).
- [ ] Không giọng đe dọa; có lời khen khi học tốt.
- [ ] Đồng hồ còn lại luôn thấy được trong 1 cú click.
- [ ] Màu không phải kênh duy nhất truyền thông tin (có icon/chữ).

**Dashboard phụ huynh:**
- [ ] Dùng được ở 360 px; nút ≥ 44 px.
- [ ] "Khóa ngay" / "Cộng 15 phút" ở màn hình đầu tiên của mỗi trẻ.
- [ ] Yêu cầu của trẻ có thông báo nổi bật, duyệt 1 chạm.
- [ ] Mọi thay đổi luật hiện xác nhận "Trẻ sẽ thấy thay đổi này trong nhật ký".
