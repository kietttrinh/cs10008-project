# 04 — Bảo mật theo mô hình CIA và mô hình mối đe dọa

> **C**onfidentiality (bí mật) · **I**ntegrity (toàn vẹn) · **A**vailability (sẵn sàng). Mỗi biện pháp dưới đây ghi rõ nó bảo vệ chữ nào, chống mối đe dọa nào, và được kiểm thử ra sao. Bài giảng Chương 1 `[1-60]`…`[1-64]` giới thiệu các "bad guys": nghe lén, giả mạo danh tính, từ chối dịch vụ — ta dùng làm khung.

---

## 1. Tài sản cần bảo vệ

| Tài sản | C | I | A | Vì sao |
|--------|---|---|---|--------|
| Dữ liệu sử dụng của trẻ (sự kiện, báo cáo) | ★★★ | ★★ | ★ | Dữ liệu cá nhân nhạy cảm của trẻ em (Điều 4 NĐ 356/2025/NĐ-CP) |
| Chính sách (luật) | ★ | ★★★ | ★★ | Bị sửa = trẻ vượt luật hoặc bị khóa oan |
| Lệnh khẩn | ★ | ★★★ | ★★★ | Giả lệnh mở khóa / không tới được |
| Tài khoản phụ huynh | ★★★ | ★★★ | ★★ | Chiếm tài khoản = kiểm soát mọi thứ |
| Khóa ký server (Ed25519 private) | ★★★ | ★★★ | ★★ | Lộ = giả được mọi policy |
| Audit log | ★★ | ★★★ | ★★ | Bằng chứng minh bạch (NT5) |
| Máy của trẻ (khả năng học tập) | — | ★★ | ★★★ | OGK không được làm hỏng máy |

## 2. Ranh giới tin cậy (trust boundaries)

```mermaid
flowchart LR
  subgraph TB1["Máy trẻ — trẻ có quyền Standard user"]
    T[Tray<br/>KHÔNG tin cậy<br/>trẻ có thể kill/sửa]
    SV[Service SYSTEM<br/>tin cậy một phần]
  end
  subgraph TB2["Mạng — KHÔNG tin cậy"]
    N((LAN / Wi-Fi / Internet))
  end
  subgraph TB3["Server — tin cậy"]
    C[Caddy] --> API[API] --> DB[(DB)]
  end
  P[Trình duyệt phụ huynh<br/>tin cậy sau xác thực]
  T <-->|"① pipe ACL + token phiên"| SV
  SV <-->|"② TLS + pin + token thiết bị"| N <--> C
  P <-->|"③ TLS + cookie + CSRF + TOTP"| C
```

Mỗi mũi tên đi qua ranh giới = phải có xác thực + kiểm tra đầu vào.

## 3. Mô hình mối đe dọa STRIDE

| STRIDE | Mối đe dọa cụ thể | Kẻ tấn công | CIA | Biện pháp | Kiểm thử |
|--------|------------------|------------|-----|-----------|---------|
| **S**poofing | Giả server (Wi-Fi giả, ARP spoofing) | Người trong LAN | C, I | TLS 1.3 + **ghim SPKI** | Chạy mitmproxy → agent từ chối |
| S | Giả agent gửi sự kiện sai | Người có token cũ | I | Access 15 phút, refresh xoay vòng, **phát hiện tái sử dụng** → thu hồi cả họ token | Dùng refresh 2 lần → cả hai bị thu hồi |
| S | Đoán mật khẩu phụ huynh | Bất kỳ ai | C, I | Argon2id, ≥ 10 ký tự, khóa 15 phút sau 5 lần, rate-limit IP, TOTP | Script brute-force → 423/429 |
| S | Tên hiển thị vô hình hoặc giả hệ thống ("OGK", "Hệ thống") khiến trẻ không biết ai đặt luật (NT4) | Bất kỳ ai đăng ký | I | `validate_display_name` ở cả server và agent: NFC, chỉ nhận chữ cái Latin (tiếng Việt, tiếng Anh), chữ số, khoảng trắng và vài dấu câu, nên không có ký tự ẩn, ký tự lấp chỗ hay chữ giống hệt từ bảng chữ khác (`ОGК` Cyrillic); bắt buộc có chữ hoặc số; chặn tên **chứa** từ dành riêng ("OGK Support"), kể cả khi viết bằng chữ số giống chữ cái ("5ys7em", "H3th0ng"). Agent không bao giờ bỏ một policy đã ký vì tên hiển thị, mà hiện "Bố mẹ của bạn" (T-085) | Đăng ký tên U+200B, "OGK", `ОGК` hoặc "Hệ thống OGK" → 422 |
| S | Trẻ giả tray gửi "unlock" qua pipe | Trẻ | I | Pipe chỉ nhận **yêu cầu** (xin giờ), không nhận lệnh; mọi mở khóa phải là lệnh **ký bởi server** | Gửi `{"cmd":"unlock"}` qua pipe → bị bỏ qua |
| **T**ampering | Sửa policy cache trong `C:\ProgramData\OGK` | Trẻ (nếu có quyền) | I | ACL chỉ SYSTEM/Admins ghi + **chữ ký Ed25519** + chống rollback version | Sửa 1 byte → `PolicyRejected` |
| T | Lùi đồng hồ để kéo dài giờ | Trẻ (cần Admin để đổi giờ — nhưng vẫn phòng) | I | Đếm bằng `monotonic`; ngày xác định bằng giờ server; "high-water mark" thời gian | Lùi 3 h → quota không tăng |
| T | Đổi tên game.exe → notepad.exe | Trẻ | I | So **SHA-256** của file thực thi | Test nghiệm thu F2.1 |
| T | Giấu chủ sở hữu hoặc nội dung của chương trình đã sao chép khỏi AppGuard bằng `icacls` (R1, R2) | Trẻ có kỹ thuật và có công thức sẵn | I | Hiện nay: tài khoản Standard; AppGuard không cần biết chủ sở hữu với chương trình nằm ngoài `%SystemRoot%`; luật theo tên là lớp thứ hai. **Rủi ro còn lại:** bản sao trong `%SystemRoot%\Tasks` mà chủ sở hữu không đọc được vẫn được bảo vệ (fail closed), và file không đọc được nội dung thì không băm được. Cách sửa dự kiến: đọc chủ sở hữu và nội dung bằng backup semantics (xem `docs/specs/T-030.md` §8c) | Hướng dẫn Windows T-030 bước 10 (hiện nay: bản sao KHÔNG bị kết thúc) |
| T | Sửa DB server làm giả audit | Người vào được server | I | Audit append-only được **trigger trong DB** bắt buộc (UPDATE, DELETE dòng mới hơn 364 ngày, `INSERT OR REPLACE` của SQLite nhờ `recursive_triggers`, TRUNCATE của PostgreSQL) + **hash chain** + **anchor**: `ogk_admin verify-audit` in `anchor to note: seq:hash:ngày`, tổ chức giữ nó ngoài server (cron gửi sang máy hoặc kho bất biến của chính tổ chức) rồi truyền lại bằng `--anchor` (T-047). **Rủi ro còn lại:** người gỡ được trigger và viết lại mọi dòng từ một điểm tới cuối (hoặc cắt đuôi) chỉ bị phát hiện nhờ một anchor đã ghi trước đó | Sửa 1 dòng → `verify_chain()` báo vị trí; `UPDATE audit_log` → bị từ chối; đuôi bị viết lại → `verify-audit --anchor` thoát mã 1 |
| **R**epudiation | Phụ huynh chối đã đổi luật | Phụ huynh | I | Audit: ai, lúc nào, IP, cũ/mới; trẻ xem được | — |
| **I**nformation disclosure | Nghe lén đường truyền | Người trong LAN/ISP | C | TLS 1.3; DNS upstream qua DoT (`dot_mode`, T-064: `opportunistic` che câu hỏi khỏi kẻ quan sát thụ động; `strict` với khóa đã ghim còn chống được kẻ tấn công chủ động; chỉ bảo vệ chặng agent → resolver). DoT chỉ che phần chữ của câu hỏi DNS: IP đích, SNI của các kết nối TLS của chính trẻ, thời điểm, lượng dữ liệu và việc có một phiên DoT tới resolver vẫn nhìn thấy được | Lab Wireshark L2; L2-DoT (`l2dot`) đang chờ #69 (chưa có trên nhánh này), tạm thời dùng quy trình thủ công trong `docs/guides/WINDOWS_TESTING.md` |
| I | Hạ cấp hoặc câu trả lời giả khi bật DoT (`opportunistic`) | Kẻ tấn công chủ động trên đường tới resolver | C, I | `strict` không bao giờ dùng cổng 53 cho tên thông thường; pin SPKI được kiểm tra trước byte DNS đầu tiên; cài đặt DoT không hợp lệ thì fail closed (`SERVFAIL`, không bao giờ dạng rõ, ngoại trừ các tên NT6 và đúng tên server OGK, vẫn được phân giải dạng rõ); `opportunistic` ghi rõ rằng nó không xác thực | `test_t064_strict_never_uses_port_53`, `test_t064_wrong_key_server_receives_zero_dns_bytes`, `test_t064_invalid_dot_config_fails_closed_through_service_startup`; lab `l2dot` (đang chờ #69) |
| I | **IDOR**: phụ huynh A đọc báo cáo con của B bằng cách đổi `child_id` | Phụ huynh khác | C | Repository luôn lọc `WHERE child.parent_id = :current_user` ở **tầng truy vấn**; trả 404 | Test tự động với 2 tài khoản |
| S | Một máy gửi yêu cầu cho trẻ của gia đình khác, hoặc cho anh chị em không gắn với máy đó (NT3) | Người giữ token thiết bị | I | `device_id` chỉ lấy từ token; `child_id` phải gắn với thiết bị đó (bảng `device_profile`, đọc trong chính transaction ghi), nếu không trả 404 `child_not_bound`; `eid` đã được máy khác dùng → 409 `eid_conflict`, không lộ gì (T-048) | `test_nt3_post_request_child_must_be_bound`, `test_nt3_post_request_for_an_unbound_child_is_404`, `test_nt3_eid_of_other_device_is_409` |
| I | IDOR trên yêu cầu: phụ huynh A xem hoặc quyết định yêu cầu của con B bằng cách đổi `cid` hoặc `rid` | Phụ huynh khác | C, I | Yêu cầu được đọc theo `eid`, `child_id` và quyền sở hữu của phụ huynh trong cùng một truy vấn; mọi trường hợp khác nhận cùng một 404 (T-048) | `test_nt3_pending_list_idor_404`, `test_nt3_decision_idor_404` |
| T | Phụ huynh và worker hết hạn cùng đóng một yêu cầu, trẻ nhận cả "đã duyệt" lẫn "hết hạn" | — (tranh chấp) | I | Mọi quyết định là một `UPDATE … WHERE status = 'pending'` có điều kiện; bên thua rollback, kể cả lệnh của nó; duyệt muộn sau thời hạn → 409 `request_closed` (T-048) | `test_nt3_concurrent_decisions_one_wins`, `test_nt3_expiry_that_loses_the_race_stores_no_command`, `test_nt3_late_approve_is_refused` |
| D | Trẻ hoặc agent lỗi gửi dồn dập yêu cầu tới phụ huynh | Trẻ | A | Bucket theo thiết bị (6 lần liên tiếp, sau đó 6/phút), tối đa một `more_time` đang chờ mỗi trẻ, tối đa 20 báo chặn nhầm đang chờ, idempotent theo `eid` (T-048) | `test_nt3_post_request_rate_limited`, `test_nt3_pending_wrong_block_cap` |
| D | Câu trả lời bị mất (máy offline, socket đứt, mất ack) và trẻ chờ mãi | — | A | Lệnh được lưu và giao lại qua heartbeat; `request_decided` sống 12 giờ; lần duyệt không được ack nhận một `not_delivered`; yêu cầu không được trả lời hết hạn sau 30 phút (báo chặn nhầm: 24 giờ) (T-048) | `test_nt3_undelivered_approval_sends_not_delivered_once`, `test_nt3_end_to_end_more_time_expired` |
| E | Duyệt một báo chặn nhầm `.exe` mở cửa cho chương trình khác: trẻ đổi tên một file khác thành đúng tên vừa được cho phép (NT3) | Trẻ | I | Duyệt chỉ đổi (hoặc thêm) luật **theo tên** của đúng tên file đó; luật **theo hash** do phụ huynh đặt không bao giờ bị sửa và vẫn thắng trên máy. **Rủi ro còn lại, chấp nhận:** luật "cho phép" theo tên để lọt một file khác được đổi sang tên đó, như mọi luật theo tên phụ huynh tự thêm. Duyệt theo hash cần agent gửi `sha256` cùng yêu cầu (đổi contract, để task sau) (T-048) | `test_nt3_allow_app_changes_the_name_rule_never_a_hash_rule`, `test_nt3_approve_wrong_block_allows_app_by_name` |
| I | Dò email qua đăng ký | Bất kỳ ai | C | Hai yêu cầu đăng ký và quên mật khẩu luôn trả 202 giống nhau; handler không đụng tới cơ sở dữ liệu; không gửi mail tới email đã có tài khoản (T-085) | Đăng ký email đã có → 202, không có mail |
| I | Lộ DB server | Người vào được server | C | AES-256-GCM cho email/tên/năm sinh/hostname; khóa ở file riêng ngoài DB (`OGK_DATA_KEY_FILE`); băm session/refresh token | Đọc file DB → không thấy dữ liệu rõ |
| I | Bên vận hành (có shell trên server) xem dữ liệu của trẻ | Người vận hành | C | Không có tài khoản admin; ứng dụng không trả dữ liệu trẻ cho CLI; chỉ user `ogk` đọc DB và file khóa (quyền 600); mỗi người vận hành một user Linux, chạy CLI qua `sudo -u ogk`; log của sudo + `operator` trong audit. **Rủi ro còn lại:** root hoặc user `ogk` vẫn đọc được mọi thứ (T-085) | User không có quyền sudo chạy CLI → không đọc được DB |
| I | Log chứa dữ liệu cá nhân | Người vận hành | C | structlog chỉ giữ các khóa trong allowlist (`keep_allowed_keys`, T-050); engine SQLAlchemy `hide_parameters=True` nên traceback lỗi DB không chứa giá trị; email cho `ogk_admin unlock-parent` đọc từ stdin, không nằm trong log sudo | Test log không chứa email; test lỗi DB không chứa giá trị |
| I | XSS trên dashboard | Kẻ chèn tên miền độc vào `subject` | C, I | Jinja2 autoescape; CSP `default-src 'self'`; `subject` chỉ cho ký tự hợp lệ tên miền | Gửi subject `<script>` → 422 |
| **D**enial of service | Spam API | Bất kỳ ai | A | Rate-limit token bucket theo IP và theo device; giới hạn body 256 KB; phân trang | `hey`/`locust` 1 000 rps |
| D | Tạo tài khoản hàng loạt qua đăng ký mở | Bất kỳ ai | A | Mỗi tài khoản cần một link đọc từ hộp thư của email đó; 10 yêu cầu đăng ký/giờ/IP, 50 mail đăng ký/ngày, giới hạn body 256 KB, `OGK_REGISTRATION=closed` (T-085) | Script → 429 |
| S | Chiếm tài khoản qua quên mật khẩu: đoán token, hoặc giả header `Host` để link trỏ về trang của kẻ gian | Bất kỳ ai | C, I | Token 256 bit chỉ lưu SHA-256, hạn 5 phút, dùng một lần; link chỉ dựng từ `OGK_PUBLIC_ORIGIN` (origin HTTPS dạng chuẩn, kiểm tra lúc khởi động); hủy mọi phiên khi đổi mật khẩu (T-085) | Token sai hoặc hết hạn → 400; `Host` giả → link vẫn về đúng origin |
| S | Dùng quên mật khẩu để vượt TOTP | Ai đọc được hộp thư của phụ huynh | C, I | Đặt lại chỉ đổi mật khẩu: TOTP vẫn bật, bộ đếm lỗi TOTP tách riêng khỏi `failed_logins` và không bị xóa, bước xác nhận không tạo phiên (T-085) | Đặt lại rồi đăng nhập chỉ bằng mật khẩu mới → vẫn đòi mã TOTP |
| S | Dò mã 6 số khi đã biết mật khẩu | Trẻ hoặc người lạ biết mật khẩu | C, I | 5 lần sai → khóa 15 phút bằng bộ đếm riêng, cộng 10 request/phút/IP: tối đa ≈ 480 lần/ngày, mỗi lần trúng 3/10⁶ ≈ 0,14 %/ngày. **Rủi ro còn lại, chấp nhận**: phụ huynh nên đổi mật khẩu đã lộ (T-099) | 5 mã sai → 423, kể cả với mã đúng |
| S | Trang giả chuyển tiếp mã TOTP trong lúc nó còn hạn | Kẻ lừa đảo | C, I | **Rủi ro còn lại, chấp nhận**: TOTP không gắn với tên miền; WebAuthn thì có nhưng ngoài phạm vi (T-099) | — |
| S, D | Bật TOTP bằng điện thoại của kẻ đã biết mật khẩu, hoặc cố ý nhập sai mã để khóa bước hai | Trẻ hoặc người lạ biết mật khẩu | I, A | Mật khẩu là điều kiện duy nhất để bật, và đặt lại mật khẩu giữ nguyên TOTP. **Rủi ro còn lại:** bị bật trộm thì phụ huynh không được báo, phải nhờ bên vận hành; phụ huynh đặt lại mật khẩu **trước**, rồi bên vận hành chạy `disable-totp`. Bị khóa bước hai thì đặt lại mật khẩu và chờ tối đa 15 phút (T-099) | Bật → mọi phiên khác kết thúc, có dòng audit `account.totp_enabled` |
| S, D | Đổi mật khẩu trên trình duyệt đang mở của phụ huynh để chiếm hoặc khóa tài khoản | Trẻ ngồi vào máy của phụ huynh | I, A | Phải nhập đúng mật khẩu hiện tại (sai thì tính chung bộ đếm và khóa với đăng nhập); tối đa 10 lần/giờ mỗi tài khoản, vì mỗi lần đổi có thể gửi một mail; bỏ lượt cài TOTP chưa xác nhận; hủy mọi phiên khác và mã ghép nối chưa dùng; audit kèm IP; mail báo không có link (T-114). **Rủi ro còn lại:** người đã biết mật khẩu và có phiên đang mở vẫn đổi được, kể cả khi TOTP bật; phụ huynh lấy lại bằng "quên mật khẩu" | Sai mật khẩu hiện tại → 403, lần thứ 5 → 423; đổi thành công → phiên khác nhận 401 |
| S, D | Xóa tài khoản trên trình duyệt đang mở của phụ huynh, để phá dữ liệu hoặc để thoát khỏi luật | Trẻ ngồi vào máy của phụ huynh, người lấy được phiên | I, A | Luôn hỏi lại mật khẩu, và mã TOTP hoặc mã khôi phục khi TOTP bật; sai mật khẩu tính vào khóa đăng nhập, sai mã tính vào khóa riêng của bước hai; CSRF và `Origin`; tối đa 5 lần/giờ mỗi tài khoản; audit kèm IP; mail báo (T-125). **Rủi ro còn lại, chấp nhận:** người biết mật khẩu (và mã, nếu bật) xóa được, và việc xóa không hoàn tác được; mail báo không đi qua Gmail nên bản demo không có | Sai mật khẩu hoặc thiếu mã → 403, không dòng nào bị xóa |
| I | Dữ liệu còn sót sau khi xóa tài khoản: server dừng giữa chừng, hoặc máy đang tắt gửi lại hàng đợi cũ | — (lỗi, mất điện) | C | Trạng thái xóa nằm trong cơ sở dữ liệu và job mỗi giờ làm nốt; liên kết bị gỡ và lịch sử bị đánh dấu ngay ở bước đầu nên upload cũ bị từ chối; máy nhận `deprovision` có chữ ký tới 30 ngày sau (T-125). **Rủi ro còn lại:** máy tắt quá 30 ngày giữ bản sao cục bộ; bản sao lưu còn dữ liệu tới khi xoay vòng | Dừng sau từng bước rồi chạy một vòng retention → quét mọi bảng không còn email, tên |
| I, D | Tải dữ liệu của trẻ nhà khác, lấy được bí mật trong file, hoặc dùng việc tải để làm nghẽn server | Phụ huynh khác, script | C, A | Mọi truy vấn lọc theo `actor`, không sở hữu thì 404; danh sách trường cố định, không có khóa, hash, chữ ký, dấu vân tay; `no-store`; 5 lượt/giờ và 1 lượt cùng lúc mỗi tài khoản; gửi từng trang 1 000 dòng; audit trước byte đầu tiên (T-125). **Rủi ro còn lại, chấp nhận:** không hỏi lại mật khẩu, vì phiên đang mở đã xem được phần lớn dữ liệu này trên dashboard; file đã tải không mã hóa | Trẻ nhà khác → 404, không có dòng audit; lượt thứ 6 trong một giờ → 429 |
| S | Chiếm trước tài khoản (pre-hijacking): đăng ký trước bằng email của nạn nhân rồi bật TOTP, khiến nạn nhân đặt lại mật khẩu cũng không vào được | Bất kỳ ai | C, I | Email được xác minh trước khi tạo tài khoản: chỉ người đọc được hộp thư mới tạo được tài khoản (link 15 phút, dùng một lần). Khi đặt lại mật khẩu vẫn xóa mã ghép nối chưa dùng và mọi phiên, và lần đăng nhập đang chạy dở không tạo được phiên (so khớp `pw_hash` trong transaction, T-050), phòng khi mật khẩu đã lộ trước đó (T-085) | Yêu cầu đăng ký bằng email người khác → không có tài khoản nào được tạo |
| D | Chặn chủ tài khoản khôi phục: liên tục yêu cầu đặt lại để làm mất link hoặc dùng hết quota | Người biết email (thường là trẻ, cùng IP với bố mẹ) | A | Yêu cầu mới không bao giờ xóa link còn hạn; mỗi tài khoản chỉ một link còn hạn; quota chỉ chặn gửi thêm mail. **Rủi ro còn lại:** 20 mail/ngày có thể bị dùng hết (T-085) | 20 yêu cầu liên tiếp → link của chủ vẫn dùng được |
| I | Dò email qua thời gian trả lời của quên mật khẩu | Bất kỳ ai | C | Handler chỉ kiểm tra rồi đưa việc vào hàng đợi nền (tối đa 100 việc), không đụng tới cơ sở dữ liệu, nên email có và không có tài khoản đi cùng một đường (T-085) | Test: handler không gọi repository nào |
| D | Spam hộp thư phụ huynh bằng yêu cầu quên mật khẩu | Bất kỳ ai | A | Mỗi tài khoản một link còn hạn (tức tối đa 1 mail mỗi 5 phút) và 20 mail/ngày; 5 yêu cầu/phút/IP (T-085) | Script → tối đa 1 mail mỗi 5 phút, 20 mail/ngày |
| D | Đốt CPU và giữ khóa ghi bằng token sai | Bất kỳ ai | A | Kiểm định dạng token và tra cứu chỉ đọc trước khi băm Argon2; nhận token bằng `UPDATE` có điều kiện trong transaction (T-085) | Token sai → 400, không gọi hàm băm |
| D | Làm cạn hạn mức mail của server để không ai đăng ký hay đặt lại mật khẩu được | Bất kỳ ai | A | Hạn mức riêng cho từng luồng (đăng ký 50 mail/ngày, đặt lại 100 mail/ngày), nên spam đăng ký không dùng hết mail đặt lại; 10 yêu cầu đăng ký/giờ/IP; audit `mail.quota_exhausted` để bên vận hành đóng đăng ký. **Rủi ro còn lại:** nhiều IP vẫn dùng hết 50 mail đăng ký trong ngày (T-085) | Script đăng ký nhiều email → hết 50 mail, đặt lại mật khẩu vẫn gửi được |
| D | Dùng server gửi thư tới người không yêu cầu (hại uy tín tài khoản gửi) | Bất kỳ ai | A | Mỗi địa chỉ một link còn hạn và tối đa 3 mail đăng ký/ngày; không gửi thư "bạn đã có tài khoản"; nội dung chỉ có link (T-085) | 10 yêu cầu cho cùng một địa chỉ → 1 mail |
| D | Bot tự động gửi form đăng ký hoặc quên mật khẩu | Bất kỳ ai | A | Ô bẫy ẩn `homepage` và bẫy thời gian 2 giây, trả cùng 202 nhưng không đưa việc vào hàng đợi; phải tải trang để có CSRF trước phiên. **Rủi ro còn lại:** script viết riêng cho OGK vượt được, hạn mức vẫn giữ (T-085) | Điền ô bẫy hoặc gửi sau 1 giây → 202, không có mail |
| S | Hộp thư của phụ huynh bị chiếm, hoặc trẻ đọc thư trên điện thoại dùng chung | Ai đọc được hộp thư | C, I | **Chấp nhận** (hộp thư là gốc tin cậy của mọi cách đặt lại qua email): đặt lại giữ TOTP, hủy mọi phiên, gửi mail "mật khẩu đã được đổi"; link 5 phút; hướng dẫn phụ huynh không để app mail mở trên máy trẻ dùng (T-085) | Đặt lại → vẫn đòi TOTP; có mail báo |
| I | Lộ tài khoản Gmail dùng để gửi (bản demo): mục Đã gửi chứa link còn hạn của **mọi** gia đình | Người có App Password, người chiếm server hoặc tài khoản | C, I | Tài khoản riêng, bật xác minh 2 bước, một người giữ; App Password trong file quyền 600; xóa mục Đã gửi sau mỗi buổi; thu hồi App Password và xóa tài khoản khi hết học phần. **Rủi ro còn lại:** trong 5 hoặc 15 phút sau mỗi thư, người giữ tài khoản dùng được link trước (T-085) | Server từ chối khởi động nếu file mật khẩu SMTP ai cũng đọc được |
| D | Gmail xếp thư vào spam hoặc chặn tài khoản gửi (bản demo) | Google | A | Tiêu đề và tên người gửi trung tính, link luôn trỏ về `OGK_PUBLIC_ORIGIN` (tên máy, không phải IP), không rút gọn link, tối đa 150 thư/ngày; trang nhắc kiểm tra thư rác và thử lại; chạy thử trước ngày demo; dự phòng bằng sink cục bộ chỉ cần đổi cấu hình. Không phải lỗi bảo mật: thư không tới thì tài khoản giữ nguyên (T-085) | Test thủ công với hộp thư Gmail và Outlook thật |
| D | Agent làm mất mạng của trẻ khi DnsGuard lỗi | — (lỗi phần mềm) | A | Supervisor restart < 5 s; installer khôi phục DNS khi gỡ | Kill module → Internet trở lại < 5 s |
| D | Server sập → trẻ bị khóa mãi | — | A | Chế độ Degraded-safe sau 7 ngày (PDD §7) | Giả lập offline 8 ngày |
| **E**levation of privilege | Trẻ có quyền Admin | Thiết lập sai | toàn bộ | Installer kiểm tra: tài khoản trẻ **không** thuộc Administrators, cảnh báo phụ huynh | — |
| E | Lệnh tray thực thi tùy ý | Trẻ | I | IPC chỉ có tập thông điệp định nghĩa sẵn (Pydantic, `extra=forbid`), không `eval`, không đường dẫn file từ tray | Fuzz pipe |
| E | CSRF: trang độc khiến trình duyệt phụ huynh gửi "mở khóa" | Web độc | I | SameSite=Lax + **CSRF token** (synchronizer) cho mọi POST/PUT/DELETE + kiểm `Origin` | Form từ origin khác → 403 |

## 4. Ánh xạ biện pháp → CIA (tóm tắt để vấn đáp)

### 4.1 Confidentiality

| Biện pháp | Ở tầng nào | Chi tiết |
|----------|-----------|----------|
| TLS 1.3 + pinning | 5/6 | Không đọc được nội dung trên dây |
| Tối thiểu dữ liệu (NT2) | Thiết kế | Không thu thập = không thể lộ. eTLD+1 thay vì URL |
| AES-256-GCM trường nhạy cảm | Lưu trữ | Nonce 96 bit ngẫu nhiên mỗi lần; AAD = `table:column:row_id` để không "chuyển" ciphertext sang dòng hay cột khác; lưu `base64(nonce 12 B ‖ ciphertext ‖ tag 16 B)`; khóa 32 byte ở file `OGK_DATA_KEY_FILE` (quyền 600, khác khóa lookup), sao lưu tách riêng khỏi bản sao lưu DB; giải mã lỗi thì trả 500, không bao giờ trả chuỗi đang lưu; bản này chưa có xoay vòng khóa (T-051) |
| Email lookup bằng HMAC | Lưu trữ | `email_hash = HMAC(k_lookup, normalise_email(email))` (NFKC → bỏ khoảng trắng hai đầu → casefold → NFKC lần nữa để chạy lại không đổi kết quả, một hàm duy nhất cho đăng nhập, đăng ký và đặt lại mật khẩu; T-050) để đăng nhập mà không giải mã toàn bảng |
| Chống IDOR ở tầng truy vấn | Ứng dụng | Không chỉ ẩn nút |
| Retention 90 ngày (job chạy mỗi giờ, T-046) + xóa theo yêu cầu | Vòng đời | Dữ liệu không tồn tại thì không thể lộ |
| Agent: DPAPI (machine scope) cho private key thiết bị + refresh token | Host | Copy file sang máy khác không giải mã được |

### 4.2 Integrity

| Biện pháp | Chi tiết |
|----------|----------|
| **Ed25519** ký policy và lệnh | Agent chỉ có public key → kể cả khi máy trẻ bị phân tích ngược cũng không giả được luật. HMAC thì *khóa bí mật nằm trên máy trẻ* → ai trích được khóa là giả được — đây là lý do đổi sang chữ ký số ([ADR-0002](adr/0002-ed25519-policy-signing.md)) |
| JCS (RFC 8785) | Chuẩn hóa JSON trước khi ký → không có "cùng nội dung khác byte" |
| Version tăng dần + `not_after` cho lệnh | Chống **rollback** và **replay** |
| SHA-256 file thực thi | Nhận diện ứng dụng theo nội dung, không theo tên |
| Hash chain audit | Phát hiện sửa/xóa dòng |
| AEAD (GCM) | Ciphertext bị sửa → giải mã thất bại |
| Idempotency `eid` | Không đếm trùng khi gửi lại |
| Monotonic clock + giờ server | Toàn vẹn của *thời gian* |

### 4.3 Availability

| Biện pháp | Chi tiết |
|----------|----------|
| Offline-first agent | Cache policy, outbox, tiếp tục cưỡng chế |
| Supervisor + SCM Recovery | Module chết → restart; tiến trình chết → SCM restart (5 s, 5 s, 30 s) |
| Backoff + jitter | Không dồn dập server sau sự cố |
| Rate limit + giới hạn kích thước | Chống DoS tầng ứng dụng |
| SQLite WAL + backup | Đọc không chặn ghi; khôi phục khi hỏng |
| NT6 allowlist | Luôn truy cập được dịch vụ khẩn cấp |
| Degraded-safe | Server hỏng không biến thành "máy hỏng" |

## 5. Chi tiết cài đặt các cơ chế then chốt

### 5.1 Băm mật khẩu

```python
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# OWASP 2024+: Argon2id, m=19 MiB, t=2, p=1 là mức tối thiểu; lab dùng m=64 MiB, t=3
ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1)


def verify(stored: str, password: str) -> tuple[bool, str | None]:
    try:
        ph.verify(stored, password)
    except VerifyMismatchError:
        return False, None
    return True, (ph.hash(password) if ph.check_needs_rehash(stored) else None)
```

Khi email không tồn tại vẫn chạy `ph.verify` với một hash giả → thời gian phản hồi như nhau (chống dò tài khoản bằng thời gian).

**Bước thứ hai (TOTP, T-099, tùy chọn).** RFC 6238 (SHA-1, 6 số, 30 giây), bí mật 160 bit mã hóa AES-256-GCM (AAD gắn với đúng dòng của tài khoản). Nhận mã của bước hiện tại ±1; `totp_last_step` chỉ tăng nên một mã đã dùng, kể cả mã lúc bật, không dùng lại được. Mười mã khôi phục 80 bit chỉ lưu SHA-256, dùng xong thì xóa. Đúng mật khẩu mới chỉ tạo dòng `mfa_pending` (5 phút, cookie riêng); repository không bao giờ trả dòng đó như một phiên, nên mọi route hiện tại và sau này đều từ chối nó. Đúng mã thì dòng nhận id và `csrf_secret` mới, trong cùng transaction với việc dùng mã. Bật cần mật khẩu; tắt hoặc tạo mã mới cần mật khẩu **và** mã, để trẻ ngồi trước trình duyệt đang mở của phụ huynh không bật bằng điện thoại của mình hay tắt được. Mất cả điện thoại lẫn mã khôi phục: bên vận hành chạy `ogk_admin disable-totp` sau khi xác minh danh tính ngoài email.

### 5.2 Khóa tạm và rate limit

- Theo **tài khoản**: `failed_logins ≥ 5` → `locked_until = now + 15 phút` → 423 Locked (kèm `Retry-After`); 5 lần sai liên tiếp mới khóa, đăng nhập đúng thì đếm lại từ 0. Lần sai thứ 5 đã trả 423. Khóa được kiểm lại ngay trong câu lệnh tạo phiên (`INSERT … SELECT … WHERE` chưa khóa), và lần sai trong lúc khóa không được đếm, không kéo dài khóa, cũng trả 423: một loạt đoán gửi cùng lúc đã qua bước kiểm đầu tiên nhận 423 cho cả mật khẩu đúng lẫn sai, nên không biết được mật khẩu nào đúng. Email không có tài khoản cũng bị đếm y như vậy, nhưng chỉ trong RAM (`UnknownAccountThrottle`, theo HMAC của email; tối đa 10 000 mục, mục đang khóa chỉ bị đẩy ra khi mọi mục đều đang khóa), nên 423 không tiết lộ email nào có tài khoản (T-050). Khi một lần đăng ký được xác nhận, mục của email đó bị xóa khỏi bảng này, nên những lần nhập sai trước khi có tài khoản không khóa tài khoản mới (T-085). Lỗi nhập mã TOTP có bộ đếm và thời gian khóa **riêng** (`totp_failures`, `totp_locked_until`: 5 mã sai liên tiếp, TOTP hay khôi phục, → 423 trong 15 phút; mật khẩu đúng không xóa bộ đếm này, chỉ mã đúng mới xóa; T-099). Nhập lại mật khẩu khi đang đăng nhập (bật, tắt TOTP, tạo mã khôi phục mới) dùng chung bộ đếm và khóa của mật khẩu. Đặt lại mật khẩu qua email và lệnh `unlock-parent` chỉ xóa khóa do sai mật khẩu, không đụng tới khóa TOTP (T-085).
- Theo **IP** (IPv6 tính theo /64, vì một máy thường có cả một /64): token bucket 10 request/phút cho `POST /auth/login`, kiểm trước khi đọc body; 300/phút cho mọi request của API phụ huynh trước khi xác thực (đủ cho một NAT gia đình hay văn phòng; chặn việc dò cookie phiên hay làm ngập server từ một IP); `/enroll` 5/phút; `/token/refresh` 60/phút (đủ cho ~40 máy sau một NAT refresh cùng lúc; với cả hai, giới hạn được kiểm tra trước khi đọc body, và 429 ở refresh nghĩa là token chưa bị xoay). `/auth/register` có bucket riêng 10/giờ (`OGK_SIGNUP_PER_IP_HOUR`), tách khỏi đăng nhập (cho 10 lần liên tiếp, sau đó mỗi 6 phút thêm một lần, vì mỗi yêu cầu có thể tốn một mail); `/auth/register/confirm` 10/phút. Mỗi địa chỉ một link đăng ký còn hạn và tối đa 3 mail đăng ký/ngày (T-085). Quên mật khẩu: `request` 5/phút/IP; mỗi tài khoản chỉ một link còn hạn (yêu cầu mới không xóa link đó, nên tối đa 1 mail mỗi 5 phút) và tối đa 20 mail/ngày; `confirm` 10/phút/IP (T-085). Hạn mức mail toàn server, tách theo luồng: 50 mail đăng ký và 100 mail đặt lại trong 24 giờ; hết hạn mức thì không gửi, vẫn trả 202, ghi WARNING và audit `mail.quota_exhausted` (T-085).
- Theo **phiên** phụ huynh: 60 request/phút cho mỗi phiên, lấy ngay sau khi phiên được nhận ra và trước phép kiểm CSRF (T-050). Hai bucket IP và phiên đều chỉ nằm trong RAM của một tiến trình.
- Theo **hàng chờ băm mật khẩu**: mỗi lượt Argon2id tốn ~64 MiB nên chỉ 2 lượt chạy cùng lúc. Khi đã có 16 lượt đang chờ, `POST /auth/login`, `/auth/register/confirm` và `/auth/password-reset/confirm` trả 503 `server_busy` kèm `Retry-After: 5` trước khi băm (sau các phép kiểm rate limit và CSRF), thay vì xếp hàng không giới hạn (T-085 D6). `POST /auth/change-password` và các route đổi TOTP có hỏi lại mật khẩu cũng trả 503 này, từ chính lời gọi băm (T-099, T-114). Mỗi lời gọi băm còn kiểm tra lại ngay trước khi vào hàng đợi, nên đây là giới hạn cứng: một loạt request cùng qua bước kiểm tra của route vẫn không xếp quá 16 lượt.
- Theo **thiết bị** (theo `device_id` trong token, không theo IP, vì nhiều máy có thể chung một NAT): heartbeat 12/phút, burst 6 (agent thử lại mỗi 10 s khi mất WebSocket nên 2/phút là quá chặt); `GET /policy` 6/phút, burst 3 (bucket riêng, tải policy không tốn lượt heartbeat); yêu cầu của trẻ `POST /requests` 6/phút, burst 6 (T-048); `GET /notices` 6/phút, burst 3 (T-108); events 10/phút, burst 10, cộng thêm tối đa 60 000 sự kiện được nhận mỗi thiết bị mỗi ngày UTC (429 `event_quota_exceeded` cho tới nửa đêm, mỗi ngày một dòng audit `device.event_quota_exceeded`): bucket giới hạn tần suất gửi, còn hạn mức giới hạn lượng dữ liệu một máy có thể lưu trên server dùng chung. Giới hạn trên: một token thiết bị bị đánh cắp lưu được tối đa 60 000 × 90 ≈ 5,4 triệu dòng trong cửa sổ lưu 90 ngày (xóa tự động thuộc T-046), cho tới khi phụ huynh gỡ thiết bị (token bị thu hồi).
- Lưu ý sau reverse proxy: IP thật lấy từ `X-Forwarded-For` **chỉ khi** request đến từ Caddy (127.0.0.1) — nếu không, kẻ tấn công tự đặt header để né rate limit. Nếu proxy thật không nằm trong `OGK_TRUSTED_PROXIES` thì mọi client dùng chung một bucket: `X-Forwarded-For` đầu tiên đến từ peer không tin cậy được ghi một WARNING `forwarded_for_untrusted_peer` (không có địa chỉ), trừ khi peer chính là hop không tin cậy ngoài cùng bên phải của header (Uvicorn `--proxy-headers` đã thay peer bằng IP của client, tức cấu hình đúng) (T-085).

### 5.3 Token thiết bị

| Token | Hạn | Lưu ở agent | Lưu ở server |
|-------|-----|-------------|--------------|
| Access (JWT EdDSA: `sub=device_id`, `aud=ogk-agent`, `exp`, `jti`) | 15 phút | RAM | Không (stateless) + danh sách thu hồi `device.status` kiểm tra mỗi request (rẻ, có cache 30 s) |
| Refresh (256 bit ngẫu nhiên) | 30 ngày, xoay vòng mỗi lần dùng | DPAPI | `SHA256(token)`, `family_id`, `used` |

Phát hiện tái sử dụng: refresh đã `used=true` mà bị gửi lại → kẻ trộm và chủ thật đang dùng song song → **thu hồi cả `family_id`**, đánh dấu thiết bị cần ghép đôi lại, báo phụ huynh.

### 5.4 Ký và kiểm chính sách

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ogk_core.protocol.canonical import jcs  # RFC 8785


def sign_policy(sk: Ed25519PrivateKey, body: dict, kid: str) -> dict:
    return {"body": body, "alg": "Ed25519", "kid": kid, "sig": b64e(sk.sign(jcs(body)))}


def verify_policy(pinned: dict[str, Ed25519PublicKey], doc: dict, current_version: int, child_id: str) -> dict:
    pk = pinned.get(doc["kid"]) or raise_(PolicyRejected("unknown_kid"))
    pk.verify(b64d(doc["sig"]), jcs(doc["body"]))  # raises InvalidSignature
    b = doc["body"]
    if b["child_id"] != child_id:
        raise PolicyRejected("wrong_child")
    if b["version"] <= current_version:
        raise PolicyRejected("rollback")
    return b
```

Khóa riêng server: file `0600` hoặc biến môi trường, không commit (pre-commit `detect-secrets`). Xoay khóa: phát hành `kid` mới trong policy (agent ghim tối đa 2 khóa).

### 5.5 Chống IDOR ở tầng truy vấn

```python
class ChildRepository:
    async def get_owned(self, child_id: UUID, actor: Actor) -> Child:
        stmt = select(ChildRow).where(ChildRow.id == child_id)
        if actor.role == "parent":
            stmt = stmt.where(ChildRow.parent_id == actor.id)
        elif actor.role == "child-view":
            stmt = stmt.where(ChildRow.id == actor.child_id)  # T-084: ChildRow.id.in_(actor.allowed_child_ids), các trẻ mà thiết bị này được phép phục vụ (service chỉ xin dữ liệu của đúng một trẻ đang ngồi trước máy, suy ra từ phiên OS của tray)
        else:
            raise NotFound()  # T-085: không có ngoại lệ cho admin; bên vận hành không xem dữ liệu trẻ qua ứng dụng
        row = (await self.s.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise NotFound()  # 404, không phải 403 — không tiết lộ child_id tồn tại
        return row.to_domain()
```

**Không có** hàm `get(child_id)` không kèm `actor` → lập trình viên (và agent coding) không thể quên kiểm tra. Đây là "secure by construction".

**Máy + trẻ (`GET /notices`, T-108).** Actor `child-view` chỉ mang mã trẻ, nên repository nhận thêm mã máy lấy từ token và kiểm liên kết máy ↔ trẻ trong cùng transaction với truy vấn. Trẻ không gắn với máy luôn nhận cùng một 404 `child_not_bound`. Trên máy dùng chung, thông báo về máy chỉ tính từ lúc trẻ được gắn, nên trẻ mới không thấy chuyện của người dùng trước. Số `seq` không rời server: khoảng trống giữa các số sẽ lộ hoạt động của gia đình khác. Rủi ro còn lại: anh chị em đang dùng chung một máy đều thấy thông báo về máy đó; thông báo nói về máy, không nói ai làm.

### 5.6 CSRF

Synchronizer token: mỗi phiên có `csrf_secret`; template nhúng `<meta name="csrf-token">`; HTMX gửi header `X-CSRF-Token` qua `hx-headers`; dependency `current_parent` (chung cho mọi route phụ huynh, T-050) so sánh hằng thời gian bằng `hmac.compare_digest` cho mọi method ≠ GET/HEAD/OPTIONS và kiểm `Origin` (không có thì `Referer`) đúng bằng `OGK_PUBLIC_ORIGIN`; sai thì 403 `csrf_failed`. Phiên được kiểm trước, nên request không có phiên luôn nhận 401. Trang dashboard thật (T-104) nhúng `csrf_secret` của phiên vào `<meta>` của một trang `no-store`; các trang này chỉ có `GET` và không ghi gì, còn `GET /api/v1/auth/session` trả cùng token đó cho client khác. `POST /web/prefs/locale` chỉ sửa tài khoản khi có token của phiên và `Origin`; token trước phiên của một trang ẩn danh (`/complete-signup`, `/reset-password`…) chỉ đổi cookie `ogk_lang`, kể cả khi trình duyệt đang có phiên. Với token này route không kiểm `Origin`, vì các trang mở từ link trong mail dùng `no-referrer` nên form gửi không qua JavaScript mang `Origin: null`; token vẫn gắn với cookie `__Host-ogk_pre`. Vì cookie phiên bất kỳ cũng gây một lần tra cơ sở dữ liệu, route này và `/login` lấy token từ bucket 300/phút/IP trước khi tra (§5.2). `/login` làm như vậy cả với cookie `__Host-ogk_mfa`, mỗi request chỉ tốn một token (T-112). `/login?next=` chỉ nhận trang của dashboard, nên không thành open redirect. Route agent dùng Bearer, không dùng cookie, nên không có kiểm tra CSRF.

**Trước khi đăng nhập** chưa có phiên. Form đăng nhập (T-050) dùng token trước phiên với `purpose` `login`, phát bởi trang `/login`; `POST /auth/login` kiểm token và `Origin` trước khi đọc body, và khi thành công thì xóa cookie `__Host-ogk_pre` và phát phiên mới với `csrf_secret` riêng (cookie phiên trình duyệt gửi lên không bao giờ được dùng lại, chống session fixation). Đăng ký và quên mật khẩu (T-085): bốn trang `/register`, `/complete-signup`, `/forgot-password`, `/reset-password` đặt cookie `__Host-ogk_pre` (nonce ngẫu nhiên; `Secure; HttpOnly; SameSite=Strict; Path=/`, 1 giờ) và nhúng token `issued.HMAC-SHA256(csrf_key, purpose|nonce|issued)`, trong đó `issued` là thời điểm phát trang theo đồng hồ monotonic của server và `purpose` là tên form (token của form này không dùng được cho form khác). POST tính lại và so bằng `hmac.compare_digest`, từ chối token quá 3600 s, kèm phép kiểm `Origin`/`Referer`: `Origin` phải đúng bằng `OGK_PUBLIC_ORIGIN`, cũng là giá trị dùng để dựng link trong mail. Hai form gửi mail dùng `issued` làm bẫy thời gian (gửi sớm hơn 2 giây thì bỏ qua im lặng). `csrf_key` sinh lúc khởi động và chỉ nằm trong RAM (restart làm các trang đang mở hết hạn). Sau khi đăng ký, phiên mới có `csrf_secret` riêng.

### 5.7 Header bảo mật (app và Caddy)

```caddy
header {
  Strict-Transport-Security "max-age=31536000"
  Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
  X-Content-Type-Options nosniff
  Referrer-Policy no-referrer
  Permissions-Policy "camera=(), microphone=(), geolocation=()"
  -Server
}
```

App cũng tự gửi các header này trên mọi phản hồi HTTP, kể cả trang lỗi 500 (T-124, `infra/security_headers.py`), và thêm `X-Frame-Options: DENY` cho trình duyệt không hiểu `frame-ancestors`; nhờ vậy cấu hình Caddy sai cũng không làm mất bảo vệ. Khối `header` của Caddy ghi đè giá trị của app, nên mỗi header chỉ tới trình duyệt một lần; một test so hai nơi. HSTS chỉ được gửi khi `OGK_PUBLIC_ORIGIN` là https. Khối của Caddy vẫn cần cho trang lỗi Caddy trả khi app tắt.

**Cookie phiên** tên `__Host-ogk_sid` (T-124): trình duyệt từ chối cookie tên này nếu nó đến từ subdomain khác hoặc qua HTTP thường, nên không ai cài được phiên của mình vào máy phụ huynh.

Tự host HTMX/Alpine/Chart.js (không dùng CDN) → khớp CSP và nguyên tắc "không gửi dữ liệu tới bên thứ ba" (CDN cũng thấy IP và Referer của phụ huynh).

### 5.8 Bảo vệ cục bộ trên máy trẻ

```powershell
# installer: ACL thư mục dữ liệu — chỉ SYSTEM và Administrators đọc hoặc ghi được (T-084: không có mục "Users",
# vì trên máy dùng chung, nếu không thì một tài khoản Standard của trẻ sẽ đọc được policy, outbox, nhật ký quy tắc và profiles.json của anh/chị/em;
# tray nhận mọi thứ cần hiển thị qua named pipe)
# /grant:r không gỡ một quyền đã có sẵn, nên khi nâng cấp từ ACL cũ phải gỡ "Users" một cách tường minh
icacls "C:\ProgramData\OGK" /inheritance:r /remove:g "Users" "Authenticated Users" /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" /T
icacls "C:\ProgramData\OGK\secrets" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F"
# Service recovery
sc.exe failure OGKService reset= 86400 actions= restart/5000/restart/5000/restart/30000
```

Named pipe tạo với security descriptor: SYSTEM full, `INTERACTIVE` chỉ read/write (không tạo instance) → tiến trình khác không "chiếm tên pipe" trước service được (pipe squatting). Service suy ra phiên của client từ PID của nó (`GetNamedPipeClientProcessId` → `ProcessIdToSessionId`) và không bao giờ tin số phiên mà client tự báo (T-084: trên máy dùng chung, pipe nhận một tray cho mỗi phiên tương tác, nên "phiên đang hoạt động" không còn là phiên hợp lệ duy nhất; điều quan trọng là phiên được suy ra từ hệ điều hành).

### 5.9 Chống lạm dụng (sản phẩm có thể bị dùng để theo dõi người lớn)

- Không chế độ ẩn: tray thiếu → service dừng cưỡng chế, gửi cờ `tray_unavailable`.
- Màn hình "Bố mẹ đã thay đổi gì" luôn có.
- Installer hiển thị cho người dùng máy tính màn hình giải thích + checkbox "Tôi là cha mẹ/người giám hộ hợp pháp của người dùng thiết bị này".
- `README`/`PRIVACY.md` nêu rõ phạm vi sử dụng hợp pháp.

### 5.10 Tính toàn vẹn của nhật ký kiểm toán (T-047)

- **Hai lớp bảo vệ.** Trigger trong DB từ chối `UPDATE`, `DELETE`, `INSERT OR REPLACE` của SQLite và `TRUNCATE` của PostgreSQL; nếu ai đó gỡ trigger, chuỗi hash `hash = SHA256(prev_hash || JCS(row))` chỉ ra dòng đầu tiên bị sửa. `verify-audit` còn báo tên trigger bị gỡ (thoát với mã 1).
- **`INSERT OR REPLACE` của SQLite** chỉ kích hoạt trigger DELETE khi `PRAGMA recursive_triggers=ON`, server tự bật trên các kết nối của nó. Một tiến trình ghi SQLite khác (shell `sqlite3` chạy tay) thì không, nên có thể thay một dòng; khi đó chuỗi lộ chỗ đứt ở lần `verify-audit` tiếp theo.
- **Chuỗi không có khóa.** Ai ghi được vào DB có thể viết lại mọi dòng từ một điểm tới cuối với hash mới. Chỉ một mốc neo (`seq:hash:ngày` do lần `verify-audit` trước in ra) được giữ **ngoài server** mới phát hiện được, và chỉ cho các dòng tới `seq` đó.
- **Cắt bớt sau 1 năm (T-046).** Trigger `DELETE` chỉ cho xóa một dòng khi nó cũ hơn 364 ngày theo đồng hồ của DB; job retention xóa các dòng cũ hơn 365 ngày, cũ nhất trước, không bao giờ xóa dòng mới nhất, rồi nối thêm một dòng `audit.retention_pruned` `{through_seq, through_hash, rows}` vào chuỗi. Khi đó `verify_chain` chỉ chấp nhận dòng đầu tiên không phải genesis nếu `prev_hash` của nó bằng `through_hash` của dòng mốc mới nhất; cắt phần đầu mà không có dòng mốc đó thì hiện `bad_genesis`, và dòng mốc không đọc được thì coi như không có (đóng khi lỗi). Không kiểm `seq == through_seq + 1`, vì sequence của PostgreSQL có thể có lỗ; liên kết hash đã gắn dòng đầu với phần đã cắt. Một mốc neo bên ngoài mà dòng của nó đã bị cắt chỉ được báo "pruned by retention" khi ngày ghi kèm mốc (lưu ngoài server) cũ hơn 364 ngày: không bao giờ tin dòng `audit.retention_pruned` trong chính DB cho việc này, vì ai gỡ được trigger có thể làm giả nó (security review M2). Mốc không có ngày, hoặc có ngày gần hơn, mà dòng của nó đã mất thì là không khớp (thoát mã 1). Rủi ro còn lại: bước này của job hằng giờ thất bại, ghi log `retention_step_failed`, khi đồng hồ server chạy nhanh hơn nhiều so với đồng hồ của DB.
- **`chain_valid` trên một trang** chỉ kiểm các dòng đang hiển thị và các dòng ngay trước, ngay sau chúng theo `seq`. Chuỗi dùng chung cho mọi gia đình, nên việc sửa một dòng lân cận của gia đình khác cũng hiện "không toàn vẹn" trên trang của gia đình này; dòng ở xa chỉ được `verify-audit` kiểm. Câu chữ trên trang phải nói nhật ký có thể đã bị sửa gần các dòng này, không nói dữ liệu của gia đình này bị sửa (câu chữ UI: T-077).
- **`seq` là một bộ đếm cho cả server**, nên khoảng cách giữa hai dòng của một gia đình cho biết đại khái gia đình khác đã ghi bao nhiêu dòng trong lúc đó. Chấp nhận: chỉ lộ một con số, không lộ nội dung; muốn giấu thì phải có một chuỗi cho mỗi gia đình.
- **Dòng không đọc được nữa** (số thực, chuỗi không phải JSON, thời điểm không phân tích được: những giá trị `append` không bao giờ ghi) được báo `hash_mismatch` tại `seq` của nó, trên trang là `chain_valid = false`; giá trị không bao giờ được in ra.
- **Triển khai.** Chạy migration của T-047 khi server đã dừng: việc tạo chỉ mục `(target, seq)` và trigger giữ khóa ghi của DB. PostgreSQL chưa được thử thật; xóa bảng `audit_log` ở đó vẫn để lại hàm `audit_log_refuse_change()`.

## 6. Checklist review bảo mật (agent `security-auditor` dùng)

- [ ] Mọi endpoint ghi có CSRF (dashboard) hoặc Bearer (agent), không có cả hai cùng lúc trên một route.
- [ ] Mọi truy vấn theo `child_id`/`device_id` đi qua repository có `actor`.
- [ ] Không log token, mật khẩu, email, `subject` ở mức INFO.
- [ ] Mọi Pydantic model đầu vào `extra="forbid"`, có giới hạn độ dài.
- [ ] Mọi tên hiển thị cho trẻ thấy đều qua `validate_display_name` (T-085).
- [ ] Link gửi qua email chỉ dựng từ `OGK_PUBLIC_ORIGIN`, không bao giờ từ header `Host`; `OGK_PUBLIC_ORIGIN` được kiểm tra lúc khởi động (T-085).
- [ ] Mail thông báo (ví dụ "mật khẩu đã được đổi") không chứa link (T-085).
- [ ] Mail chỉ gửi qua SMTP đã cấu hình; Gmail chỉ dùng trong bản demo (ngoại lệ duy nhất về bên thứ ba, `PRIVACY.md`); test và CI chỉ dùng `FakeMailSender` (T-085).
- [ ] Mọi form gửi mail có hạn mức theo địa chỉ và theo luồng, ô bẫy ẩn và bẫy thời gian; không gửi mail tới người chưa yêu cầu ngoài link đăng ký (T-085).
- [ ] Agent không bao giờ bỏ một policy đã ký chỉ vì tên hiển thị không hợp lệ; tên đó được thay bằng chuỗi dự phòng đã dịch (T-085).
- [ ] Không còn nhánh `admin` trong repository và use case; đăng nhập từ chối role khác `parent` (T-050, T-085).
- [ ] Không `verify=False`, không `ssl._create_unverified_context`.
- [ ] Không so sánh bí mật bằng `==` (dùng `hmac.compare_digest`).
- [ ] Không `random` cho bí mật (dùng `secrets`).
- [ ] Không SQL nối chuỗi.
- [ ] Không thêm trường vào lược đồ sự kiện.
- [ ] Không gọi dịch vụ bên ngoài (telemetry, CDN, font Google…).
- [ ] Bí mật không nằm trong repo (`detect-secrets` sạch).
