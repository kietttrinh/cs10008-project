# 04 — Bảo mật theo mô hình CIA và mô hình mối đe dọa

> **C**onfidentiality (bí mật) · **I**ntegrity (toàn vẹn) · **A**vailability (sẵn sàng). Mỗi biện pháp dưới đây ghi rõ nó bảo vệ chữ nào, chống mối đe dọa nào, và được kiểm thử ra sao. Bài giảng Chương 1 `[1-60]`…`[1-64]` giới thiệu các "bad guys": nghe lén, giả mạo danh tính, từ chối dịch vụ — ta dùng làm khung.

---

## 1. Tài sản cần bảo vệ

| Tài sản | C | I | A | Vì sao |
|--------|---|---|---|--------|
| Dữ liệu sử dụng của trẻ (sự kiện, báo cáo) | ★★★ | ★★ | ★ | Dữ liệu cá nhân nhạy cảm của trẻ em (NĐ 13/2023) |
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
| S | Tên hiển thị vô hình hoặc giả hệ thống ("OGK", "Hệ thống") khiến trẻ không biết ai đặt luật (NT4) | Bất kỳ ai đăng ký | I | `validate_display_name` ở cả server và agent: NFC, chỉ nhận chữ cái Latin (tiếng Việt, tiếng Anh), chữ số, khoảng trắng và vài dấu câu, nên không có ký tự ẩn, ký tự lấp chỗ hay chữ giống hệt từ bảng chữ khác (`ОGК` Cyrillic); bắt buộc có chữ hoặc số; chặn tên **chứa** từ dành riêng ("OGK Support"). Agent không bao giờ bỏ một policy đã ký vì tên hiển thị, mà hiện "Bố mẹ của bạn" (T-085) | Đăng ký tên U+200B, "OGK", `ОGК` hoặc "Hệ thống OGK" → 422 |
| S | Trẻ giả tray gửi "unlock" qua pipe | Trẻ | I | Pipe chỉ nhận **yêu cầu** (xin giờ), không nhận lệnh; mọi mở khóa phải là lệnh **ký bởi server** | Gửi `{"cmd":"unlock"}` qua pipe → bị bỏ qua |
| **T**ampering | Sửa policy cache trong `C:\ProgramData\OGK` | Trẻ (nếu có quyền) | I | ACL chỉ SYSTEM/Admins ghi + **chữ ký Ed25519** + chống rollback version | Sửa 1 byte → `PolicyRejected` |
| T | Lùi đồng hồ để kéo dài giờ | Trẻ (cần Admin để đổi giờ — nhưng vẫn phòng) | I | Đếm bằng `monotonic`; ngày xác định bằng giờ server; "high-water mark" thời gian | Lùi 3 h → quota không tăng |
| T | Đổi tên game.exe → notepad.exe | Trẻ | I | So **SHA-256** của file thực thi | Test nghiệm thu F2.1 |
| T | Giấu chủ sở hữu hoặc nội dung của chương trình đã sao chép khỏi AppGuard bằng `icacls` (R1, R2) | Trẻ có kỹ thuật và có công thức sẵn | I | Hiện nay: tài khoản Standard; AppGuard không cần biết chủ sở hữu với chương trình nằm ngoài `%SystemRoot%`; luật theo tên là lớp thứ hai. **Rủi ro còn lại:** bản sao trong `%SystemRoot%\Tasks` mà chủ sở hữu không đọc được vẫn được bảo vệ (fail closed), và file không đọc được nội dung thì không băm được. Cách sửa dự kiến: đọc chủ sở hữu và nội dung bằng backup semantics (xem `docs/specs/T-030.md` §8c) | Hướng dẫn Windows T-030 bước 10 (hiện nay: bản sao KHÔNG bị kết thúc) |
| T | Sửa DB server làm giả audit | Người vào được server | I | Audit append-only + **hash chain** + xuất định kỳ | Sửa 1 dòng → `verify_chain()` báo vị trí |
| **R**epudiation | Phụ huynh chối đã đổi luật | Phụ huynh | I | Audit: ai, lúc nào, IP, cũ/mới; trẻ xem được | — |
| **I**nformation disclosure | Nghe lén đường truyền | Người trong LAN/ISP | C | TLS 1.3; DNS upstream qua DoT (tùy chọn) | Lab Wireshark L2/L4 |
| I | **IDOR**: phụ huynh A đọc báo cáo con của B bằng cách đổi `child_id` | Phụ huynh khác | C | Repository luôn lọc `WHERE child.parent_id = :current_user` ở **tầng truy vấn**; trả 404 | Test tự động với 2 tài khoản |
| I | Dò email qua đăng ký (201 so với 409) | Bất kỳ ai | C | Lỗi chung `registration_failed`, thời gian như nhau (hash trước khi tra cứu), rate limit 10/phút/IP; chấp nhận rủi ro còn lại (T-085) | Đăng ký email đã có → 409, cùng thời gian |
| I | Lộ DB server | Người vào được server | C | AES-256-GCM cho email/tên/hostname; khóa ở env; băm session/refresh token | Đọc file DB → không thấy dữ liệu rõ |
| I | Bên vận hành (có shell trên server) xem dữ liệu của trẻ | Người vận hành | C | Không có tài khoản admin; ứng dụng không trả dữ liệu trẻ cho CLI; chỉ user `ogk` đọc DB và file khóa (quyền 600); mỗi người vận hành một user Linux, chạy CLI qua `sudo -u ogk`; log của sudo + `operator` trong audit. **Rủi ro còn lại:** root hoặc user `ogk` vẫn đọc được mọi thứ (T-085) | User không có quyền sudo chạy CLI → không đọc được DB |
| I | Log chứa dữ liệu cá nhân | Người vận hành | C | structlog `redact_pii` theo allowlist khóa | Test log không chứa email |
| I | XSS trên dashboard | Kẻ chèn tên miền độc vào `subject` | C, I | Jinja2 autoescape; CSP `default-src 'self'`; `subject` chỉ cho ký tự hợp lệ tên miền | Gửi subject `<script>` → 422 |
| **D**enial of service | Spam API | Bất kỳ ai | A | Rate-limit token bucket theo IP và theo device; giới hạn body 256 KB; phân trang | `hey`/`locust` 1 000 rps |
| D | Tạo tài khoản hàng loạt qua đăng ký mở | Bất kỳ ai | A | Bucket đăng ký 10/phút/IP, giới hạn body 256 KB, `OGK_REGISTRATION=closed` (T-085) | Script → 429 |
| S | Chiếm tài khoản qua quên mật khẩu: đoán token, hoặc giả header `Host` để link trỏ về trang của kẻ gian | Bất kỳ ai | C, I | Token 256 bit chỉ lưu SHA-256, hạn 5 phút, dùng một lần; link chỉ dựng từ `OGK_PUBLIC_ORIGIN` (origin HTTPS dạng chuẩn, kiểm tra lúc khởi động); hủy mọi phiên khi đổi mật khẩu (T-085) | Token sai hoặc hết hạn → 400; `Host` giả → link vẫn về đúng origin |
| S | Dùng quên mật khẩu để vượt TOTP | Ai đọc được hộp thư của phụ huynh | C, I | Đặt lại chỉ đổi mật khẩu: TOTP vẫn bật, bộ đếm lỗi TOTP tách riêng khỏi `failed_logins` và không bị xóa, bước xác nhận không tạo phiên (T-085) | Đặt lại rồi đăng nhập chỉ bằng mật khẩu mới → vẫn đòi mã TOTP |
| S | Chiếm trước tài khoản (pre-hijacking): đăng ký trước bằng email của nạn nhân | Bất kỳ ai | C, I | Khi nạn nhân đặt lại mật khẩu: xóa mọi mã ghép nối chưa dùng và mọi phiên; lần đăng nhập đang chạy dở không tạo được phiên sau đó (so khớp `pw_hash` trong transaction, T-050). **Rủi ro còn lại:** thiết bị đã ghép và tên hiển thị vẫn giữ (T-085) | Đặt lại → mã ghép nối cũ bị từ chối |
| D | Chặn chủ tài khoản khôi phục: liên tục yêu cầu đặt lại để làm mất link hoặc dùng hết quota | Người biết email (thường là trẻ, cùng IP với bố mẹ) | A | Yêu cầu mới không bao giờ xóa link còn hạn; mỗi tài khoản chỉ một link còn hạn; quota chỉ chặn gửi thêm mail. **Rủi ro còn lại:** 20 mail/ngày có thể bị dùng hết (T-085) | 20 yêu cầu liên tiếp → link của chủ vẫn dùng được |
| I | Dò email qua thời gian trả lời của quên mật khẩu | Bất kỳ ai | C | Handler chỉ kiểm tra rồi đưa việc vào hàng đợi nền (tối đa 100 việc), không đụng tới cơ sở dữ liệu, nên email có và không có tài khoản đi cùng một đường (T-085) | Test: handler không gọi repository nào |
| D | Spam hộp thư phụ huynh bằng yêu cầu quên mật khẩu | Bất kỳ ai | A | Mỗi tài khoản một link còn hạn (tức tối đa 1 mail mỗi 5 phút) và 20 mail/ngày; 5 yêu cầu/phút/IP (T-085) | Script → tối đa 1 mail mỗi 5 phút, 20 mail/ngày |
| D | Đốt CPU và giữ khóa ghi bằng token sai | Bất kỳ ai | A | Kiểm định dạng token và tra cứu chỉ đọc trước khi băm Argon2; nhận token bằng `UPDATE` có điều kiện trong transaction (T-085) | Token sai → 400, không gọi hàm băm |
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
| AES-256-GCM trường nhạy cảm | Lưu trữ | Nonce 96 bit ngẫu nhiên mỗi lần; AAD = `table:column:row_id` để không "chuyển" ciphertext sang dòng khác |
| Email lookup bằng HMAC | Lưu trữ | `email_hash = HMAC(k_lookup, lower(email))` để đăng nhập mà không giải mã toàn bảng |
| Chống IDOR ở tầng truy vấn | Ứng dụng | Không chỉ ẩn nút |
| Retention 90 ngày + xóa theo yêu cầu | Vòng đời | Dữ liệu không tồn tại thì không thể lộ |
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

### 5.2 Khóa tạm và rate limit

- Theo **tài khoản**: `failed_logins ≥ 5` → `locked_until = now + 15 phút` → 423 Locked. Lỗi nhập mã TOTP có bộ đếm và thời gian khóa **riêng** (T-050). Đặt lại mật khẩu qua email và lệnh `unlock-parent` chỉ xóa khóa do sai mật khẩu, không đụng tới khóa TOTP (T-085).
- Theo **IP**: token bucket 10 request/phút cho `/auth/*`, 60/phút cho API phụ huynh; `/enroll` 5/phút; `/token/refresh` 60/phút (đủ cho ~40 máy sau một NAT refresh cùng lúc; với cả hai, giới hạn được kiểm tra trước khi đọc body, và 429 ở refresh nghĩa là token chưa bị xoay). `/auth/register` có bucket riêng cũng 10/phút, tách khỏi đăng nhập (cho 10 lần liên tiếp, sau đó mỗi 6 s thêm một lần; T-085). Quên mật khẩu: `request` 5/phút/IP; mỗi tài khoản chỉ một link còn hạn (yêu cầu mới không xóa link đó, nên tối đa 1 mail mỗi 5 phút) và tối đa 20 mail/ngày; `confirm` 10/phút/IP (T-085).
- Theo **thiết bị**: heartbeat 2/phút, events 10/phút.
- Lưu ý sau reverse proxy: IP thật lấy từ `X-Forwarded-For` **chỉ khi** request đến từ Caddy (127.0.0.1) — nếu không, kẻ tấn công tự đặt header để né rate limit. Nếu proxy thật không nằm trong `OGK_TRUSTED_PROXIES` thì mọi client dùng chung một bucket: `X-Forwarded-For` đầu tiên đến từ peer không tin cậy được ghi một WARNING `forwarded_for_untrusted_peer` (T-085).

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

### 5.6 CSRF

Synchronizer token: mỗi phiên có `csrf_secret`; template nhúng `<meta name="csrf-token">`; HTMX gửi header `X-CSRF-Token` qua `hx-headers`; middleware so sánh hằng thời gian cho mọi method ≠ GET/HEAD/OPTIONS + kiểm `Origin`/`Referer` khớp host.

**Trước khi đăng nhập** (đăng ký, T-085) chưa có phiên: `GET /register` đặt cookie `__Host-ogk_pre` (nonce ngẫu nhiên; `Secure; HttpOnly; SameSite=Strict; Path=/`, 1 giờ) và nhúng `HMAC-SHA256(csrf_key, "register|" + nonce)`; POST tính lại và so bằng `hmac.compare_digest`, kèm cùng phép kiểm `Origin`/`Referer` (khi đã đặt `OGK_PUBLIC_ORIGIN`, luôn đúng nếu có SMTP, thì `Origin` phải đúng bằng giá trị đó, cũng là giá trị dùng để dựng link đặt lại mật khẩu). `csrf_key` sinh lúc khởi động và chỉ nằm trong RAM (restart làm trang đăng ký đang mở hết hạn). Sau khi đăng ký, phiên mới có `csrf_secret` riêng.

### 5.7 Header bảo mật (Caddy)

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

## 6. Checklist review bảo mật (agent `security-auditor` dùng)

- [ ] Mọi endpoint ghi có CSRF (dashboard) hoặc Bearer (agent), không có cả hai cùng lúc trên một route.
- [ ] Mọi truy vấn theo `child_id`/`device_id` đi qua repository có `actor`.
- [ ] Không log token, mật khẩu, email, `subject` ở mức INFO.
- [ ] Mọi Pydantic model đầu vào `extra="forbid"`, có giới hạn độ dài.
- [ ] Mọi tên hiển thị cho trẻ thấy đều qua `validate_display_name` (T-085).
- [ ] Link gửi qua email chỉ dựng từ `OGK_PUBLIC_ORIGIN`, không bao giờ từ header `Host`; `OGK_PUBLIC_ORIGIN` được kiểm tra lúc khởi động (T-085).
- [ ] Mail thông báo (ví dụ "mật khẩu đã được đổi") không chứa link (T-085).
- [ ] Agent không bao giờ bỏ một policy đã ký chỉ vì tên hiển thị không hợp lệ; tên đó được thay bằng chuỗi dự phòng đã dịch (T-085).
- [ ] Không còn nhánh `admin` trong repository và use case; đăng nhập từ chối role khác `parent` (T-050, T-085).
- [ ] Không `verify=False`, không `ssl._create_unverified_context`.
- [ ] Không so sánh bí mật bằng `==` (dùng `hmac.compare_digest`).
- [ ] Không `random` cho bí mật (dùng `secrets`).
- [ ] Không SQL nối chuỗi.
- [ ] Không thêm trường vào lược đồ sự kiện.
- [ ] Không gọi dịch vụ bên ngoài (telemetry, CDN, font Google…).
- [ ] Bí mật không nằm trong repo (`detect-secrets` sạch).
