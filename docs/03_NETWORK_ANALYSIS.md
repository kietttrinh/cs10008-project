# 03 — Phân tích dự án dưới góc độ Mạng máy tính

> Đây là **trọng tâm chấm điểm** ("kỹ thuật lập trình hệ thống và mạng"). Mỗi tính năng của OGK được mổ xẻ theo mô hình phân tầng, kèm số liệu byte thực tế và tham chiếu slide bài giảng **Kurose & Ross, *Computer Networking: A Top-Down Approach*, v9.0** theo dạng `[Ch-slide]`, ví dụ `[2-76]` = Chương 2, slide 76.
>
> Cách học hiệu quả: đọc một mục → mở slide tương ứng → bắt gói tin bằng Wireshark theo bài lab ở §11 → tự giải thích từng trường.

---

## Mục lục

1. [Mô hình phân tầng và vị trí các thành phần OGK](#1-mô-hình-phân-tầng-và-vị-trí-các-thành-phần-ogk)
2. [Đóng gói (encapsulation): một heartbeat đi qua từng tầng](#2-đóng-gói-encapsulation-một-heartbeat-đi-qua-từng-tầng)
3. [Tầng ứng dụng I — HTTP, HTTP/2, cookie, conditional GET](#3-tầng-ứng-dụng-i--http-http2-cookie-conditional-get)
4. [Tầng ứng dụng II — WebSocket cho lệnh khẩn](#4-tầng-ứng-dụng-ii--websocket-cho-lệnh-khẩn)
5. [Tầng ứng dụng III — DNS proxy lọc web (phần quan trọng nhất)](#5-tầng-ứng-dụng-iii--dns-proxy-lọc-web)
6. [Bảo mật kênh — TLS 1.3 và certificate pinning](#6-bảo-mật-kênh--tls-13-và-certificate-pinning)
7. [Tầng giao vận — UDP, TCP, socket, demultiplexing](#7-tầng-giao-vận--udp-tcp-socket-demultiplexing)
8. [Tầng mạng — IP, NAT, DHCP, IPv6, firewall](#8-tầng-mạng--ip-nat-dhcp-ipv6-firewall)
9. [Tầng liên kết và vật lý — Ethernet, ARP, Wi-Fi](#9-tầng-liên-kết-và-vật-lý--ethernet-arp-wi-fi)
10. ["A day in the life" của OGK + ngân sách độ trễ, băng thông](#10-a-day-in-the-life-của-ogk--ngân-sách-độ-trễ-băng-thông)
11. [Bài lab Wireshark](#11-bài-lab-wireshark)
12. [Bảng tổng hợp tính năng ↔ tầng ↔ slide](#12-bảng-tổng-hợp)

---

## 1. Mô hình phân tầng và vị trí các thành phần OGK

Internet dùng chồng giao thức 5 tầng; mô hình tham chiếu ISO/OSI có 7 tầng, thêm **Presentation** và **Session** mà trong Internet "do ứng dụng tự lo" `[1-71]`, `[1-86]`. Phân tầng giúp ta thay một tầng mà không ảnh hưởng tầng khác `[1-70]` — đúng tinh thần kiến trúc Hexagonal ở phần mềm.

| OSI | TCP/IP (5 tầng) | Thành phần / giao thức trong OGK | PDU |
|-----|-----------------|----------------------------------|-----|
| 7 Application | Application | REST API (HTTP), Dashboard (HTML/HTMX), WebSocket lệnh khẩn, **DNS proxy**, giao thức IPC named pipe | message |
| 6 Presentation | *(trong Application)* | JSON + **JCS canonicalization**, gzip, base64 lịch 7×48, UTF-8, **dịch VI/EN + định dạng ngày/số theo locale**, **TLS** (mã hóa — thường được xếp ở đây hoặc "giữa" 4 và 7) | — |
| 5 Session | *(trong Application)* | Phiên đăng nhập phụ huynh (cookie), phiên WebSocket, access/refresh token, TLS session resumption | — |
| 4 Transport | Transport | **TCP** (HTTPS/WSS tới :443), **UDP** (DNS :53), TCP (DNS khi TC=1) | segment / datagram |
| 3 Network | Network | IPv4/IPv6, NAT ở router nhà, ICMP, Windows Defender Firewall (lọc theo IP/port/chương trình) | datagram (packet) |
| 2 Data link | Link | Ethernet II / IEEE 802.11 (Wi-Fi), ARP, VLAN (tùy chọn ở lab) | frame |
| 1 Physical | Physical | Cáp xoắn đôi Cat5e/6, sóng 2.4/5 GHz | bit |

**Điểm hay để vấn đáp:** OGK là một ứng dụng *tầng 7* nhưng **can thiệp có chủ đích vào tầng 7 của ứng dụng khác** (DNS của trình duyệt) và **dựa vào tầng 3–4** (firewall chặn cổng 53/853) để không bị vượt qua. Đây là ví dụ về "middlebox" chạy ngay trên host `[4-88]`.

## 2. Đóng gói (encapsulation): một heartbeat đi qua từng tầng

Slide `[1-72]`…`[1-76]` minh họa đóng gói như búp bê Matryoshka: message → segment → datagram → frame. Ta làm điều đó **bằng số thật** cho 1 heartbeat (agent → server, kết nối đã mở sẵn, HTTP/2 qua TLS 1.3, Wi-Fi WPA2).

```
 ┌──────────────────────────── 802.11 frame ─────────────────────────────────────────────┐
 │MAC hdr 24-30B│CCMP 8B│LLC/SNAP 8B│┌────────────── IPv4 datagram ──────────────────┐│MIC 8B│FCS 4B│
 │              │       │           ││IP hdr 20B│┌────────── TCP segment ──────────┐ ││      │      │
 │              │       │           ││          ││TCP hdr 20B│┌─ TLS record ──────┐│ ││      │      │
 │              │       │           ││          ││(Windows    ││hdr 5B│ ciphertext ││ ││      │      │
 │              │       │           ││          ││ không bật  ││      │ = HTTP/2   ││ ││      │      │
 │              │       │           ││          ││ timestamps)││      │ frames +1B ││ ││      │      │
 │              │       │           ││          ││            ││      │ +tag 16B   ││ ││      │      │
 └──────────────────────────────────────────────────────────────────────────────────────┘
```

| Tầng | Thành phần | Byte | Ghi chú |
|------|-----------|------|---------|
| Ứng dụng | JSON body heartbeat | ~250 | xem payload ở [02 §6.1](02_ARCHITECTURE.md) |
| Ứng dụng | HTTP/2 HEADERS frame (9 B header + HPACK) | ~9 + 316 | Từ request thứ 2, HPACK dùng **bảng động** → `:method POST`, `:path /api/v1/heartbeat` và các trường khác chỉ còn ≈ 11 B chỉ mục. **Riêng `authorization` thì không:** thư viện `h2` bên dưới `httpx` gửi nó ở dạng *never-indexed*, nên nguyên token bearer (≈ 367 ký tự, ≈ 301 B sau mã Huffman) lặp lại ở mọi request (đo với `h2` 4.4.1, xem bên dưới) |
| Ứng dụng | HTTP/2 DATA frame header | 9 | |
| Bảo mật | TLS 1.3 record: header 5 + content-type 1 + AEAD tag 16 | 22 | AES-128-GCM / ChaCha20-Poly1305 |
| Giao vận | TCP header | 20 | Thêm 12 B nếu bật timestamps (Linux mặc định bật, Windows mặc định tắt) |
| Mạng | IPv4 header | 20 | Protocol = 6 (TCP), TTL = 128 (Windows) |
| Liên kết | Ethernet II: 14 header + 4 FCS | 18 | Wi-Fi: ~24–30 MAC + 8 LLC/SNAP + 16 CCMP + 4 FCS ≈ 54 |
| **Tổng** | | **≈ 665 (Ethernet) / ≈ 700 (Wi-Fi)** | Hiệu suất "payload hữu ích" ≈ 250/665 ≈ **38%** |

(Máy một hồ sơ. Trên máy dùng chung cho nhiều trẻ, thân heartbeat tăng thêm 42 B cho mỗi hồ sơ ở mỗi chiều, xem §10.3.)

**Vì sao token không bao giờ được nén.** Nếu một bí mật dùng chung ngữ cảnh nén với dữ liệu mà kẻ tấn công tác động được, kích thước header sau khi nén sẽ làm lộ bí mật đó qua từng lần đoán (tấn công CRIME vào nén TLS, và cùng ý tưởng đó với HPACK). Vì vậy HTTP/2 cho phép bên gửi đánh dấu một trường là *never-indexed* (RFC 7541 §6.2.3), và `h2` mặc định làm vậy với `authorization` và `proxy-authorization`. Cái giá là ≈ 290 B cho mỗi request có xác thực (heartbeat, events, `GET /policy`); làm mới token không gửi token bearer nên không bị ảnh hưởng. Số đo: ba heartbeat trên cùng một kết nối cho khối HPACK 393, 316 và 316 B; nếu token được đưa vào bảng chỉ mục thì sẽ là 392, 11 và 11 B. Dù sao access token cũng đổi mỗi 15 phút, nên đưa vào bảng chỉ mục cũng chỉ tiết kiệm được giữa hai lần làm mới. Lab L11 kiểm con số 316 B trên bản bắt gói.

**So sánh với HTTP/1.1 không keep-alive** (cách làm ngây thơ với `requests.post()` mỗi phút):

| | HTTP/2 keep-alive (chọn) | HTTP/1.1 mở kết nối mới mỗi lần |
|--|--------------------------|--------------------------------|
| Bắt tay | 0 RTT (đã có kết nối) | TCP 3-way handshake **1 RTT** `[3-104]` + TLS 1.3 **1 RTT** `[2-56]` |
| Byte bắt tay | 0 | SYN/SYN-ACK/ACK ~ 3 × 66 B + ClientHello ~ 300 B + ServerHello+Certificate+Verify+Finished ~ 1.5–4 KB + đóng FIN ×4 |
| Header HTTP | ~316 B (HPACK: ≈ 11 B chỉ mục + token never-indexed) | ~600–700 B text lặp lại mỗi lần (riêng token đã 374 B) |
| Mỗi heartbeat | ≈ 1.2 KB (req + resp + ACK) | ≈ 4.3–6.3 KB |
| Một ngày (1 440 lần) | **≈ 1.7 MB** | ≈ 6–9 MB |
| CPU | Chỉ mã hóa đối xứng | Thêm ECDHE + kiểm chữ ký chứng chỉ mỗi phút |
| TIME_WAIT ở server | Không | 1 440 socket/ngày/agent ở trạng thái TIME_WAIT `[3-106]` |

→ Đây là lý do kỹ thuật cho yêu cầu "nhanh chóng, tiết kiệm tài nguyên": **tái sử dụng kết nối** (persistent HTTP `[2-25]`).

## 3. Tầng ứng dụng I — HTTP, HTTP/2, cookie, conditional GET

### 3.1 Kiến trúc client–server và ai là "client"

OGK theo mô hình **client–server** `[2-5]`. Điều quan trọng: *máy trẻ luôn là client*, kể cả khi server cần "đẩy" lệnh xuống. Lý do nằm ở tầng mạng (NAT, §8.2): server không thể mở kết nối vào máy trẻ.

### 3.2 Thông điệp HTTP và mã trạng thái

Request/response có dòng khởi đầu, header, body `[2-26]`…`[2-30]`. OGK dùng mã trạng thái có nghĩa (không trả 200 cho mọi thứ):

| Mã | Dùng khi | Hành vi agent |
|----|---------|---------------|
| 200 / 201 / 202 / 204 | Thành công | — |
| **304 Not Modified** | `GET /policy` với `If-None-Match` trùng | Giữ policy cache, không tải lại |
| 401 | Access token hết hạn | Gọi `/token/refresh` rồi thử lại 1 lần |
| 401 `invalid_refresh` | Refresh token lạ / hết hạn / bị dùng lại (S7) / thiết bị đã bị thu hồi | **Không** thử lại: thiết bị phải ghép đôi lại |
| 403 `device_mismatch` | Heartbeat có `device_id` khác thiết bị trong token | Lỗi lập trình ở agent: ghi log, không gửi lại cùng nội dung |
| 404 | Không sở hữu tài nguyên (thay vì 403) | — (chống dò ID) |
| 404 / 409 / 410 (ghép đôi) | Mã không tồn tại / đã dùng / hết hạn (`enroll_code_not_found` / `enroll_code_used` / `enroll_code_expired`) | Hiện thông báo cho phụ huynh |
| 409 `profile_limit` (+ `limit`) / `device_idle` | Thêm trẻ vào máy đã ghép đôi: máy đã có 3 trẻ / máy không còn trẻ nào (T-110). Mã chưa bị dùng | Hiện thông báo, không tự thử lại. `device_idle`: ghép đôi lại máy |
| 404 `no_policy` | `GET /policy` khi trẻ chưa có policy | Không xảy ra nếu agent làm theo heartbeat (`latest_policy_version: 0` thì không tải) |
| 401 `not_authenticated` | API phụ huynh khi không có `__Host-ogk_sid`, hoặc `__Host-ogk_sid` không tồn tại hay đã hết hạn | Dashboard: chuyển tới trang đăng nhập |
| 401 `invalid_credentials` | Đăng nhập sai mật khẩu, email không tồn tại hoặc tài khoản không phải phụ huynh (cùng body, cùng thời gian Argon2) | Dashboard: hiện lỗi |
| 403 `csrf_failed` | Thao tác ghi của phụ huynh thiếu `X-CSRF-Token` đúng, hoặc `Origin` ≠ `OGK_PUBLIC_ORIGIN` | Dashboard: tải lại trang |
| 423 `account_locked` | Sai mật khẩu 5 lần liên tiếp → khóa 15 phút, theo tài khoản hoặc theo email không tồn tại; sai mã TOTP hoặc mã khôi phục 5 lần liên tiếp cũng khóa bước mã như vậy, với bộ đếm riêng (T-099); lần sai thứ 5 đã trả 423 | Chờ `Retry-After`; không bao giờ tự thử lại |
| 401 `mfa_code_invalid` | Bước mã khi đăng nhập: mã sai hoặc đã dùng (T-099) | Dashboard: hiện lỗi, nhập mã kế tiếp |
| 401 `mfa_session_expired` | Bước mã khi không còn lượt chờ: quá 5 phút, đã dùng, hoặc mật khẩu vừa được đặt lại hoặc đổi (T-099, T-114) | Dashboard: về bước mật khẩu |
| 403 `wrong_password` / `mfa_code_invalid` | Đang đăng nhập, nhập lại mật khẩu hoặc mã để đổi TOTP, hoặc mật khẩu hiện tại để đổi mật khẩu, mà sai; là 403 vì 401 nghĩa là "đã đăng xuất" (T-099, T-114) | Dashboard: hiện lỗi, giữ phiên |
| 400 `signup_link_invalid` / `reset_link_invalid` | Link đăng ký hoặc đặt lại mật khẩu không tồn tại, đã dùng, đã hết hạn hoặc sai định dạng: một mã chung cho mọi trường hợp (T-085) | Trang: đề nghị yêu cầu link mới; không tự gửi lại |
| 503 `server_busy` (+ `Retry-After: 5`) | Đăng nhập, xác nhận đăng ký/đặt lại, đổi mật khẩu, hoặc đổi TOTP có nhập lại mật khẩu, khi đã có 16 lượt băm mật khẩu đang chờ (T-085 D6, T-099, T-114) | Chờ `Retry-After` cộng jitter; không tự gửi lại |
| 409 `child_limit` / `consent_outdated` | Đã có 10 trẻ / phụ huynh đồng ý với bản thông báo quyền riêng tư cũ | Dashboard: hiện thông báo / hiện lại bản thông báo |
| 409 `totp_already_enabled` / `totp_not_enabled` / `totp_setup_expired` | TOTP đang bật / đang tắt / phiên này không có lượt thiết lập nào trong 10 phút qua (T-099) | Dashboard: tải lại trang bảo mật / thiết lập lại từ đầu; không tự gửi lại |
| 409 `policy_conflict` (+ `current_version`) | `PUT /children/{cid}/policy` có `base_version` không phải mới nhất và nội dung khác bản đang áp dụng: tab khác đã lưu trước; hoặc `POST /children/{cid}/preset` có `base_version` cũ (T-032) | Dashboard: tải lại cài đặt (retry sau khi mất 200 không phải conflict: nhận 200 `changed:false`) |
| 422 `nt6_protected` | Luật `block`/`limit` của phụ huynh cho một domain trong danh sách NT6 hoặc domain con của nó (T-032) | Dashboard: giải thích trang này luôn được phép; không thử lại |
| 409 `rule_limit_reached` | Thêm luật riêng vượt 500 domain / 200 ứng dụng, hoặc vượt giới hạn của định dạng có chữ ký (T-032) | Dashboard: hiện giới hạn; không thử lại |
| 400 `invalid_gzip` | `POST /events:batch` với luồng gzip hỏng (sai CRC, bị cắt, thừa byte) | Lỗi lập trình ở agent: không gửi lại đúng các byte đó |
| 413 `batch_too_large` / `payload_too_large` | Lô sự kiện quá lớn: hơn 500 sự kiện, hoặc body gzip quá 512 KiB sau khi giải nén (`batch_too_large`); hoặc body của bất kỳ request nào quá 256 KiB trên đường truyền (Caddy và `BodySizeLimit` của ứng dụng, `payload_too_large`, trả trước khi xác thực). Lô thô chỉ chạm 256 KiB trong trường hợp xấu nhất (500 sự kiện với subject 253 ký tự ≈ 270 KB); gzip loại bỏ trường hợp này | Chia đôi lô |
| 415 `unsupported_encoding` / `unsupported_media_type` | `POST /events:batch` có `Content-Encoding` khác `gzip` / `identity`, hoặc `Content-Type` khác `application/json` | Lỗi lập trình ở agent: gửi JSON thuần hoặc gzip với `application/json` |
| 422 | Sai lược đồ (trường lạ). Với `POST /events:batch` cả lô bị từ chối, không lưu gì; `errors[].loc` (`["body", "events", <i>, …]`) chỉ ra dòng hỏng | Ghi log lỗi, bỏ sự kiện hỏng. *Hiện sync client gửi lại đúng lô đó (việc tiếp theo của SV-Client, T-014)* |
| 429 | Vượt rate limit (`/enroll`: 5/phút/IP; `POST /devices/{did}/profiles`: 5/phút/thiết bị; heartbeat: 12/phút/thiết bị, burst 6; `GET /policy`: 6/phút/thiết bị, burst 3; `POST /events:batch`: 10/phút/thiết bị, burst 10, và mã `event_quota_exceeded` khi một lô làm một máy vượt 60 000 sự kiện được nhận trong ngày UTC (lô chỉ gồm `eid` đã lưu thì vẫn nhận 200), `Retry-After` tới nửa đêm; `/auth/login`: 10/phút/IP; API phụ huynh: 300/phút/IP trước khi đọc body, sau đó 60/phút theo phiên; client IPv6 tính theo /64) | Tôn trọng header `Retry-After` (+ jitter); request bị 429 không tiêu mã/token, và không làm cạn bucket. *Hiện chỉ phía gọi `/enroll` làm vậy; sync client biến mọi 429 khác thành `sync_offline` và dùng backoff riêng (khoảng 1, 2, 4 s). Tôn trọng `Retry-After` ở `GET /policy`, heartbeat và `POST /events:batch` là việc tiếp theo của SV-Client (T-014): xả một outbox dài sẽ gặp 429 sau 10 lô, rồi backoff tăng tới 50–60 s thay vì 6 s như server yêu cầu.* |
| 5xx | Lỗi server (OGK trả problem+json `internal_error`; 502/504 của Caddy thì body không phải JSON) | Backoff lũy thừa + jitter, giữ outbox |

### 3.3 Conditional GET cho chính sách

Slide `[2-48]` mô tả *conditional GET*: client gửi `If-Modified-Since`, server trả `304` nếu không đổi. OGK dùng biến thể mạnh hơn là **ETag**:

```http
GET /api/v1/policy?child_id=0192aaa1-0000-7000-8000-00000000a001 HTTP/2
authorization: Bearer eyJ…
if-none-match: "0192aaa1-0000-7000-8000-00000000a001:v41"

HTTP/2 304
etag: "0192aaa1-0000-7000-8000-00000000a001:v41"
```

`ETag` mang id của trẻ khi request có `?child_id=`, vì một máy có thể giữ policy của nhiều trẻ (T-084): `"v5"` trần của một trẻ không bao giờ được khớp với phiên bản 5 của trẻ khác. Agent có một hồ sơ vẫn gọi `GET /policy` không kèm `child_id` và gửi `If-None-Match: "v41"`; server trả đúng dạng đó (`etag: "v41"`) nên 304 vẫn khớp (xem spec T-012, quyết định Q6). Hai dạng không bao giờ khớp nhau. Server kiểm tra trẻ có được gắn với máy **trước** khi so `If-None-Match`: trẻ không được gắn luôn nhận 404 (`no_policy`), kể cả khi `If-None-Match` là `*` hay khớp, nên 304 không lộ phiên bản của trẻ khác.

Kết hợp với `policy_version` trong heartbeat, agent gần như **không bao giờ tải policy thừa** (policy không có danh sách ≈ 0,9 KB; từ T-032 policy của trẻ 6–11 mang theo catalog: ≈ 19 KB với 250 dòng, ≈ 0,16 MB ở mức trần của server, xem §10.6).

### 3.4 Cookie và trạng thái phiên phụ huynh

HTTP không lưu trạng thái; cookie tạo "phiên" `[2-32]`…`[2-35]`. Dashboard OGK dùng cookie phiên **chỉ để xác thực**, không theo dõi (khác hẳn cookie bên thứ ba quảng cáo ở `[2-36]`…`[2-40]` — liên hệ GDPR `[2-41]`):

```
Set-Cookie: __Host-ogk_sid=<256-bit ngẫu nhiên>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200
```

| Thuộc tính | Chống gì |
|-----------|---------|
| Tiền tố `__Host-` (T-124) | Trình duyệt chỉ nhận cookie này khi có `Secure`, `Path=/`, không có `Domain` và đến qua kênh an toàn → subdomain khác hoặc HTTP thường không cài được phiên giả |
| `HttpOnly` | JavaScript (XSS) không đọc được cookie |
| `Secure` | Không bao giờ gửi qua HTTP thường |
| `SameSite=Lax` | Trình duyệt không gửi cookie trong POST từ site khác → giảm CSRF (vẫn dùng thêm CSRF token) |
| `Max-Age=43200` | 12 giờ; server cũng lưu `expires_at` và hủy khi logout |

Tên cũ `ogk_sid` (trước T-124) không còn được đọc; khi đăng nhập, đăng ký xong hoặc đăng xuất, server gửi thêm `Set-Cookie: ogk_sid=; …; Max-Age=0` để trình duyệt xóa nó.

Server chỉ lưu **băm** của session id → lộ DB cũng không chiếm được phiên.

Trước khi đăng nhập chưa có phiên (T-050): `GET /login` đặt cookie `__Host-ogk_pre` (nonce ngẫu nhiên, `Secure; HttpOnly; SameSite=Strict; Path=/`, `Max-Age=3600`), và trang gửi một token gắn với cookie đó trong `X-CSRF-Token`; `POST` còn phải có `Origin` = `OGK_PUBLIC_ORIGIN`. Cả hai được kiểm trước khi đọc body. Đăng nhập luôn phát một `__Host-ogk_sid` **mới** (cookie trình duyệt đã có không bao giờ được dùng lại, nên không có session fixation) và xóa `__Host-ogk_pre`. Sau khi đăng nhập, `GET /api/v1/auth/session` trả cho dashboard token CSRF dùng cho mọi thao tác ghi.

Khi tài khoản bật TOTP (T-099), HTTP không trạng thái `[2-32]`…`[2-35]` nên bước "đã đúng mật khẩu, còn thiếu mã" cũng cần một cookie: `__Host-ogk_mfa` (`Secure; HttpOnly; SameSite=Strict; Path=/`, `Max-Age=300`). Tiền tố `__Host-` buộc cookie phải có `Secure`, `Path=/` và không có `Domain`, nên một subdomain không ghi đè được nó. Đây không phải phiên: gửi giá trị đó trong `__Host-ogk_sid` vẫn nhận 401. Nhập đúng mã thì server phát `__Host-ogk_sid` với id **mới** và xóa cookie chờ.

### 3.4b Đa ngôn ngữ dưới góc độ HTTP (content negotiation)

- Trình duyệt gửi `Accept-Language: en-US,en;q=0.9,vi;q=0.8`; server chọn ngôn ngữ theo trọng số `q` khi phụ huynh chưa chọn → **thương lượng nội dung** bằng header request `[2-26]`, `[2-27]`.
- Response ghi `Content-Language: en` và `Vary: Accept-Language, Cookie` → **web cache** `[2-42]`…`[2-48]` biết cùng URL có nhiều bản, không trả nhầm bản tiếng Việt cho người dùng tiếng Anh.
- Thông báo chặn đi trên dây dưới dạng **mã** (`"reason_code":"budget_exhausted"`, 18 B) thay vì câu đã dịch (~100 B UTF-8, ký tự có dấu như "ữ" = `e1 bb af` chiếm 3 byte) → nhỏ hơn và mỗi người xem tự dịch theo ngôn ngữ của mình.
- Mã hóa ký tự, định dạng ngày/số theo ngôn ngữ là việc của **tầng Trình diễn (OSI 6)**, trong Internet do ứng dụng làm `[1-86]`. Chi tiết: [`08_I18N.md`](08_I18N.md).

Số liệu đo thực tế từ server (`apps/server/tests/web/test_network_lab_t058.py`, T-058, chạy với `OGK_ENV=dev`, đo ở `?lang=vi`):

| Phép đo | Nội dung | Kích thước UTF-8 | Nhận xét |
|---------|----------|------------------|----------|
| Mã trên dây (OSI 6) | `{"reason_code":"budget_exhausted"}` | 34 B (34 ký tự ASCII) | Nhỏ hơn 2,26× so với câu tiếng Việt đã dịch |
| Câu dịch EN / VI | `reason.budget_exhausted_no_minutes` | EN: 55 B (55 ký tự) · VI: 77 B (58 ký tự) | Dấu tiếng Việt tốn thêm 19 byte UTF-8 |
| Đổi một phần HTML (phong cách HTMX, dùng `fetch`, chỉ trang demo) — Lịch | `GET /web/demo/schedule?lang=vi` vs `POST` | 130 832 B vs 128 902 B (EN: 130 833 B vs 128 947 B) | Chỉ giảm ≈ 1,5% (−1 930 B) vì lưới 7×48 chiếm gần hết trang; không tải lại CSS/JS |
| Đổi một phần HTML (phong cách HTMX, dùng `fetch`, chỉ trang demo) — Luật | `GET /web/demo/rules?lang=vi` vs `POST` | 18 449 B vs 16 507 B (EN: 17 670 B vs 15 793 B) | Giảm ≈ 10,5% (−1 942 B) vì phần bảng luật chiếm phần lớn trang; không tải lại CSS/JS |

Trên dashboard thật (sau T-104), hai trang Lịch và Luật không đổi mảnh HTML mà gửi JSON tới API (`schedule_grid.js`, `rules_page.js`): trang Lịch gửi ≈ 211 B JSON và nhận lại 28 B rồi hiện thông báo "đã lưu" tại chỗ (xem §10.10), còn trang Luật tải lại trang sau khi API trả về — nhỏ hơn rất nhiều so với gửi lại mảnh HTML hàng chục KB.

### 3.5 HTTP/2 và vì sao chưa dùng HTTP/3 cho agent

- **HTTP/2** `[2-49]`…`[2-52]`: nhiều stream trên 1 kết nối TCP, chia khung (frame), nén header HPACK, giảm HOL blocking ở tầng HTTP. Agent gửi heartbeat, events, refresh token *song song* trên 1 kết nối.
- **Hạn chế**: mất 1 segment TCP vẫn chặn mọi stream (HOL ở tầng TCP) `[2-53]`.
- **HTTP/3 / QUIC** `[2-54]`…`[2-57]`, `[3-143]`…`[3-145]`: chạy trên UDP, bắt tay transport + TLS gộp 1 RTT (0-RTT khi nối lại), không HOL giữa stream.
  - **Dashboard** (điện thoại 4G hay mất gói): bật HTTP/3 ở Caddy — trình duyệt tự nâng cấp qua header `Alt-Svc`.
  - **Agent**: giữ HTTP/2 vì (1) mạng trường học thường chặn UDP/443, (2) thư viện QUIC Python (`aioquic`) kém trưởng thành hơn, (3) traffic agent rất nhỏ nên HOL hiếm khi xảy ra. Đây là quyết định "đủ tốt", có thể thay sau nhờ Port `HttpTransport`.

## 4. Tầng ứng dụng II — WebSocket cho lệnh khẩn

### 4.1 Bài toán

Yêu cầu: lệnh khẩn hiệu lực **≤ 5 s**. HTTP là *pull* (client hỏi, server trả lời). Các lựa chọn:

| Kỹ thuật | Độ trễ | Tốn tài nguyên | Nhận xét |
|---------|--------|---------------|----------|
| Polling 5 s | ≤ 5 s | 17 280 request/ngày | Lãng phí, vẫn sát ngưỡng |
| Long-polling | ~RTT | 1 request treo, mở lại sau mỗi lệnh/timeout | Ổn, phức tạp phía proxy |
| Server-Sent Events | ~RTT | 1 kết nối HTTP mở | Chỉ một chiều server→client; tốt nếu không cần gửi ngược |
| **WebSocket** (chọn) | ~½ RTT | 1 kết nối TCP, ping ~10 B | Hai chiều, frame nhỏ, chuẩn RFC 6455 |

### 4.2 Bắt tay nâng cấp (Upgrade) — chạy trên HTTP/1.1

```http
GET /ws/agent HTTP/1.1
Host: ogk.lan
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
Authorization: Bearer eyJ…

HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
```

`Accept = base64(SHA1(Key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))` — chứng minh server thực sự hiểu WebSocket (không phải cache trả nhầm). Sau dòng `101`, **cùng kết nối TCP đó** chuyển sang khung WebSocket: đây là ví dụ đẹp về việc tầng ứng dụng "đổi giao thức" mà tầng giao vận không hề biết.

### 4.3 Khung WebSocket

```
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
+-+-+-+-+-------+-+-------------+-------------------------------+
|F|R|R|R| opcode|M| Payload len |    Extended payload length    |
|I|S|S|S|  (4)  |A|     (7)     |       (16/64 bit nếu 126/127) |
|N|V|V|V|       |S|             |                               |
+-+-+-+-+-------+-+-------------+-------------------------------+
|  Masking key (32 bit, chỉ client→server)  |  Payload ...       |
+-------------------------------------------+-------------------+
opcode: 0x1 text · 0x2 binary · 0x8 close · 0x9 ping · 0xA pong
```

- Lệnh `add_minutes` ~ 300 B JSON → header 4 B (len 126 + 16 bit) phía server.
- **Ping** client→server: 2 B header + 4 B mask + 4 B payload (id ngẫu nhiên) = **10 B** (+22 TLS +20 TCP +20 IP +18 Ethernet ≈ 90 B trên dây); pong của server 6 B (≈ 86 B). Một lệnh `add_minutes` ≈ 430 B JSON (đo được: `lock` 412 B, ≤ 0,5 KB với `actor_display` 64 ký tự).
- Vì sao client phải *mask*? Để kẻ tấn công không chèn được byte trông như HTTP request vào proxy trung gian (tấn công cache poisoning) — một bài học về *middlebox* `[4-88]`.

### 4.4 Giữ kết nối sống: ping 25 s

TCP keepalive của Windows mặc định **2 giờ** → quá chậm để (a) phát hiện server chết, (b) giữ ánh xạ NAT (router gia đình có thể xóa ánh xạ TCP nhàn rỗi sau vài phút; CGNAT của nhà mạng còn ngắn hơn). Do đó dùng ping tầng ứng dụng mỗi **25 s**, timeout pong **20 s** → phát hiện đứt trong ≤ 45 s, reconnect backoff 1→30 s.

Chi phí: 3 456 ping/ngày × (86 + 82 + ACK 54) B ≈ **0.75 MB/ngày**.

Phía server cũng ping: mặc định Uvicorn ping mỗi **20 s**, thêm khoảng **0,95 MB/ngày** mỗi máy và làm hỏng G6. Vì vậy server chạy với `--ws-ping-interval 120 --ws-ping-timeout 20` (khoảng 0,15 MB/ngày): agent đã ping 25 s để giữ NAT, ping của server chỉ để phát hiện agent chết, trong khoảng 140 s. `--ws-max-size 16384` giới hạn frame (lệnh khoảng 0,5 KB, agent không bao giờ gửi dữ liệu).

### 4.5 Ack ở tầng ứng dụng

TCP đảm bảo byte tới *socket* của agent, **không** đảm bảo agent đã *thực thi* lệnh (agent có thể crash ngay sau khi nhận). Vì vậy mỗi lệnh có `cmd_id`, agent `POST /commands/{id}/ack` sau khi thực thi; chưa ack thì lệnh vẫn nằm trong `pending_commands` của heartbeat → **end-to-end argument**: độ tin cậy phải đảm bảo ở đầu cuối, không chỉ ở tầng dưới (liên hệ rdt `[3-40]`…`[3-67]`: sender giữ bản sao cho tới khi nhận ACK).

**`deprovision` (T-094)** là lệnh hệ thống không lưu trong bảng `command`: server ký nó từ dòng `device_removal`, cùng các byte cho đến `not_after`, rồi heartbeat kế tiếp cấp cho nó `cmd_id` mới. Push qua WS sau `DELETE …/profiles/{cid}`, lượt gửi lại khi kết nối và heartbeat là ba đường cho một lần giao ít nhất một lần; bản trùng trong 5 phút chỉ là replay vô hại với kho id đã dùng của agent, và mất ack chỉ tốn thêm một lần giao. Đây lại là rdt: `cmd_id` là số thứ tự, hết hạn là timeout `[3-40]`…`[3-67]`. Ack đóng lần gỡ; `done` cuối cùng của một máy không còn trẻ nào thì thu hồi máy và đóng socket của nó bằng `4403`. Bị từ chối với mã khác `expired`, hoặc lệnh hết hạn mà không được trả lời dù đã có heartbeat mang nó đi, thì lần thử sau chờ 1 giờ (đi theo heartbeat đã có jitter, nên không dồn cục); không có quy tắc này thì agent bỏ lệnh trong im lặng sẽ nhận lệnh mới mỗi 5 phút, ≈ 0.6 MB/ngày (WS sống) đến 3.4 MB/ngày (WS đứt). Bản thân `DELETE` có hiệu quả idempotent: gửi lại sau khi mất `204` nhận `404`, dashboard hiểu là "đã gỡ rồi" (T-095).

**`purge` (T-046)** dùng cùng cách giao lệnh, từ dòng `history_purge` của nó: đẩy qua WS ngay sau lần commit đầu của `DELETE …/children/{cid}/data` (202 `{devices}`), phát lại khi kết nối, và qua heartbeat, nơi nó đứng sau `deprovision` và trước các lệnh đã lưu. Cùng các byte cho tới `not_after`, sau đó là `cmd_id` mới, và chờ 1 giờ sau khi bị từ chối. Khác với `deprovision`, lệnh `purge` hết hạn mà không được trả lời thì được tạo lại ở heartbeat kế tiếp: dòng của nó còn đóng việc upload của trẻ đó từ máy đó, nên mất một ack `done` không được giữ việc upload bị đóng suốt một giờ. Cái giá chỉ rơi vào agent bỏ lệnh mà không trả lời: khi đó mỗi heartbeat đều mang một lệnh, ≈ 0,56 MB/ngày (WS sống) tới 3,3 MB/ngày (WS chết). Cho tới khi máy ack `done`, các dòng upload của trẻ đó quay về trong `rejected` và agent bỏ chúng, nên không có bão gửi lại. Server xóa sự kiện của trẻ theo lô 5 000 dòng sau khi đẩy lệnh, mỗi lô một transaction ngắn, để request của các gia đình khác không phải chờ sau một lệnh xóa dài (SQLite chờ khóa ghi tối đa 5 s).

## 5. Tầng ứng dụng III — DNS proxy lọc web

### 5.1 DNS là gì và OGK đứng ở đâu

DNS là cơ sở dữ liệu phân tán, phân cấp: root → TLD → authoritative `[2-71]`…`[2-74]`. Host gửi truy vấn tới **local DNS server** `[2-75]`, máy này hỏi đệ quy/lặp `[2-76]`, `[2-77]` và cache kết quả theo TTL `[2-78]`.

OGK chèn một **DNS forwarder có lọc** ngay trên máy trẻ:

```mermaid
flowchart LR
  B["Trình duyệt / app"] -->|"UDP 127.0.0.1:53"| W["Windows DNS Client<br/>(Dnscache, có cache)"]
  W -->|"UDP 127.0.0.1:53 / [::1]:53"| P["OGK DnsGuard<br/>(forwarder + filter + cache)"]
  P -->|"được phép: UDP 53 / DoT 853"| R["Local DNS server<br/>(router hoặc resolver nhà trường)"]
  R -->|"iterative"| Root["Root / TLD / Authoritative"]
  P -. "bị chặn: trả 0.0.0.0 TTL 60<br/>+ báo tray lý do" .-> W
```

### 5.2 Định dạng thông điệp DNS ở mức byte

Thông điệp truy vấn và trả lời cùng định dạng `[2-80]`, `[2-81]`: header 12 byte + question + answer + authority + additional.

**Truy vấn `www.example.com` kiểu A** (33 byte, đã kiểm chứng bằng `dnslib`):

```
1a 2b             ID = 0x1a2b (ngẫu nhiên, để ghép cặp hỏi–đáp)
01 00             Flags: QR=0 (query) OPCODE=0 RD=1 (yêu cầu đệ quy)
00 01             QDCOUNT = 1
00 00 00 00 00 00 ANCOUNT = NSCOUNT = ARCOUNT = 0
03 77 77 77       nhãn "www"     (độ dài 3)
07 65 78 61 6d 70 6c 65   nhãn "example" (độ dài 7)
03 63 6f 6d       nhãn "com"
00                nhãn gốc (kết thúc tên)
00 01             QTYPE  = A
00 01             QCLASS = IN
```

**Trả lời "bị chặn" bằng 0.0.0.0** (49 byte):

```
1a 2b 81 80  00 01 00 01 00 00 00 00      QR=1 RD=1 RA=1 RCODE=0, ANCOUNT=1
…(question giống trên)…
c0 0c             NAME = con trỏ nén → offset 12 (tên trong question)
00 01 00 01       TYPE A, CLASS IN
00 00 00 3c       TTL = 60 giây
00 04 00 00 00 00 RDLENGTH = 4, RDATA = 0.0.0.0
```

Con trỏ nén `0xC00C` (2 bit đầu = 11) là kỹ thuật tiết kiệm byte: thay vì lặp lại 17 byte tên miền.

**NXDOMAIN** thì flags = `81 83` (RCODE = 3) và ANCOUNT = 0.

### 5.3 Chọn cách trả lời khi chặn — phân tích dưới góc độ nhiều tầng

| Cách | Trình duyệt thấy gì | Ưu | Nhược |
|------|--------------------|----|-------|
| NXDOMAIN | "Không tìm thấy trang" | Đúng chuẩn | Giống lỗi mạng → **vi phạm NT4** nếu không kèm thông báo; Windows cache âm theo SOA |
| Trả IP trang chặn nội bộ (vd 127.0.0.2 chạy web "trang bị chặn") | Với HTTP: trang giải thích. Với **HTTPS**: lỗi chứng chỉ (tên không khớp), với miền **HSTS preload**: không cho bỏ qua | Đẹp với HTTP | >95% web là HTTPS → gần như vô dụng; muốn "đẹp" phải cài CA giả → **MITM, phạm danh mục cấm về đọc nội dung** |
| **0.0.0.0 / `::` TTL 60 + thông báo tray** (chọn) | Kết nối thất bại ngay lập tức (không chờ timeout) | Nhanh, không cần MITM; tray hiện *"Trang example-game.test bị chặn vì thuộc nhóm Trò chơi, do Mẹ đặt"* | Thông báo nằm ở tray, không trong tab trình duyệt |

**Vì sao TTL = 60 s?** Windows DNS Client cache bản ghi theo TTL. Nếu trả TTL 1 ngày, khi phụ huynh *mở chặn*, máy trẻ vẫn dùng kết quả cũ cả ngày → vi phạm F4.2 (≤ 60 s). Thêm nữa, khi policy đổi, agent gọi `DnsFlushResolverCache()` (dnsapi.dll) để xóa cache ngay.

**Chống spam thông báo:** một trang web gọi hàng chục miền con → DnsGuard gom thông báo theo eTLD+1, tối đa 1 toast / miền / 5 phút.

### 5.4 Khớp tên miền và mọi miền con

Yêu cầu: chặn `example-game.test` thì chặn cả `a.b.example-game.test`. Cấu trúc dữ liệu: **trie nhãn đảo ngược** `test → example-game → *`.

```python
class SuffixTrie:
    """Tra cứu O(số nhãn) ≈ O(1); 100 000 miền tốn ~10–20 MB."""

    def __init__(self) -> None:
        self.root: dict = {}

    def add(self, domain: str, value: "DomainRule") -> None:
        node = self.root
        for label in reversed(domain.lower().rstrip(".").split(".")):
            node = node.setdefault(label, {})
        node["$"] = value

    def longest_match(self, qname: str) -> "DomainRule | None":
        node, best = self.root, None
        for label in reversed(qname.lower().rstrip(".").split(".")):
            node = node.get(label)
            if node is None:
                break
            best = node.get("$", best)
        return best  # luật cụ thể nhất thắng: allow "school.example" thắng block "example"
```

**Liên hệ bài giảng:** đây chính là **longest prefix matching** của bảng chuyển tiếp router `[4-18]`…`[4-20]`, chỉ khác là khớp *hậu tố tên miền* (từ phải sang trái) thay vì *tiền tố địa chỉ IP* (từ trái sang phải). Router dùng TCAM để tra trong 1 chu kỳ; ta dùng trie trong RAM.

**`subject` của sự kiện `domain_query`** là tên miền có thể đăng ký **eTLD+1** (registrable domain) theo Public Suffix List — ví dụ `bai-tap.hoc.edu.vn` → `hoc.edu.vn` (vì `edu.vn` là public suffix); còn sự kiện `blocked_domain` giữ nguyên hậu tố quy tắc chặn khớp với luật. Agent tính eTLD+1 hoàn toàn ngoại tuyến bằng bộ khớp riêng trên bản chụp public-suffix cục bộ (`data/public_suffix_snapshot.dat` hoặc bản đặt trong thư mục dữ liệu của agent; Mozilla Public Suffix List, giấy phép MPL-2.0, cập nhật thủ công và không bao giờ tải qua mạng lúc chạy).

### 5.5 SafeSearch bằng DNS

Các công cụ tìm kiếm cung cấp tên miền "an toàn" — chỉ cần trả về **CNAME**:

| Truy vấn | Trả lời tổng hợp |
|---------|-----------------|
| `www.google.com`, `www.google.com.vn` | `CNAME forcesafesearch.google.com` + bản ghi A/AAAA của nó |
| `www.bing.com` | `CNAME strict.bing.com` |
| `www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com` | `CNAME restrict.youtube.com` (hoặc `restrictmoderate`) |
| `duckduckgo.com` | `CNAME safe.duckduckgo.com` |

DnsGuard tự phân giải đích (không hard-code IP vì có thể thay đổi), dựng phản hồi gồm **2 RR** (CNAME + A) trong ANSWER. Kiểm chứng: `nslookup www.google.com 127.0.0.1` → thấy `forcesafesearch.google.com`.

### 5.6 UDP, TCP, EDNS0 và phân mảnh

- DNS dùng **UDP** vì truy vấn nhỏ, 1 RTT, không cần bắt tay `[2-14]`, `[3-28]`.
- Phản hồi > giới hạn UDP → server đặt cờ **TC=1**, client hỏi lại qua **TCP** (khung tin = 2 byte độ dài + thông điệp). **DnsGuard phải nghe cả UDP và TCP cổng 53**, và khi upstream trả TC thì chuyển sang TCP.
- **EDNS0**: quảng bá bộ đệm UDP **1 232 byte** (khuyến nghị DNS Flag Day 2020) để tránh **phân mảnh IP** — mảnh IP hay bị firewall loại bỏ và là vector đầu độc cache.
- Độ tin cậy ở tầng ứng dụng: UDP không có ACK, DnsGuard tự **timeout + retry** (800 ms → 1.6 s → chuyển resolver dự phòng) — chính là ý tưởng rdt 3.0 với timer `[3-67]`.

### 5.7 Bảo mật DNS

| Mối đe dọa | Tầng | Biện pháp của DnsGuard |
|-----------|------|----------------------|
| Giả mạo/đầu độc phản hồi (đoán ID 16 bit + cổng) | 7/4 | **ID ngẫu nhiên** (`secrets.randbits(16)`) + **cổng nguồn ngẫu nhiên** cho mỗi truy vấn upstream; kiểm tra question trong phản hồi khớp truy vấn |
| Rò rỉ truy vấn của trẻ trên đường truyền (Confidentiality) | 7 | **DoT 853** đã được hiện thực thành cài đặt cục bộ `dot_mode` (mặc định `off`, `opportunistic`, `strict`) kèm pin SPKI; chỉ đi tới các địa chỉ resolver mà proxy vốn đã dùng làm upstream. Mỗi chế độ bảo vệ gì và giới hạn của nó: §5.7.1 |
| Qua DoT, biện pháp "cổng nguồn ngẫu nhiên" không còn | 4 | Một kết nối TCP chỉ có một cổng nguồn, nên khả năng chống giả mạo đến từ **TLS** (và các kiểm tra phản hồi: ID, question), không đến từ việc ngẫu nhiên hóa cổng |
| DDoS vào DNS `[2-83]` | — | Proxy chỉ nghe loopback, không mở ra LAN → không thành open resolver/khuếch đại |
| Trẻ tự đổi DNS | 3 | Tài khoản Standard không đổi được cấu hình adapter |
| DNS hard-code trong app (vd `8.8.8.8`) | 3/4 | Firewall chặn UDP/TCP 53 cho các chương trình trong danh sách và chặn UDP/TCP 853 tới các địa chỉ ngoài loopback. Chế độ DoT `strict` có thể mở ngoại lệ TCP cho một địa chỉ resolver (§5.7.1). |
| **DoH** (DNS trong HTTPS 443 — không thể phân biệt bằng cổng) | 7 | (1) canary `use-application-dns.net` → NXDOMAIN (Firefox tự tắt DoH); (2) registry policy Chrome/Edge `DnsOverHttpsMode=off`, Firefox `DNSOverHTTPS.Enabled=false`; (3) chặn qua DNS các miền endpoint DoH đã biết (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`…); (4) firewall chặn IP của các endpoint này ở 443 |
| IPv6 bỏ qua lọc (DNS nhận qua RA/RDNSS, DHCPv6) | 3 | Đặt DNS IPv6 của mọi adapter = `::1`; DnsGuard nghe `[::1]:53`; chặn trả `::` cho AAAA |
| "Smart multi-homed name resolution" của Windows hỏi song song mọi adapter | 7 | Đặt DNS loopback trên **tất cả** adapter; bật policy `DisableSmartNameResolution` |
| VPN/proxy | 3/7 | AppGuard nhóm "VPN/Proxy"; chặn miền nhà cung cấp VPN |
| Truy cập trực tiếp bằng IP | 3 | Ngoài phạm vi (ghi rõ trong báo cáo); có thể bổ sung firewall theo dải IP |

#### Các giới hạn đã biết (kết quả đo thực tế)

Các phép thử được chạy trên máy thử nghiệm Windows 10 vào ngày 2026-11-30 khi agent đang chạy (`doh-apply`, 20 luật firewall và 13 giá trị policy trong registry cấp máy), dưới cả quyền Administrator và tài khoản trẻ em chuẩn (Standard). Các luật cổng 53 cho bản `SysWOW64` của `nslookup.exe`, `curl.exe` và `powershell.exe` được thêm sau lần đo này (2026-12-08): 20 luật nói trên chưa gồm chúng, và chúng chưa được đo trên VM.

| Cách vượt rào | OGK làm gì | Kết quả đo trên Windows 10 |
|---------------|------------|----------------------------|
| Policy DoH của trình duyệt (Chrome, Edge, Brave, Firefox) | Ghi policy cấp máy trong registry: `DnsOverHttpsMode="off"` và `BuiltInDnsClientEnabled=0` (Chrome/Edge/Brave); `DNSOverHTTPS\Enabled=0` và `Locked=1` (Firefox); `doh-restore` khôi phục lại giá trị cũ | **Đã áp dụng, chưa đo tác dụng trong trình duyệt** (13 giá trị policy đã ghi và đọc lại; tài khoản Standard không sửa được policy cấp máy và không tạo được khoá policy trong `HKCU`; chưa kiểm tra `edge://policy` và hành vi trình duyệt) |
| DoH theo tên miền và theo địa chỉ IP trong danh sách | Canary `use-application-dns.net` trả `NXDOMAIN`; `DohHostFilter` chặn 5 tên miền nhà cung cấp đi kèm cùng mọi miền con về `0.0.0.0` / `::` kèm `reason="domain_blocked"` và `set_by="OGK"` (NT4); 10 luật firewall chiều ra (`OGK block DoH <host> <TCP\|UDP> 443`) chặn các địa chỉ IPv4/IPv6 trong danh sách | **Đã chặn** (`curl` truy vấn DoH qua Cloudflare thất bại trong khi HTTPS thường vẫn hoạt động; tài khoản Standard không xóa được các luật firewall `OGK block ...`) |
| DoT (cổng 853) | Hai luật firewall chiều ra (`OGK block DoT TCP 853`, `OGK block DoT UDP 853`) chặn cổng đích 853 cho mọi chương trình tới mọi địa chỉ ngoài loopback trong cấu hình đã đo | **Đã chặn** (kết nối thử TCP tới `1.1.1.1:853` và `9.9.9.9:853` đều bị chặn) |
| DNS hard-code (`:53`) từ các chương trình đã biết | Luật firewall chặn UDP/TCP 53 chiều ra theo từng chương trình (`OGK block DNS <exe> <TCP\|UDP> 53`) cho Chrome, Edge, Firefox, Brave, và cho `nslookup.exe`, `curl.exe`, `powershell.exe` ở `System32` và `SysWOW64`, nếu có trên máy, có loại trừ rõ loopback (`127.0.0.0/8` và `::1`) | **Đã chặn** (`nslookup 8.8.8.8` và `Resolve-DnsName -Server 8.8.8.8` bị chặn; `nslookup` qua `127.0.0.1` và `::1` thành công; các bản `SysWOW64` chưa được đo) |
| DNS hard-code (`:53`) từ cùng công cụ đó chạy từ đường dẫn khác (bản sao, đổi tên, đường dẫn trong WinSxS, `powershell_ise.exe`, PowerShell 7) | Không bị chặn bởi luật theo đường dẫn ở P1; luật cổng 53 toàn cục (luật 4b, chặn mọi đích trừ loopback và upstream hiện tại) chưa được xây dựng | **Không bị chặn** (đã đo với bản sao: bản sao `nslookup.exe` vẫn hỏi được `8.8.8.8:53`; các đường dẫn còn lại chưa đo và không có luật nào nêu tên chúng) |
| Policy proxy của trình duyệt | Policy cấp máy mặc định đặt `ProxySettings` thành `{"ProxyMode":"direct"}` (Chrome/Edge/Brave) và `Proxy\Mode="none"` kèm `Locked=1` (Firefox); đặt `allow_proxy = true` trong `config.toml` sẽ trả 5 thiết lập proxy về giá trị có trước OGK (xóa nếu trước đó không có); các giá trị DNS của OGK vẫn giữ | **Chưa kiểm chứng trên giao diện trình duyệt** (việc ghi registry, gỡ 5 giá trị khi `allow_proxy = true` và khôi phục hoàn toàn bằng `doh-restore` đã kiểm chứng trên Windows 10; trang UI trình duyệt chưa kiểm chứng) |
| DoH riêng của Windows | Các adapter mạng được trỏ về `127.0.0.1` và `::1`; policy `DnsClient` của Windows chưa xử lý (P2) | **Chưa đo** (chưa xử lý) |
| Ứng dụng VPN và proxy | Nhóm `vpn_proxy` của AppGuard và danh mục DNS `vpn` thuộc P2; hiện chưa xử lý | **Không bị chặn** (chưa xử lý) |
| Adapter mạng ảo (virtual adapter) | Adapter mới được `DnsConfigModule` trỏ về loopback (`127.0.0.1` / `::1`) trong vòng 30 s; cờ thông báo tray `virtual_adapter` chưa xây dựng (P2) | **Chưa đo** |
| Tài khoản Admin, Safe Mode, live USB, mạng khác, truy cập IP trực tiếp / tự chạy resolver, Tor, ECH | Ngoài phạm vi của ứng dụng đồng hành chạy ở user-space trên tài khoản trẻ em Standard không dùng driver nhân hay giải mã TLS (mục cấm 2 và 4) | **Không bị chặn** (ngoài phạm vi; trên tài khoản Standard, việc đổi DNS của adapter và các lệnh `sc query`/`stop`/`config`/`delete` lên service phát triển đều bị từ chối với lỗi "Access is denied") |

### 5.7.1 DNS-over-TLS tới resolver upstream (T-064)

DoT (RFC 7858) gói truy vấn DNS upstream của proxy trong TLS trên cổng TCP 853. Nó chỉ bảo vệ **chặng agent → resolver**: bản thân resolver vẫn thấy mọi câu hỏi. Cài đặt nằm trong `config.toml` cục bộ (`dot_mode`, `dot_server`, `dot_pin_sha256`), nên không đổi policy đã ký và không đổi giao thức với server. DoT chỉ che phần chữ của câu hỏi DNS. IP đích, SNI của các kết nối TLS của chính trẻ, thời điểm, lượng dữ liệu và việc có một phiên DoT tới resolver vẫn nhìn thấy được. `strict` và cài đặt DoT không hợp lệ có thể cắt **toàn bộ** DNS thông thường của trẻ (xem các giới hạn bên dưới); cả hai là lựa chọn tự nguyện do phụ huynh hoặc quản trị viên đặt trong `config.toml`, không bao giờ là mặc định.

| Chế độ | Bảo vệ gì | Khi lỗi | Kẻ tấn công vẫn làm được gì |
|---|---|---|---|
| `off` (mặc định) | không thêm gì; vẫn UDP/53 như hiện nay (TCP/53 khi `TC=1`) | — | đọc và giả mạo truy vấn upstream trên đường truyền |
| `opportunistic` | các câu hỏi trước **kẻ quan sát thụ động** (thử DoT trước, theo từng địa chỉ) | quay về UDP/53 tới cùng địa chỉ, nhớ "không có DoT" trong 10 phút, đếm `dot_fallback` | không xác thực resolver: chặn cổng 853 là ép được truy vấn dạng rõ (hạ cấp), và kẻ man-in-the-middle chủ động có thể kết thúc TLS bằng chứng chỉ bất kỳ rồi giả mạo câu trả lời |
| `strict` | câu hỏi và câu trả lời trước **kẻ tấn công chủ động**, nhưng chỉ với một resolver (`dot_server`) mà phụ huynh đã ghim khóa qua kênh tin cậy (SHA-256 của SPKI, một hoặc hai pin để đổi khóa được); pin được kiểm tra **trước byte DNS đầu tiên** | `SERVFAIL` với tên thông thường; **không bao giờ dùng cổng 53** | không đọc hay giả mạo được lưu lượng tới resolver đã ghim; vẫn chặn được nó (khi đó tên của trẻ bị lỗi: đây là từ chối dịch vụ, không phải rò rỉ) |

Tên NT6 trong `strict` (server OGK và các miền khẩn cấp) thử DoT đã ghim trước và, khi DoT lỗi **bất kỳ kiểu nào** (vắng mặt, không tới được, lỗi bắt tay, lệch pin), quay về dạng rõ qua danh sách upstream hiện tại; việc quay về này được đếm bằng `dot_nt6_fallback`. Lý do: (a) lệch pin là dấu hiệu bình thường của việc di chuyển mạng (hai mạng nhà đều có thể dùng router `192.168.1.1` với khóa khác nhau) và trẻ không được mất đường tới server hay truy cập khẩn cấp; (b) danh sách chỉ gồm host của server OGK, các miền khẩn cấp và cổng trường nếu bản cài đặt cung cấp danh sách riêng của nó, nên truy vấn dạng rõ không để lộ tên thông thường nào của trẻ; tuy vậy nó vẫn cho người quan sát trên đường truyền biết rằng gia đình này dùng OGK, ở host server nào, và cổng trường nào, vào thời điểm đó, dù không có kết nối nào theo sau, nên đây là một chi phí được nêu rõ chứ không phải "không lộ gì"; (c) câu trả lời dạng rõ bị giả mạo không thể mạo danh server, vì kết nối của chính agent tới server được thiết kế để xác thực bằng khóa server đã ghim (T-053). Liên kết agent-server đã ghim đó là một **phụ thuộc, chưa phải bảo vệ đã được kiểm chứng**: client đồng bộ chưa được hiện thực trong bản checkout này, nên lý do (c) chỉ đúng khi T-053 và client đã có và đã được kiểm thử. Tên thông thường không bao giờ đi đường này. "Resolver của chính gia đình" là một **quy tắc triển khai** (phụ huynh trỏ máy tới resolver do mình kiểm soát và ghim nó); mã chỉ bảo đảm DoT đi tới các địa chỉ đã có trong danh sách upstream (T-031), không bao giờ tới resolver công cộng cài sẵn.

Chi phí của DoT (RFC 7766, 8310, 8467):

| Tầng | Hạng mục | Chi phí |
|---|---|---|
| 7 | Thông điệp DNS | giữ nguyên thông điệp, thêm tiền tố độ dài 2 byte (RFC 7766) |
| 7 | Padding | padding EDNS(0) cho truy vấn tới bội số của 128 byte (RFC 8467): độ dài chính xác của tên chỉ được che **trong một nhóm 128 byte**; các truy vấn cùng nhóm có cùng kích thước, các truy vấn khác nhóm vẫn khác kích thước, nên kích thước không trở nên không phân biệt được. Phần này chỉ áp dụng cho **truy vấn**: câu trả lời lặp lại câu hỏi, còn padding cho câu trả lời (RFC 8467 §4.1, khối 468 byte) là việc của resolver (server lab không padding), nên người quan sát đọc kích thước record vẫn ước lượng được độ dài tên từ các câu trả lời |
| 6/5 | TLS record | mỗi record có header 5 byte và tag AEAD 16 byte; TLS 1.3 thêm 1 byte loại nội dung bên trong, TLS 1.2 AES-GCM thêm nonce tường minh 8 byte; vài chục byte cho mỗi thông điệp |
| 4 | Kết nối mới (đường đã đo) | mỗi kết nối mới chạy bắt tay TLS đầy đủ (không dùng lại phiên): 1 RTT TCP `[3-104]`, rồi một RTT TLS `[2-56]` trước byte DNS đầu tiên; không gửi dữ liệu 0-RTT |
| 4 | Tùy chọn của giao thức (không phải đường đã đo) | bắt tay đầy đủ TLS 1.2 cần 2 RTT TLS, còn nối lại phiên rút gọn của TLS 1.2 giảm xuống 1; nối lại phiên PSK của TLS 1.3 không dùng 0-RTT vẫn tốn 1 RTT (chỉ tiết kiệm việc truyền chứng chỉ và chữ ký); dữ liệu sớm 0-RTT có thể gửi truy vấn ngay ở lượt bay đầu nhưng không được bật |
| 4 | Kết nối bền vững | một kết nối cho mỗi địa chỉ, mỗi lúc một truy vấn; mỗi truy vấn sau tốn 1 RTT; kết nối rảnh được đóng trong khoảng **30 s đến 37,5 s** sau lần dùng cuối (quy tắc của ứng dụng, không phải TCP keep-alive: tác vụ dọn dẹp thức dậy mỗi idle/4 = 7,5 s; đóng kết nối `[3-106]`). Server lab ngắt client rảnh ở giây 30 trước, bằng cách hủy kết nối (không có `close_notify`), nên bản bắt gói thấy FIN/RST của server và truy vấn kế tiếp kết nối lại qua một lần thử lại do kết nối cũ, không dùng cổng 53 |
| 4 | Truy vấn đầu sau khi rảnh | phải trả chi phí thiết lập; với resolver trong LAN khoảng 1 ms mỗi RTT |

Tương tác với firewall và các giới hạn

- T-081 chặn TCP và UDP 853 tới các địa chỉ ngoài loopback. Với cấu hình `strict` hợp lệ, T-082 loại đúng một địa chỉ `dot_server` khỏi dải chặn TCP 853. UDP 853 vẫn bị chặn. Các luật DoH trên cổng 443 vẫn áp dụng nếu resolver có trong `doh_endpoints`. Chế độ `opportunistic` vẫn quay về DNS dạng rõ khi kết nối DoT bị chặn.
- Chrome, Edge, Firefox, Brave, nslookup, curl và PowerShell vẫn bị chặn khi kết nối TCP 853 tới resolver qua các đường dẫn chương trình đã được T-081 dùng cho cổng 53. Chương trình ngoài danh sách có thể kết nối trực tiếp tới địa chỉ này. Pin chỉ xác thực kết nối của agent, vì vậy gia đình cần chọn resolver mà mình tin tưởng có lọc DNS.
- Sau khi đổi `dot_mode` hoặc `dot_server`, chạy lại `doh-apply` với quyền quản trị. Nếu máy sang mạng khác dùng lại cùng một địa chỉ riêng, ngoại lệ vẫn còn cho đến khi áp dụng lại. Địa chỉ link-local không được miễn chặn. Cấu hình DoT sai hoặc địa chỉ bị từ chối giữ nguyên chặn toàn bộ cổng 853 ngoài loopback sau khi áp dụng.
- Lệnh `diagnose` chỉ đọc các luật cổng 853 đang có hiệu lực (luật TCP toàn cục, luật UDP toàn cục và các luật TCP theo từng chương trình), không thay đổi gì. `dot_exemption=ok` nghĩa là các luật đúng như `doh-apply` sẽ tạo cho cấu hình hiện tại, `mismatch` là khác đi hoặc không xác minh được, `missing` là thiếu luật đang bật, `not_strict` là chế độ không phải `strict`, và `refused` là cấu hình hoặc địa chỉ bị từ chối. Với `not_strict` và `refused`, `diagnose` vẫn đọc lại các luật và in `mismatch` nếu còn sót ngoại lệ từ lần áp dụng `strict` trước; nếu không có luật nào đang bật thì giữ nhãn `not_strict` hoặc `refused`.
- `strict` không có cache âm: khi cổng 853 bị chặn kiểu blackhole, mỗi truy vấn thông thường chờ kết nối tới 0,8 s (xếp hàng sau khóa) rồi mới `SERVFAIL`, bằng hoặc hơn lần thử lại khoảng 1 s của stub resolver Windows. Kết nối bị từ chối (RST tức thì, như trong lab với `--no-dot`) không bao giờ cho thấy điều này.
- Chặn đầu hàng (head-of-line blocking): các truy vấn dùng chung một kết nối và được trả lời lần lượt. Resolver chậm, hoặc một lần tải trang khoảng 100 truy vấn tới resolver có RTT cỡ WAN, có thể vượt ngân sách chờ hàng đợi (4,0 s); truy vấn chỉ chờ mà chưa hề lên đường truyền khi đó nhận `SERVFAIL` (`dot_busy`) ở cả hai chế độ và không bao giờ bị gửi dạng rõ, nên đợt tải cao làm giảm tính sẵn sàng chứ không làm lộ riêng tư; lần thử lại của bộ phân giải Windows thường thành công khi hàng đợi vơi. Pipelining nhiều truy vấn trên một kết nối (RFC 7766 §6.2.1.1) là cách khắc phục và nằm ngoài phạm vi.
- Giới hạn khi di chuyển của `strict`: ở mạng khác (không có `dot_server` trong danh sách upstream, hoặc khóa khác sau cùng một địa chỉ) tên thông thường nhận `SERVFAIL` cho tới khi phụ huynh đổi cài đặt; nếu máy hay di chuyển, hãy dùng `opportunistic` hoặc `off`.

Thiết kế đầy đủ, tiêu chí nghiệm thu và kế hoạch kiểm thử: `docs/specs/T-064.md`.

### 5.7b Khi DnsGuard chết thì sao?

Windows trỏ DNS về 127.0.0.1 mà không có ai nghe → mọi truy vấn lỗi → mất Internet (fail-closed). Supervisor khởi động lại module trong < 5 s; SCM khởi động lại cả service nếu tiến trình chết. Khi **gỡ cài đặt**, installer khôi phục DNS cũ (DHCP) — nếu không làm, máy sẽ "mất mạng" sau gỡ: lỗi kinh điển của các phần mềm lọc DNS.

### 5.8 Tổng hợp sự kiện `domain_query` (tiết kiệm + tối thiểu dữ liệu)

Một lần mở trang báo có thể sinh 50–150 truy vấn DNS. Gửi từng cái là lãng phí và lộ nhiều hơn mức cần (NT2). Trong mô-đun DNS, một **bộ quan sát chỉ đọc** (read-only observer) chạy **sau khi** phản hồi DNS đã được gửi đi (không bao giờ thay đổi phán quyết lọc) và gom các truy vấn hợp lệ được cho qua theo `(eTLD+1, khung giờ)`:

```
domain_query  subject=news.example  ts=02:00Z (09:00 địa phương)  duration_sec=1260  (= 21 phút có ≥1 truy vấn được phép × 60)
```

- **`subject` chỉ là tên miền có thể đăng ký (eTLD+1)** (ví dụ `news.example`, `hoc.edu.vn`), tính ngoại tuyến từ bản chụp public-suffix cục bộ (`data/public_suffix_snapshot.dat` hoặc bản đặt trong thư mục dữ liệu của agent; Mozilla Public Suffix List, giấy phép MPL-2.0, cập nhật thủ công, không bao giờ tải qua mạng lúc chạy); máy chủ OGK chỉ nhận tên miền có thể đăng ký (eTLD+1) trong `domain_query`, không nhận tên máy chủ (host name), URL, đường dẫn hay chuỗi truy vấn nào (trình phân giải DNS upstream vẫn nhận tên đầy đủ trong truy vấn được chuyển tiếp, và sự kiện `blocked_domain` giữ nguyên hậu tố quy tắc chặn khớp với luật). Agent chỉ ghi `domain_query` khi đọc được danh sách hậu tố công cộng hợp lệ; máy không có bản chụp này sẽ âm thầm không ghi nhận hoạt động trang web.
- **`duration_sec`** bằng số phút theo đồng hồ tin cậy trong khung giờ có ít nhất một truy vấn hợp lệ được cho qua cho tên miền đó nhân với 60. Phút đang dở tại thời điểm xả khung giờ bị bỏ. Nếu nhiều trang cùng có truy vấn trong cùng một phút thì mỗi trang đều tính phút đó: đây là **ước lượng hoạt động truy vấn**, không phải thời gian dùng độc quyền — ý nghĩa này được nêu rõ trong `PRIVACY.md`. Cách gom này giảm hàng nghìn truy vấn mỗi ngày xuống thường chỉ còn vài chục dòng mỗi giờ (mỗi lần xả giữ tối đa 200 tên miền riêng cho mỗi khung giờ và ngữ cảnh; các tên miền mới sau đó trong cùng khung giờ trước lần xả bị bỏ qua và chỉ đếm bằng mã log cố định, không ghi tên miền; các lần xả bổ sung như máy ngủ, đổi chính sách hay khởi động lại có thể tạo thêm dòng cùng `ts`).
- **Truy vấn được xét và phần loại trừ:** sau khi gửi phản hồi DNS, bộ quan sát chỉ xét truy vấn `A`, `AAAA` hoặc `CNAME` hợp lệ thuộc lớp `IN` đã được cho qua bộ lọc (kể cả khi máy chủ DNS trả về `NXDOMAIN` hoặc `SERVFAIL`). Không ghi nhận: các loại truy vấn khác (như `HTTPS`/`SVCB`, `PTR`/`*.arpa`, `SRV`, `TXT`), truy vấn sai định dạng (`FORMERR`, nhiều câu hỏi, opcode không phải truy vấn chuẩn, nhãn chứa dấu chấm), `*.local`, tên một nhãn, địa chỉ IP dạng chữ, tên thuộc danh sách cho phép NT6, tên đã bị chặn (chặn theo chính sách hay danh sách máy chủ DoH tạo `blocked_domain`; phản hồi chặn tổng hợp cho canary DoH không tạo `blocked_domain`), và mọi truy vấn khi cổng báo cáo đóng (phiên bị khóa, cổng khay hệ thống đóng hoặc không có thao tác người dùng trong 300 s).
- **Giới hạn nêu rõ:** truy vấn DNS mà agent thấy không phải là lượt xem trang (ứng dụng hoặc trang web có thể phát sinh truy vấn DNS khi chạy ngầm; trình duyệt có thể dùng DoH mà T-103 giai đoạn 2 không nhìn thấy nếu T-052/T-081 chưa chặn; câu trả lời nằm trong bộ đệm che mất các lần tra cứu lặp lại). T-084 đã được duyệt nhưng chưa triển khai: ở Giai đoạn 2, mọi truy vấn hợp lệ trên máy (kể cả trong phiên console của phụ huynh hoặc máy dùng chung nhiều trẻ) đều được tính cho trẻ duy nhất đang liên kết với máy đó.

**Trên máy dùng chung cho nhiều trẻ (thiết kế đã duyệt ở T-084, chưa triển khai).** DNS chạy ở tầng 7 qua loopback, nên proxy chỉ thấy một câu hỏi chứ không thấy người dùng Windows, và `Dnscache` (svchost) lưu cache câu trả lời cho cả máy. Khi T-084 được triển khai, OGK sẽ áp dụng quy tắc của **hồ sơ đang dùng console** cho các truy vấn mới (một snapshot bất biến được hoán đổi, kèm xóa cache của proxy và xả cache resolver của Windows, mỗi khi đổi hồ sơ hoặc đổi quy tắc) và chỉ ghi `domain_query` khi có một trẻ đã được ánh xạ đang dùng máy, phiên không bị khóa, cổng tray đang mở và có input trong 300 s gần nhất; các truy vấn ngoài tập `A`/`AAAA`/`CNAME` lớp `IN` hợp lệ (như `HTTPS`/`SVCB`, `PTR`/`*.arpa`, `SRV`, `TXT`, truy vấn sai định dạng), `*.local`, tên một nhãn, địa chỉ IP dạng chữ, tên thuộc NT6 và tên đã bị chặn không được ghi. Khi tài khoản của phụ huynh (hoặc một danh tính chưa xác định được) đang dùng console, truy vấn sẽ được chuyển tiếp không lọc và không ghi (hiện tại ở Giai đoạn 2, hành vi nhiều hồ sơ này chưa có nên truy vấn đủ điều kiện vẫn được tính cho trẻ đang liên kết với máy). Các giới hạn chúng tôi nêu rõ: khi không có driver callout trong kernel thì `domain_query` chỉ là **xấp xỉ** (một dịch vụ hoặc chương trình do người dùng khác để chạy có thể bị gán cho trẻ đang dùng máy); việc xả cache không xóa cache riêng của trình duyệt hay một kết nối HTTP/2 hoặc QUIC đang mở; cấu hình firewall toàn máy và DoH của trình duyệt vẫn áp dụng cho tài khoản của phụ huynh. Việc gán theo từng tiến trình (ETW, `GetExtendedUdpTable`) và DNS theo từng người dùng (WFP `ALE_USER_ID`, NRPT) đã được đánh giá và bị loại: spec `docs/specs/T-084.md` D2.

### 5.9 `app_stop`, `domain_query` và quy tắc khung giờ (hợp đồng của bên tạo sự kiện, T-103)

Cả `app_stop` (thời gian tiền cảnh theo chương trình) và `domain_query` (§5.8, số phút có truy vấn theo tên miền eTLD+1) đều dùng chung **hợp đồng khung giờ**: `ts` là thời điểm bắt đầu của cửa sổ `[start, end)` theo UTC, kết thúc ở giờ UTC tròn kế tiếp **hoặc** ở nửa đêm giờ địa phương của múi giờ chính sách, tùy cái nào đến trước. Cả hai giữ trạng thái đang mở **chỉ trong RAM** với ngữ cảnh cố định (trẻ, chính sách, múi giờ), xả vào outbox khi hết khung giờ, khi dịch vụ dừng đúng quy trình, khi máy ngủ hoặc khi đổi chính sách/ngữ cảnh (riêng `app_stop` còn xả mỗi 5 phút để trang của phụ huynh chỉ chậm hơn máy vài phút; `ts` vẫn là đầu khung giờ), và hủy trạng thái đang mở khi chạy `purge` hoặc khi đồng hồ lùi. Khi phía máy chủ (T-040, T-041) được tích hợp, máy chủ xếp cả một dòng vào ngày địa phương của `ts` (`local_day(ts, tz)`), nên một dòng không bao giờ được nằm trên hai ngày: ở Asia/Kathmandu (UTC+5:45) nửa đêm địa phương là 18:15 UTC, cắt đôi một giờ UTC.

```
app_stop      subject=minecraft.exe  ts=02:00Z (09:00 địa phương)  duration_sec=2400
domain_query  subject=news.example   ts=02:00Z (09:00 địa phương)  duration_sec=420
```

| Quy tắc | Vì sao |
|---|---|
| `duration_sec`: với `app_stop` là số giây nguyên đồng hồ tính cho chương trình trong khung giờ (phần lẻ cộng sang khung kế tiếp); với `domain_query` là số phút tin cậy riêng biệt có ≥ 1 truy vấn được phép × 60 (bỏ phút đang dở khi xả; nhiều trang cùng phút đều tính phút đó) | Báo cáo cộng các dòng lại; với `app_stop` không bị trôi do làm tròn, còn với `domain_query` một phút không bao giờ bị đếm hai lần qua lần xả hay khởi động lại |
| Với `app_stop`, nhịp đo vắt qua cuối khung giờ được cắt tại đó; nếu chưa có mốc đo trước đó hoặc khoảng cách giữa hai nhịp ngắn hơn thời lượng vừa đo quá 50 ms thì đưa toàn bộ vào khung của `now`. Với cả hai loại, nếu đồng hồ lùi thì bộ đếm đang mở (và phần giây lẻ) bị bỏ | Một dòng không được nhận thời gian chưa xảy ra, cũng không mang `ts` ở tương lai (khi tích hợp T-040, máy chủ từ chối `ts` đi trước giờ máy chủ quá 10 phút) |
| Trước khi nhận giờ máy chủ lần đầu, hoặc khi chưa có chính sách đang hoạt động, máy không ghi `app_stop` lẫn `domain_query` (vẫn có thể đếm thời gian cục bộ) | Lần đồng bộ đầu có thể đặt đồng hồ lùi lại, và mọi `UsageEvent` đều cần `policy_id` |
| Giới hạn số dòng mỗi lần xả theo khung giờ và ngữ cảnh: `app_stop` tối đa 30 dòng mỗi lần xả (tối đa 29 nhãn riêng kể cả `unknown` + tối đa 1 dòng `other`); `domain_query` tối đa 200 tên miền riêng mỗi lần xả (tên miền mới sau đó trước lần xả bị bỏ qua và đếm bằng mã log cố định, không ghi tên). Các lần xả bổ sung (lần xả `app_stop` mỗi 5 phút, đổi chính sách, máy ngủ, khởi động lại) có thể tạo thêm dòng cùng `ts` | Khay giả hoặc đợt truy vấn DNS bất thường không thể làm ngập RAM hay outbox |
| Một giao dịch ghi mọi dòng của một lần xả | Dừng dịch vụ phải xong trong 3 giây của supervisor |
| Lưu lượng: mỗi dòng (`app_stop` và `domain_query`) có kích thước tương đương, ≈ 250 B JSON. Với ước lượng 1 lần xả cho mỗi khung giờ trong ngày 24 khung: `app_stop` thường 3–10 dòng/giờ, tối đa 30 dòng/lần xả (30 × 24 = 720 dòng ≈ 180 KB JSON); `domain_query` thường vài chục trang/giờ, tối đa 200 trang/lần xả (200 × 24 = 4 800 dòng ≈ 1,2 MB JSON). **Tổng cả hai loại** theo ước lượng 1 lần xả/khung giờ là 720 + 4 800 = **5 520 dòng/ngày** (≈ 1,4 MB JSON, ≈ 140 KB nếu nén gzip tỉ lệ 10:1). Lần xả mỗi 5 phút nhân phần `app_stop` lên tối đa 13 lần (12 lần xả và lúc hết khung giờ): ngày thường (5 chương trình, 6 giờ) tăng từ 30 dòng (≈ 7,5 KB) lên tối đa 390 dòng (≈ 98 KB), trường hợp xấu nhất là 9 360 + 4 800 = **14 160 dòng/ngày** (≈ 3,5 MB JSON), nên outbox 50 000 dòng giữ được khoảng 3,5 ngày ngoại tuyến xấu nhất thay vì 9. Các lần xả bổ sung (máy ngủ, đổi chính sách, khởi động lại), ngày địa phương có hơn 24 khung giờ (đổi giờ mùa hè hoặc múi giờ lệch lẻ) và các loại sự kiện khác có thể làm tổng số dòng tăng thêm | Nằm trong hạn mức 60 000 sự kiện mỗi thiết bị mỗi ngày (T-040), kể cả trường hợp xấu nhất |

Khi phía máy chủ (T-040, T-041) được tích hợp, báo cáo trên dashboard của phụ huynh chậm theo chu kỳ xả (5 phút với `app_stop`, cả khung giờ với `domain_query`), chu kỳ đồng bộ và tổng hợp của máy chủ, và có thể chậm thêm khi máy ngoại tuyến; khay của trẻ chỉ hiển thị sổ đếm cục bộ của hôm nay và không bao giờ đọc sự kiện từ máy chủ. Đổi múi giờ của chính sách sẽ xả các khung giờ đang mở; các dòng đã tải lên giữ nguyên `ts` và khi T-041 được tích hợp, máy chủ đọc dòng cũ theo múi giờ mới nhất, nên một khung giờ ghi theo múi giờ cũ có thể vắt qua ranh giới của múi giờ mới (chấp nhận).

## 6. Bảo mật kênh — TLS 1.3 và certificate pinning

TCP/UDP "trần" không mã hóa — mật khẩu đi dạng rõ `[2-16]`. TLS cung cấp **bảo mật (C), toàn vẹn (I), xác thực server** trên TCP.

### 6.1 Bắt tay TLS 1.3 (1-RTT)

```mermaid
sequenceDiagram
  participant A as Agent
  participant S as Caddy (server)
  Note over A,S: Sau TCP 3-way handshake (1 RTT)
  A->>S: ClientHello (SNI=ogk.lan, ALPN=h2,http/1.1, key_share X25519, cipher suites)
  S->>A: ServerHello (key_share) + {EncryptedExtensions, Certificate, CertificateVerify, Finished}
  Note over A: Kiểm tra chuỗi chứng chỉ + ghim SPKI
  A->>S: {Finished} + {HTTP/2 preface + request đầu tiên}
  Note over A,S: Tổng: 1 RTT TCP + 1 RTT TLS trước byte dữ liệu đầu tiên — so với QUIC chỉ 1 RTT [2-56]
```

- **ALPN** chọn `h2` cho REST; kết nối WebSocket chọn `http/1.1`.
- **SNI** đi dạng rõ → ai nghe lén vẫn biết agent đang nói với `ogk.lan` (nhưng không biết nội dung) — ECH là hướng tương lai.
- **0-RTT (early data)**: tắt cho agent vì dữ liệu 0-RTT có thể bị **phát lại** (replay) — nguy hiểm với `POST /commands/...`.

### 6.2 Certificate pinning

Trong lab dùng CA tự ký (Caddy `tls internal` hoặc `mkcert`). Agent:

1. Tin **chỉ** CA của OGK (không dùng kho CA hệ thống) — khóa CA nhúng trong bộ cài.
2. **Ghim SPKI**: so `SHA256(SubjectPublicKeyInfo)` của chứng chỉ lá với danh sách 2 giá trị (khóa hiện tại + khóa dự phòng để xoay vòng). Ghim *public key* chứ không ghim cả chứng chỉ → gia hạn chứng chỉ cùng khóa không làm agent "chết".
3. Không khớp → **từ chối**, ghi cờ `tls_pin_mismatch` vào heartbeat lần sau, tiếp tục chế độ offline.

Chống được: ARP spoofing / Wi-Fi giả mạo / proxy trường học chèn chứng chỉ (MITM) — xem §9.2.

## 7. Tầng giao vận — UDP, TCP, socket, demultiplexing

### 7.1 Các socket của hệ thống

Ứng dụng giao tiếp qua **socket** — "cánh cửa" giữa tiến trình và tầng giao vận `[2-9]`, `[2-100]`…`[2-116]`.

| Tiến trình | Socket | Loại | Định danh demux |
|-----------|--------|------|-----------------|
| ogk-service (DnsGuard) | `127.0.0.1:53`, `[::1]:53` | UDP listen | 2-tuple (IP đích, cổng đích) `[3-21]` |
| ogk-service (DnsGuard) | `127.0.0.1:53`, `[::1]:53` | TCP listen | 4-tuple cho từng kết nối `[3-23]` |
| ogk-service (DnsGuard → upstream) | `0.0.0.0:<ngẫu nhiên>` → `192.168.1.1:53` | UDP, socket mới mỗi truy vấn | cổng nguồn ngẫu nhiên = chống giả mạo |
| ogk-service (REST) | `192.168.1.23:5xxxx` → `192.168.1.10:443` | TCP (HTTP/2) | 4-tuple |
| ogk-service (WS) | `192.168.1.23:5yyyy` → `192.168.1.10:443` | TCP (HTTP/1.1→WS) | 4-tuple khác cổng nguồn |
| Caddy | `*:443` | TCP listen (+ UDP 443 cho HTTP/3) | Một socket nghe, **nhiều socket kết nối** — mỗi agent 2 socket |
| Uvicorn | `127.0.0.1:8000` | TCP listen | Chỉ Caddy kết nối được |
| ogk-tray ↔ service | `\\.\pipe\ogk` | Named pipe (không qua TCP/IP) | Tiết kiệm, có ACL Windows |

Câu hỏi vấn đáp: *"Server có 200 agent, cùng cổng 443, làm sao phân biệt?"* → TCP demultiplex theo **4-tuple** (IP nguồn, cổng nguồn, IP đích, cổng đích) `[3-23]`, `[3-24]`.

### 7.2 Vì sao DNS dùng UDP còn API dùng TCP

| Tiêu chí `[2-12]`…`[2-14]` | DNS (UDP) | API/WS (TCP) |
|---------------------------|-----------|--------------|
| Kích thước | 30–500 B | 0,3 KB – 0,2 MB (policy có đủ catalog) |
| Cần tin cậy | Mất thì hỏi lại, rẻ | Mất lệnh khóa/sự kiện là sai nghiệp vụ |
| Thứ tự | Không quan trọng | Quan trọng (stream HTTP/2) |
| Độ trễ | 1 RTT, không bắt tay | Bắt tay 1 lần, sau đó dùng lại |
| Checksum | UDP checksum 16 bit `[3-33]`…`[3-37]` (yếu) | TCP checksum + **TLS AEAD tag** (mạnh) |

### 7.3 TCP chi tiết áp dụng vào OGK

- **3-way handshake** `[3-104]` + **đóng kết nối** `[3-106]`: chỉ xảy ra khi khởi động/mất mạng nhờ keep-alive.
- **Flow control** `[3-93]`…`[3-98]`: nếu server chậm, `rwnd` nhỏ lại, agent tự chậm — không làm gì thêm. Nhưng **ứng dụng** cũng phải có "flow control": giới hạn lô 500 sự kiện, 413 thì chia đôi.
- **Congestion control** `[3-119]`…`[3-122]`: lô sự kiện 500 bản ghi ≈ 150 KB JSON (≈ 300 B mỗi sự kiện, đã đo với `ts` có micro giây: riêng bốn UUID đã 152 B) → gzip ≈ 17,6 KB (các UUID lặp lại) = 13 đoạn ở MSS 1 460, **vượt cửa sổ khởi đầu** IW10 (10 đoạn = 14,6 KB) → **2 RTT** (đợt 10 rồi 3 đoạn); receipt đầy đủ của lô đó ≈ 19,5 KB = 14 đoạn nên thêm một RTT ở chiều về. Nếu không nén, cùng lô đó cần 10 + 20 + 40 + 80 đoạn, tức **4 RTT**. *Agent chưa nén gzip (việc tiếp theo của SV-Client, T-014), nên hiện một lô đầy đi đường 4 RTT.* Với lô nhỏ hơn (≈ 400 sự kiện trở xuống, gzip ≤ 14 KB) gzip vừa IW10 và chỉ tốn 1 RTT. Đây là lý do chọn ngưỡng 500 và nén gzip.
- **Nagle + delayed ACK**: ghi nhỏ liên tiếp có thể bị trễ ~40–200 ms. Với WS lệnh khẩn đặt `TCP_NODELAY` (websockets/uvicorn mặc định đã bật).
- **RTT và timeout** `[3-86]`: `TimeoutInterval = EstimatedRTT + 4·DevRTT`. OGK đặt timeout ứng dụng cố định đủ rộng: connect 5 s, read 10 s, và *heartbeat bị coi là trễ* nếu > 3 × RTT trung bình → ghi metric.
- **Fairness** `[3-138]`…: agent dùng TCP chuẩn, lưu lượng nhỏ → không ảnh hưởng mạng gia đình.

### 7.4 Retry đúng cách — backoff lũy thừa có jitter

```python
def backoff(attempt: int, base: float = 1.0, cap: float = 30.0) -> float:
    """Full jitter: tránh mọi agent reconnect cùng lúc sau sự cố server (thundering herd)."""
    return random.uniform(0, min(cap, base * 2**attempt))
```

Liên hệ: giống tinh thần **AIMD**/tránh tắc nghẽn `[3-122]` và backoff ngẫu nhiên của CSMA `[7-62]` — giảm va chạm bằng ngẫu nhiên hóa.

## 8. Tầng mạng — IP, NAT, DHCP, IPv6, firewall

### 8.1 Địa chỉ hóa trong lab

```
Mạng gia đình/lab: 192.168.1.0/24   (địa chỉ private RFC 1918) [4-44]…[4-50]
  192.168.1.1    Router (gateway, DHCP server, DNS forwarder, NAT)
  192.168.1.10   OGK server (DHCP reservation theo MAC → IP cố định)
  192.168.1.23   Laptop của trẻ (DHCP)
  192.168.1.40   Điện thoại phụ huynh (Wi-Fi) — hoặc qua 4G từ Internet nếu server ở VPS
```

Subnet `/24`: 3 thiết bị cùng **một subnet** `[4-47]` → gói tin agent→server **không qua router** (gửi trực tiếp tới MAC server sau ARP). Nếu server ở VPS: đi qua router nhà → ISP → nhiều AS (định tuyến BGP liên miền, OSPF trong miền — Chương 5), RTT 20–80 ms.

### 8.2 NAT — vì sao agent phải chủ động kết nối

Router nhà dùng **NAT** `[4-64]`…`[4-68]`: mọi máy trong nhà ra Internet bằng 1 IP công cộng.

```
Bảng dịch NAT (khi server ở VPS 203.0.113.50)
WAN side                          LAN side
113.161.x.y : 62001   ←→   192.168.1.23 : 51544   (kết nối REST)
113.161.x.y : 62002   ←→   192.168.1.23 : 51545   (kết nối WebSocket)
```

- Gói từ ngoài vào chỉ đi được nếu **đã có ánh xạ** (do bên trong tạo ra). Server không thể "gọi" vào laptop → **agent phải mở kết nối trước và giữ nó** (WebSocket) → server đẩy lệnh qua kết nối đó. Đây là pattern "outbound-only" dùng trong mọi hệ thống quản lý thiết bị thật (MDM, push notification).
- Ánh xạ hết hạn khi nhàn rỗi → **ping 25 s** (§4.4).
- NAT gây tranh cãi vì can thiệp số hiệu cổng (tầng 4) dù là thiết bị tầng 3 `[4-68]` — một ví dụ "vi phạm phân tầng" thực tế.

### 8.3 DHCP và cấu hình DNS

Khi laptop vào mạng, **DHCP DORA** (Discover → Offer → Request → ACK) `[4-52]`…`[4-57]` cấp: IP, mask, gateway **và DNS server** (option 6). Mặc định DNS = router → trẻ đi thẳng ra ngoài. OGK:

- Đặt DNS **tĩnh** = `127.0.0.1` / `::1` trên mọi adapter (giữ IP động từ DHCP): `Set-DnsClientServerAddress -InterfaceIndex N -ServerAddresses 127.0.0.1,::1`.
- Đọc lại DNS do DHCP cấp (`GetAdaptersAddresses`) làm **upstream** cho DnsGuard → không cần cấu hình tay, hoạt động ở cả nhà lẫn trường.
- Server nên có **DHCP reservation** để IP không đổi; agent truy cập bằng tên (`ogk.lan`) — DnsGuard luôn cho phép tên server (NT6-like allowlist).

### 8.4 IPv6

Nhiều nhà mạng Việt Nam đã cấp IPv6. Máy dual-stack nhận DNS IPv6 qua RA (RDNSS) hoặc DHCPv6 → **bỏ qua hoàn toàn** bộ lọc nếu chỉ cấu hình IPv4. Đã xử lý ở §5.7. Ở server, rate limit tính một client IPv6 theo /64 của nó, vì một nhà có thể dùng bất kỳ địa chỉ nào trong prefix của mình (T-050). Datagram IPv6 `[4-70]` header cố định 40 B, không phân mảnh tại router → PMTUD càng quan trọng.

### 8.5 Định dạng IPv4 và các trường liên quan

`[4-43]`: OGK quan tâm **Protocol** (6 = TCP, 17 = UDP — firewall dựa vào đây), **TTL** (traceroute để chẩn đoán đường tới VPS), **Total length / DF** (tránh phân mảnh DNS), **Header checksum** (chỉ bảo vệ header; dữ liệu do TCP/TLS lo).

### 8.6 Firewall host — "match + action"

Windows Defender Firewall (dựa trên Windows Filtering Platform) hoạt động theo mô hình **match + action** giống *generalized forwarding* `[4-80]`…`[4-87]` (OpenFlow: khớp trường header → hành động, có bộ đếm thống kê). OGK cần các luật:

| # | Match | Action | Mục đích |
|---|-------|--------|---------|
| 1 | Outbound, UDP/TCP remote port 53 + 853, **app ≠ ogk-service.exe** | Block | Chặn app hard-code DNS (`8.8.8.8`) và DNS-over-TLS |
| 2 | Outbound, TCP 443 tới IP endpoint DoH đã biết | Block | Chặn DoH |
| 3 | Inbound mọi cổng tới ogk-service | Block | Service không nghe gì ra LAN (chỉ loopback) |

**Bẫy thường gặp:** trong Windows Defender Firewall, khi một gói khớp cả luật *Allow* lẫn *Block* thì **Block thắng** (khác với ACL "khớp đầu tiên" của router hay OpenFlow "ưu tiên cao nhất thắng" `[4-81]`). Vì vậy không thể viết "Allow cho service + Block cho tất cả" bằng 2 luật thường. Hai cách làm đúng:

- **WFP (Windows Filtering Platform) trực tiếp**: tạo sub-layer riêng của OGK với 2 filter có *trọng số* — `PERMIT` khi `FWPM_CONDITION_ALE_APP_ID = ogk-service.exe` (trọng số cao) và `BLOCK` khi remote port ∈ {53, 853} (trọng số thấp). Đây chính là match+action có độ ưu tiên.
- **Đơn giản hơn cho đồ án**: luật Block với `-Program` cho từng trình duyệt/ứng dụng phổ biến (chrome.exe, msedge.exe, firefox.exe, nslookup.exe…) — kém toàn diện hơn, phải ghi rõ hạn chế trong báo cáo.

Kiểm chứng trên VM: `nslookup example.com 8.8.8.8` phải thất bại, còn `nslookup example.com 127.0.0.1` thành công.

### 8.7 ICMP và chẩn đoán

`ping`, `tracert`, `Test-NetConnection ogk.lan -Port 443` là bộ công cụ đầu tiên khi agent báo offline. Trong báo cáo nên có ảnh `tracert` tới VPS và giải thích từng hop (TTL hết hạn → ICMP Time Exceeded).

### 8.8 Quản lý mạng

Chương 5 nói về SNMP/NETCONF `[5-107]`…`[5-109]` — giao thức quản lý thiết bị mạng. OGK có "phiên bản ứng dụng" của ý tưởng này: **heartbeat** ≈ SNMP *trap/poll* trạng thái, `/metrics` ≈ MIB đọc chỉ số, **policy đã ký có version** ≈ cấu hình khai báo kiểu NETCONF/YANG (đẩy cấu hình mong muốn, thiết bị tự hội tụ). Đây là cách so sánh rất "ăn điểm" khi vấn đáp.

## 9. Tầng liên kết và vật lý — Ethernet, ARP, Wi-Fi

### 9.1 Ethernet và ARP

Khung Ethernet `[6-57]`, `[6-58]`: preamble 8 B, MAC đích 6, MAC nguồn 6, EtherType 2 (0x0800 IPv4, 0x86DD IPv6, 0x0806 ARP), payload 46–1 500, CRC 4.

Lần đầu agent gửi tới `192.168.1.10`, nó cần MAC của server → **ARP** `[6-44]`…`[6-47]`:

```
Who has 192.168.1.10? Tell 192.168.1.23     (broadcast ff:ff:ff:ff:ff:ff)
192.168.1.10 is at 3c:52:82:aa:bb:cc        (unicast)
```

Nếu server ở VPS: agent ARP **gateway** 192.168.1.1, không phải server — vì đích nằm ngoài subnet.

Switch tự học MAC → cổng, không cần cấu hình `[6-66]`…`[6-68]`. Ở phòng lab có thể đặt máy trẻ vào **VLAN** riêng `[6-75]`…`[6-80]` để mô phỏng mạng trường.

### 9.2 ARP spoofing và vì sao TLS pinning quan trọng

ARP không xác thực → máy khác trong LAN (vd laptop anh trai) có thể "đầu độc ARP", tự nhận là 192.168.1.10 và chặn giữa (MITM) — chính là "packet interception/sniffing" và "IP spoofing" ở `[1-62]`, `[1-63]`. Tầng 2 không tự bảo vệ được; **TLS + ghim SPKI ở tầng trên** làm kẻ tấn công không đọc (C) và không sửa (I) được gì; tệ nhất chỉ làm mất kết nối (A) → agent chuyển sang offline có kiểm soát.

### 9.3 Wi-Fi 802.11

- **CSMA/CA** `[7-59]`…`[7-62]`: không phát hiện va chạm được như Ethernet, dùng backoff ngẫu nhiên + ACK tầng liên kết; RTS/CTS giải quyết "hidden terminal". Hệ quả cho OGK: độ trễ Wi-Fi **dao động** (jitter) vài–vài chục ms; vẫn rất xa ngưỡng 5 s.
- **Khung 802.11 có 3–4 địa chỉ** `[7-71]`, `[7-72]`: AP chuyển khung không dây thành khung Ethernet ra router.
- **Association / scanning** `[7-100]`: khi laptop chuyển AP hoặc ngủ dậy, có thể nhận IP mới → kết nối TCP cũ "chết" mà không có FIN → chỉ ping tầng ứng dụng mới phát hiện → reconnect. Agent lắng nghe sự kiện đổi mạng (`NotifyIpInterfaceChange`) để reconnect ngay thay vì chờ timeout.
- **WPA2/WPA3** mã hóa *từng chặng* (laptop ↔ AP). Từ AP trở đi là dạng rõ → vẫn cần TLS *đầu-cuối*. Hai lớp bảo vệ độc lập — "defense in depth".

### 9.4 Phát hiện lỗi ở mỗi tầng

| Tầng | Cơ chế | Phát hiện được | Không chống được |
|------|--------|---------------|------------------|
| Liên kết | CRC-32 (FCS) | Lỗi bit ngẫu nhiên trên 1 chặng | Sửa có chủ đích (kẻ tấn công tính lại CRC) |
| Mạng | IPv4 header checksum | Lỗi header | Payload |
| Giao vận | Internet checksum 16 bit `[3-36]` | Một số lỗi | Nhiều lỗi bù trừ nhau `[3-37]` — "weak protection!" |
| TLS | AEAD tag 128 bit (GCM/Poly1305) | **Mọi thay đổi**, kể cả cố ý | — |
| Ứng dụng | **Chữ ký Ed25519** trên policy/lệnh | Sửa đổi ở server bị xâm nhập DB, file cache trên máy trẻ | — |

→ Bài học: *checksum* chống **lỗi**, *MAC/chữ ký* chống **kẻ tấn công**. Đây là cầu nối giữa môn Mạng và chữ **I** trong CIA.

## 10. "A day in the life" của OGK + ngân sách độ trễ, băng thông

Lấy cảm hứng từ `[6-100]`…`[6-107]` và `[7-74]`.

```mermaid
sequenceDiagram
  autonumber
  participant L as Laptop trẻ
  participant R as Router 192.168.1.1
  participant S as Server 192.168.1.10
  L->>R: DHCP Discover/Request (UDP 68→67, broadcast)
  R-->>L: DHCP Offer/ACK: IP .23, GW .1, DNS .1
  Note over L: ogk-service khởi động: DNS adapter = 127.0.0.1, upstream = .1
  L->>L: Resolve "ogk.lan" qua DnsGuard (loopback, không ra dây)
  L->>R: DnsGuard → UDP 53 query ogk.lan
  R-->>L: A 192.168.1.10
  L->>S: ARP who-has .10 (broadcast) → reply MAC
  L->>S: TCP SYN :443 → SYN-ACK → ACK (1 RTT)
  L->>S: TLS 1.3 ClientHello → ServerHello… Finished (1 RTT), pin SPKI OK
  L->>S: HTTP/2 POST /heartbeat
  S-->>L: 200 {latest_policy_version}
  L->>S: TCP + TLS (ALPN http/1.1) + GET /ws/agent Upgrade
  S-->>L: 101 Switching Protocols
  loop mỗi 25 s
    L->>S: WS ping (10 B)
    S-->>L: WS pong
  end
  Note over S: Phụ huynh bấm "Khóa ngay"
  S-->>L: WS text frame {kind: lock, sig}
  L->>L: verify Ed25519 → IPC → tray LockWorkStation()
  L->>S: HTTP/2 POST /commands/{id}/ack
```

### 10.1 Ngân sách độ trễ lệnh khẩn (yêu cầu ≤ 5 s)

Độ trễ nút = xử lý + hàng đợi + truyền + lan truyền `[1-47]`…`[1-49]`.

| Chặng | Ước tính LAN | Ước tính VPS | Ghi chú |
|-------|-------------|--------------|---------|
| Điện thoại → server (POST, kết nối có sẵn) | 5–30 ms (Wi-Fi) | 30–100 ms (4G) | |
| Server xử lý: auth, CSRF, ghi DB + audit, ký Ed25519 | 2–10 ms | 2–10 ms | Ký Ed25519 ~ 50 µs |
| Server → agent qua WS | ½ RTT ≈ 1–5 ms | 10–40 ms | Không bắt tay, kết nối sẵn |
| Agent: verify chữ ký, IPC named pipe | < 2 ms | < 2 ms | |
| Tray: `LockWorkStation()` | 50–300 ms | 50–300 ms | Hiệu ứng của Windows |
| **Tổng điển hình** | **≈ 0.1–0.4 s** | **≈ 0.2–0.5 s** | ≪ 5 s |
| Trường hợp xấu: WS đang đứt | ≤ 10 s (heartbeat nhanh 10 s) | | Ghi nhận trung thực trong báo cáo; giảm xác suất bằng ping 25 s + reconnect nhanh khi đổi mạng |
| Trường hợp xấu: WS nửa mở (ánh xạ NAT bị xóa, đổi AP Wi-Fi, máy ngủ dậy) | ≤ 45 s để ping của agent phát hiện, cộng 1–2 s reconnect; khi nối lại server gửi ngay các lệnh đang chờ | | Không đạt 5 s trong trường hợp này; `pushed: true` chỉ nghĩa là đã xếp hàng, dashboard phải dựa vào route trạng thái |
| Gỡ trẻ → `deprovision` tới máy (T-094) | ≈ 1 RTT + 2–10 ms ở server (WS sống) | ≈ 50–150 ms | WS đứt: ≤ 10 s + RTT (nhịp nhanh); WS nửa mở, hoặc lệnh hết hạn khi máy offline: ≤ 60 s sau khi máy trở lại, heartbeat đầu tiên tạo lệnh mới. Đây là dọn dữ liệu, không phải lệnh khẩn, nên áp dụng mức ≤ 60 s |
| Xóa lịch sử → `purge` tới máy (T-046) | ≈ 1 RTT + một transaction ngắn (WS sống); sự kiện bị xóa theo lô sau khi đẩy lệnh | ≈ 50–150 ms | WS chết: ≤ 10 s + RTT (nhịp nhanh); máy offline: heartbeat đầu tiên khi máy quay lại; mất ack `done`: một lệnh `purge` mới ở heartbeat kế tiếp sau `not_after`. Là việc dọn dẹp, nên áp dụng mức ≤ 60 s |

**Tính thử (để vấn đáp):** gói 400 B trên Wi-Fi 100 Mbps: d_trans = 400 × 8 / 10⁸ = **32 µs**; khoảng cách 10 m: d_prop = 10 / (2×10⁸) = **0.05 µs** → trong LAN, độ trễ do **xử lý phần mềm** chiếm gần hết, không phải đường truyền.

### 10.2 Ngân sách chính sách (≤ 60 s)

1. Phụ huynh lưu (`PUT /api/v1/children/{cid}/policy`: 1 RTT trên kết nối đang mở của dashboard; server ghi version + 1, ký và audit trong một transaction SQLite, khoảng 1 ms cộng thời gian commit). Sau commit server đẩy WS `refresh_policy` (nudge, T-044) → agent `GET /policy` ngay → **thường < 1 s**. Nudge là lệnh `refresh_policy` có chữ ký, không lưu DB, gộp tối đa một lệnh mỗi 15 s cho mỗi trẻ, nên ba lần lưu trong 15 s chỉ gửi hai nudge; lần thứ ba bị trễ tối đa 15 s, vẫn ≪ 60 s. Các route luật của T-032 (`PUT|DELETE …/domains/{suffix}`, `…/apps/by-hash/{sha256}`, `…/apps/by-name/{exe}`, `PUT …/categories/{category}`, `PUT …/safesearch`, `POST …/preset`) đi cùng đường này: 1 RTT và một transaction (≈ 1,5 ms CPU với catalog 250 dòng, ≈ 30 ms ở mức trần, trong khóa ghi SQLite) lưu nguyên một version mới.
2. Dự phòng khi WS đứt: agent gửi heartbeat mỗi **10 s** (`SyncClient`: nhịp nhanh khi kênh lệnh đứt) → thời gian chờ trung bình ≈ 5 s, tệ nhất ≈ 10 s + 1,5 RTT + thời gian truyền. Khi WS sống mà nudge bị mất thì nhịp là 50–60 s (hoặc `next_heartbeat_sec` của server, 10–300 s), nên chờ trung bình ≈ 28 s và tệ nhất ≈ 60 s + 1,5 RTT + thời gian truyền. Thời gian truyền: policy không có danh sách (≈ 1 KB) nằm gọn trong cửa sổ khởi đầu (IW10, `[3-119]`…`[3-122]`) và chỉ thêm dưới 1 ms. Từ T-032 policy của trẻ 6–11 mang theo catalog: với 250 dòng envelope ≈ 19 KB = 13 segment ở MSS 1 460, vượt IW10, nên tải mất 2 RTT thay vì 1 (server bắt đầu lại từ IW10 sau mỗi khoảng nghỉ giữa hai nhịp, `tcp_slow_start_after_idle`), tệ nhất ≈ 10,2 s sau nhịp 10 s. Ở mức trần của server (catalog 1 000 domain + 200 ứng dụng, luật riêng 500 + 200) envelope ≈ 0,16 MB ≈ 115 segment: 4 RTT slow start cộng 0,13 s ở 10 Mb/s, 1,3 s ở 1 Mb/s hoặc 5 s ở 256 kb/s. Agent cho mỗi request tổng cộng 30 s, tính cả body (`sync_api.py`), nên dưới ≈ 40 kb/s policy như vậy không bao giờ tới (việc theo dõi cho SV-Client). Giới hạn 20 000 domain của `PolicyBody` (≈ 1,7 MB) không còn đạt được qua server.
3. Nếu `GET /policy` lỗi (429, hết thời gian chờ, 5xx), agent thử lại theo backoff của riêng nó (1, 2, 4 … 50 s, có jitter; agent **không** đọc `Retry-After`); ở mỗi heartbeat agent so `latest_policy_version` với version đang áp dụng (không so với heartbeat trước), nên một lần tải hỏng sẽ được thử lại đến khi thành công. Agent đúng hiếm khi chạm giới hạn (heartbeat tối đa 1 lần/10 s, policy chỉ khi version đổi). Cho tới khi SV-Client (T-014) làm agent tôn trọng `Retry-After`, một `GET /policy` cứ lỗi sẽ được thử lại theo backoff riêng của agent (khoảng 1, 2, 4 s), nên request thứ 4 trong khoảng 8 s nhận 429; bucket đầy lại và lần thử kế tiếp thành công. Việc tải theo mức (level-triggered): dù lưu bao nhiêu lần giữa hai heartbeat, agent chỉ tải bản mới nhất, một lần.
4. API phụ huynh cho 300 request/phút theo IP trước khi đọc body, sau đó 60/phút theo phiên (T-050). Sau cùng một NAT (gia đình, trường học, CGNAT) mọi thiết bị dùng chung bucket theo IP, và bucket này được kiểm trước, nên lưu lượng lớn từ một thiết bị khác vẫn có thể làm phụ huynh đã đăng nhập phải chờ `Retry-After` giây. `PUT` idempotent: retry sau khi mất 200 nhận 200 `changed:false`, không phải lỗi. `POST /children`, `POST /enroll-codes` và `POST /devices/{did}/commands` thì không (gửi lại `add_minutes` sẽ cộng giờ hai lần): dashboard không được tự thử lại các request này. Các route luật của T-032 không có `base_version` và cũng idempotent (cùng một `PUT` hoặc `DELETE` hai lần → `changed:false`); `POST …/preset` giữ `base_version`, và retry sau khi mất 200 cũng nhận `changed:false`. Không được thử lại 422 `nt6_protected` và 409 `rule_limit_reached`. `DELETE …/children/{cid}/data` (T-046) idempotent về kết quả nhưng mỗi lần gọi lại gửi một lệnh `purge` mới tới mọi máy: dashboard không được tự thử lại request này.

### 10.3 Ngân sách băng thông một ngày (máy dùng 24 h, trường hợp xấu nhất)

| Hạng mục | Tính | MB/ngày |
|---------|------|---------|
| Heartbeat (WS sống, nhịp 50–60 s) | 1 440–1 570 × ~1.18 KB (trong đó ≈ 0,29 KB là token never-indexed, §2) | 1.7–1.85 |
| WS ping/pong của agent (25 s) | 3 456 × ~0.22 KB | 0.75 |
| Ping của server (120 s) | 720 × ~0.2 KB | 0.15 |
| Events | ~300 sự kiện × ~290 B = 90 KB thô, ≈ 11 KB gzip, cộng receipt ≈ 12 KB, nếu gửi thành vài lô lớn. Agent hiện tại gửi ở mọi vòng đồng bộ có sự kiện (≈ 150–300 request mỗi ngày × ≈ 1,2 KB header và khung + ≈ 330 B mỗi sự kiện) | < 0.1 khi gom lô; 0.28–0.46 hiện tại |
| Policy (khi đổi) | mỗi lần tải, mỗi thiết bị và hồ sơ: ≈ 1 KB khi không có danh sách; ≈ 20 KB cho trẻ 6–11 với catalog 250 dòng (T-032); ≈ 0,16 MB ở mức trần của server; các lần lưu giữa hai nhịp gộp thành một lần tải; mỗi lần gia hạn (~4 ngày) là một lần tải đầy đủ | < 0.05 (điển hình); ≈ 0,4 (20 lần sửa rời nhau, 250 dòng) |
| `deprovision` (T-094, mỗi lần gỡ) | 393 B JSON một lần (khung WS 477 B trên Ethernet, 82 % là dữ liệu), cộng ack ≈ 0.35 KB; agent chưa biết loại lệnh này từ chối bằng `unknown_kind` và nhận lại mỗi giờ: 24 × (393 B + ack) ≈ 18 KB/ngày; agent bỏ lệnh mà không trả lời thì nhận lệnh trên ≈ 6 nhịp trong 5 phút sống của nó, mỗi giờ một lần: 24 × 6 × 393 B ≈ 57 KB/ngày | < 0.06 |
| `purge` (T-046, mỗi máy mỗi lần xóa) | 387 B JSON một lần (khung WS 471 B trên Ethernet, 82 % là dữ liệu), cộng ≈ 0,35 KB ack; bị từ chối thì thử lại mỗi giờ: 24 × (471 B + ack) ≈ 20 KB/ngày; agent bỏ lệnh mà không trả lời thì nhận lệnh ở mọi heartbeat, ≈ 0,56 MB/ngày (WS sống) tới 3,3 MB/ngày (WS chết) | < 0,03 (≈ 3,3 khi bị bỏ âm thầm) |
| Làm mới token | 96 × ~0.93 KB (trên kết nối HTTP/2 sẵn có) | ≈ 0.09 |
| DNS upstream | Có cũng như không có OGK (cache còn giảm bớt) | — |
| **Tổng, WS sống** | | **≈ 2.94 MB** khi gom lô sự kiện (1 570 nhịp + ping + sự kiện + làm mới token, cùng con số với dòng 1 hồ sơ ở bảng dưới; < 3 MB mục tiêu G6, còn rất ít dư: ngày có đổi policy hoặc gỡ trẻ cộng thêm tới ≈ 0,1 MB); **≈ 3.1–3.3 MB** với cách gửi mỗi vòng hiện tại (vượt G6) |

**WS đứt.** Agent gửi heartbeat mỗi 10 s nên 8 640 × 1,18 KB ≈ **10,2 MB/ngày** chỉ riêng heartbeat; cộng sự kiện, policy và làm mới token (không có ping/pong WS) thì tổng ≈ **10,4 MB/ngày**. Tổng 2,94 MB của G6 vì vậy chỉ đúng khi WS sống; khi WS đứt kéo dài mức này bị vượt theo thiết kế và bản demo phải nói rõ. (Giới hạn heartbeat 12/phút/thiết bị, burst 6 không bị chạm: 6 nhịp mỗi phút.)

Danh sách lớn làm thay đổi dòng Policy: khoảng 15 lần tải một policy ở mức trần của server (mỗi lần ≈ 0,16 MB) trong một ngày đã đẩy tổng khi WS sống vượt G6, nên việc ít lưu là quan trọng ở đó. Caddy `encode` không giúp được agent vì agent gửi `Accept-Encoding: identity`, nên cả body đi qua đường truyền (số đo của T-020: chữ ký phủ cả body nên không thể gửi phần chênh lệch nếu không đổi giao thức).

Muốn giảm thêm: rút ngắn access token (mọi request có xác thực đều mang nguyên token: claims có `iss` và `iat` mà agent không cần, cộng hai UUID 36 ký tự), gửi heartbeat thành một khung WebSocket khi WS đang sống (không còn header HTTP), tăng ping lên 45 s nếu router cho phép, hoặc chỉ mở WS khi máy có người dùng.

**Nhiều hồ sơ trên một máy (T-084).** Máy một hồ sơ gửi heartbeat như trên, không đổi. Khi có nhiều hồ sơ, request thêm `active_child_id` và `policy_versions`, response thêm `latest_policy_versions`; mỗi hồ sơ thêm tốn 42 B ở mỗi chiều. Đo trên các payload ví dụ ở [02 §6.1](02_ARCHITECTURE.md) (JSON nén gọn, 826 B overhead truyền tải mỗi nhịp, đã gồm token never-indexed ở §2, 1 570 nhịp và 1.09 MB lưu lượng khác mỗi ngày (đã gồm 0.15 MB ping của server), 24 h trên Ethernet):

| Số hồ sơ trên máy | Request | Response | Mỗi nhịp | MB/ngày |
|---|---|---|---|---|
| 1 | 239 B | 111 B | 1.18 KB | 2.94 |
| 2 | 399 B | 221 B | 1.45 KB | 3.36 (vượt G6) |
| 3 | 441 B | 263 B | 1.53 KB | 3.49 (vượt G6) |
| 4 | 483 B | 305 B | 1.61 KB | 3.62 (vượt G6) |
| 8 | 651 B | 473 B | 1.95 KB | 4.15 (vượt G6) |

Đây là số liệu khi vận hành bình thường (1 570 nhịp mỗi ngày; 826 B gồm khung HTTP/2 kể cả token, TLS, TCP, IP, Ethernet và ACK). Ở nhịp nhanh nhất cho phép (50 s, 1 728 nhịp mỗi ngày), 1 hồ sơ cho 3.12 MB/ngày và 2 hồ sơ cho 3.59 MB/ngày. Vậy G6 chỉ đạt được với máy 1 hồ sơ khi vận hành bình thường (2.94 MB, còn rất ít dư), và chỉ khi sự kiện được gom lô; G6 không đạt ở nhịp nhanh nhất hoặc khi có từ 2 hồ sơ. Với cách gửi sự kiện mỗi vòng hiện tại thì cộng thêm 0.23–0.41 MB/ngày vào mọi dòng: 1 hồ sơ thành ≈ 3.2–3.35 MB (vượt G6). Muốn về lại dưới G6 cần agent gom lô khi gửi (việc tiếp theo của SV-Client, T-014) và ít nhất một trong các cách: rút ngắn access token, gửi heartbeat qua WS khi WS sống, ping server 300 s (`--ws-ping-interval 300`, khoảng 0.06 MB/ngày thay vì 0.15, phát hiện agent chết trong ≤ 320 s), ping agent 45 s, hoặc một heartbeat chỉ gửi `policy_versions` khi nó thay đổi (spec `docs/specs/T-084.md` D9).

### 10.4 Tài nguyên máy trẻ

| Kỹ thuật | Tiết kiệm |
|---------|-----------|
| WMI event thay vì quét tiến trình mỗi giây | CPU rảnh ≈ 0 |
| Cache SHA-256 theo `(path, size, mtime)` | Không băm lại file 100 MB mỗi lần mở game |
| DNS cache TTL trong DnsGuard | Giảm truy vấn upstream 60–80% |
| asyncio một luồng chính + 1 luồng WMI | Ít luồng, ít RAM |
| SQLite WAL, ghi theo lô mỗi 5 s | Ít I/O ổ đĩa |
| Tick đếm giờ 1 Hz bằng `monotonic()` | Không tốn CPU, không bị chỉnh giờ |

### 10.5 Ngân sách đăng nhập của phụ huynh (T-050)

Trên một kết nối HTTP/2 đang mở, một lần đăng nhập tốn 1 RTT cộng Argon2id (100–300 ms, tối đa 2 phép chạy song song) ≈ **0,15–0,4 s**. Khởi động lạnh thêm TCP + TLS + `GET /login` ≈ 3 RTT. Số byte trên Ethernet: request ≈ 366 B (68 B JSON, còn lại là header HPACK gồm cookie và `X-CSRF-Token`, header frame HTTP/2, bản ghi TLS, TCP, IP), phản hồi ≈ 280 B (`{}` cùng hai `Set-Cookie`), ≈ 0,8 KB mỗi lần đăng nhập kể cả ACK; một ngày điển hình của phụ huynh (một lần bắt tay, đăng nhập, khoảng 20 lời gọi API) ≈ 25–30 KB, không đáng kể so với lưu lượng của agent (§10.3). Trường hợp xấu: một trận đăng nhập ồ ạt từ nhiều /64 làm đầy hàng đợi Argon2; khi đã có 16 lượt chờ, đăng nhập trả 503 `server_busy` kèm `Retry-After: 5` thay vì xếp hàng không giới hạn (T-085 D6, §10.9). 423 nghĩa là chờ tối đa 900 s; 429 ở đăng nhập mang `Retry-After` ≤ 6 s.

**Có TOTP (T-099).** Đăng nhập thành ba lượt trên cùng kết nối: `POST /auth/login` (1 RTT + Argon2id), tải lại `/login` để lấy token của bước mã (1 RTT), `POST /auth/login/code` (1 RTT, không có Argon2id). Thêm **2 RTT**, tức khoảng 2 ms trên LAN hay 60 ms với RTT 30 ms; thời gian người dùng gõ mã lớn hơn nhiều. Body của bước mã là 17 byte (`{"code":"123456"}`), 30 byte với mã khôi phục; phản hồi có ba `Set-Cookie`, khoảng 240 byte trước khi nén header. Phản hồi lớn nhất là `POST /auth/totp/setup`: ≈ 6,1 KB JSON giữa Uvicorn và Caddy, trong đó đường SVG của mã QR chiếm ≈ 5,9 KB (đo bằng một tên 14 ký tự). Caddy nén lại (`encode zstd gzip`) còn ≈ 1,5 KB, tức 2 segment tới trình duyệt. Tên 32 ký tự có dấu cho ≈ 20 KB, nén còn ≈ 4,2 KB, vẫn vừa cửa sổ ban đầu ≈ 14 KB và 1 RTT; việc này chỉ xảy ra khi bật TOTP. Mỗi lần đăng nhập, TOTP thêm ≈ 2,7 KB trên Ethernet, phần lớn là trang tải lại. Cả hai `POST` đều lấy token từ cùng bucket 10/phút/IP, nên một địa chỉ công cộng có khoảng 5 lần đăng nhập hai bước mỗi phút. Giữa server và điện thoại **không có gói tin nào**: hai bên tính mã từ bí mật chung và giờ hiện tại, nên điện thoại không cần mạng, chỉ cần đồng hồ lệch không quá khoảng 30 s. Mất phản hồi 200 của bước mã: gửi lại nhận 401 `mfa_session_expired`, phụ huynh đăng nhập lại với mã kế tiếp. Mất phản hồi 200 của `POST /auth/totp/enable` hoặc `/auth/totp/recovery-codes` thì các mã khôi phục mới chưa từng hiện ra: không gửi lại, mà tạo mã mới bằng mật khẩu và mã kế tiếp.

### 10.6 Danh sách luật và preset theo tuổi (T-032)

Chín route của phụ huynh (`POST …/preset`; `PUT …/categories/{category}`; `PUT|DELETE …/domains/{suffix}`, `…/apps/by-hash/{sha256}`, `…/apps/by-name/{exe}`; `PUT …/safesearch`) mỗi route lưu **nguyên một version mới có chữ ký**. Không có thông điệp mới tới máy trẻ: heartbeat kế tiếp cho thấy `latest_policy_version` lớn hơn và agent tải bằng `GET /policy` (§3.3). Trẻ được tạo ở tuổi 6–11 có preset ngay trong v1, nên lần tải đầu tiên sau ghép đôi đã mang theo catalog.

| Thông điệp (Ethernet, kết nối HTTP/2 đang mở, ước lượng) | Payload | Trên dây | Hiệu suất |
|---|---|---|---|
| `PUT …/domains/kidsgame.example` `{"category":"games","verdict":"block"}` → `{"version":42,"changed":true}` | 38 + 29 B JSON | 211 B + 162 B + 2 ACK ≈ **0,5 KB** | ≈ 13 % |
| `GET /policy` 200, catalog 250 dòng (envelope 18 770 B, đo được) | 18,8 KB | 2 bản ghi TLS, 13 segment + 7 ACK ≈ **20,2 KB** | ≈ 93 % |
| `GET /policy` 200 ở mức trần của server (≈ 0,16 MB, ước lượng) | 0,16 MB | ≈ 115 segment ≈ **0,17 MB** | ≈ 96 % |

- **Số segment quan trọng hơn số byte:** IW10 = 14 600 B. 13 segment cần đợt gửi thứ hai (2 RTT); khoảng 115 segment cần 4 đợt (10+20+40+80) `[3-119]`…`[3-122]`. Linux đặt lại cửa sổ về IW10 sau mỗi khoảng nghỉ, và hai nhịp cách nhau 10–60 s: dùng lại kết nối tiết kiệm bắt tay `[3-104]`, không tiết kiệm slow start.
- **Nhóm thay vì danh sách:** chặn "social" là một mục ≈ 20 B trong `category_verdicts`; luật của catalog chỉ *gắn nhãn* domain (`verdict: limit` = theo nhóm).
- **Gộp tải:** ETag là version, nên mười lần lưu giữa hai nhịp chỉ tốn một lần tải bản mới nhất `[2-48]`.
- **Không nén:** agent gửi `Accept-Encoding: identity` và từ chối mọi `Content-Encoding` (chống bom giải nén). gzip sẽ đưa 18,8 KB xuống ≈ 3–5 KB (vừa IW10) (ước lượng); chữ ký phủ JCS(body), không phủ byte truyền. Cần đổi giao thức (SV-Client + SV-Server).
- **Vì sao có mức trần:** catalog giới hạn 1 000 domain + 200 ứng dụng và luật riêng của phụ huynh 500 + 200, nên body ở quanh 0,16 MB, một tài khoản không làm đầy đĩa dùng chung bằng các version, và thời hạn 30 s của agent (tính cả body) đạt được trên ≈ 40 kb/s. Ở 5 000 + 500, body ≈ 0,4 MB = 5 RTT và cần ≈ 130 kb/s.
- **Byte/ngày:** 20 lần sửa của phụ huynh ≈ 10 KB. Mỗi thiết bị: 20 lần tải rời nhau × 20 KB ≈ 0,4 MB (250 dòng).
- **Server:** một lần sửa ≈ 1,4 ms CPU với 250 dòng (sao chép, `PolicyBody` strict, JCS + Ed25519, so khác biệt audit), trong transaction ghi SQLite; mỗi version lưu nguyên body.

### 10.7 Ngân sách báo cáo cho phụ huynh (T-041)

`GET /children/{cid}/report/today` và `/report/week` là hai yêu cầu đọc của phụ huynh, thường gửi cùng lúc thành hai luồng HTTP/2 trên kết nối đang mở của dashboard `[2-49]`. Kích thước đo được (spec T-041): today ≈ 2,3 KB (10 ứng dụng, 10 trang web, 3 yêu cầu, 1 máy; tối đa ≈ 5,7 KB với 20 yêu cầu và 3 máy), week ≈ 0,35 KB; gzip còn ≈ 0,74 / 1,3 / 0,23 KB **nếu** Caddy bật `encode` (repo chưa có Caddyfile). Trên Ethernet phản hồi today ≈ 2,5 KB trong 2 đoạn TCP (hiệu suất payload ≈ 91 %); một lần xem trang (cả hai báo cáo, header yêu cầu và ACK) ≈ 3,5 KB, tức ≈ 80 KB/ngày cho một phụ huynh điển hình. Mọi body đều vừa cửa sổ khởi đầu (IW10) `[3-119]`…`[3-122]`, nên một báo cáo tốn 1 RTT cộng ≈ 10 ms xử lý ở server (vài lần đọc có chỉ mục trên `daily_rollup`, qua phiên chỉ đọc WAL không bao giờ chờ khóa ghi): ≈ 0,2 s trên 4G di động mô phỏng và ≤ 0,45 s trên 3G khi kết nối đã mở; khởi động lạnh cộng thêm DNS + TCP + TLS (3 RTT) và có thể vượt 1 s trên 3G có RTT 300 ms (HTTP/3 bớt một RTT, `[2-54]`…`[2-57]`).

`Cache-Control: no-store` giữ hoạt động của con khỏi bộ nhớ đệm của điện thoại dùng chung, nên không có ETag/304 `[2-48]`: mỗi lần xem tải lại báo cáo, và dashboard không nên tự làm mới nhanh hơn một vòng tổng hợp.

Worker điền `daily_rollup` không gửi gì trên mạng khi cơ sở dữ liệu là tệp SQLite cục bộ; với PostgreSQL ở máy khác, các lần đọc của nó thành lưu lượng app ↔ cơ sở dữ liệu (khoảng 100 B mỗi dòng sự kiện). Nó dùng chung khóa ghi duy nhất của SQLite với heartbeat và tải sự kiện: bản đầu đọc và gom sự kiện ngay trong transaction ghi nên làm một lần ghi khác chậm tới 1,7 s với 20 trẻ sau khi khởi động lại (đo được), vì vậy nay rollup đọc qua phiên chỉ đọc, gom trong một luồng riêng, nghỉ 20 ms giữa các trẻ, và chỉ lệnh DELETE + INSERT cuối cùng giữ khóa `[3-138]`. Luồng riêng không gánh được việc đọc: đổi các dòng thành đối tượng Python vẫn chạy trên event loop, và đọc một lần 270 nghìn dòng của một trẻ làm event loop đứng 0,69 s (đo được, review PR #121), mọi heartbeat và báo cáo đang chờ tiến trình đó đều bị chậm theo. Nay các dòng được đọc theo từng phần 1 000 dòng, nhường event loop sau mỗi phần, và lần đứng lâu nhất còn ≈ 60 ms (đo được, cùng dữ liệu). Sau khi khởi động lại, vòng đầu chờ 45 s để đợt bù 90 ngày không trùng lúc các agent hết backoff và kết nối lại, và các vòng giữ cửa sổ 90 ngày cho tới khi có một vòng xong mà không lỗi. Báo cáo cập nhật khoảng 5 phút một lần: thời gian dùng ứng dụng chỉ xuất hiện sau khi agent xả các dòng `app_stop`, mỗi 5 phút (T-103), nên báo cáo trễ hơn máy của con tối đa 5 phút + lần tải lên cùng heartbeat kế tiếp (≤ 60 s) + một vòng tổng hợp (≤ 5 phút).

### 10.8 Ngân sách yêu cầu của trẻ (T-048)

Nút "xin thêm giờ" hoặc "chặn nhầm" trên tray thành một `POST /api/v1/requests` từ agent trên kết nối HTTP/2 đang mở `[2-25]`, `[2-49]`. Body JSON 148 B với `more_time` (151–383 B với `wrong_block`). Frame HEADERS ≈ 320 B, vì thư viện h2 gửi `authorization` ở dạng never-indexed nên token thiết bị luôn đi nguyên văn. Tổng cộng ≈ 567 B mỗi yêu cầu trên Ethernet (hiệu suất payload ≈ 26 %), cộng một phản hồi 20 B. `eid` giúp gửi lại an toàn: bản đầu nhận 201, bản gửi lại sau khi mất phản hồi nhận 200 kèm trạng thái hiện tại, nên các lần thử lại của agent (backoff 2–60 s có jitter, tôn trọng `Retry-After`) không bao giờ tạo yêu cầu thứ hai `[3-86]`.

Dashboard của phụ huynh hỏi `GET /children/{cid}/requests` mỗi 3 s khi trang đang hiển thị: ≈ 290 B cả hai chiều mỗi lần trả 304, ≈ 6 KB/phút (§10.11). Route trả `no-store`, nên 304 có được là do script của dashboard tự giữ `ETag` và tự gửi `If-None-Match` (T-104, §10.11) `[2-48]`; thường câu trả lời là danh sách rỗng (12 B), nên tag tiết kiệm được ít. Yêu cầu hiện ra ≤ 3 s + 2 RTT sau khi bấm (≈ 3,2 s trên 4G), trong mức 5 s của NT3; kết nối lạnh của agent cộng thêm 2 RTT (TCP + TLS 1.3, `[3-104]`). Mỗi lần hỏi tốn một token trong bucket phiên của phụ huynh (60/phút), nên nhiều tab mở cùng lúc có thể làm POST quyết định bị 429: dashboard chỉ hỏi khi trang đang hiển thị.

Câu trả lời quay về dưới dạng lệnh có chữ ký trên WebSocket của agent, đẩy ngay sau commit `[4-64]`…`[4-68]`: 474 B với `add_minutes`, 481 B với `request_decided` của hệ thống, 513 B khi kèm tên phụ huynh, ≈ 597 B trên Ethernet. Từ lúc bấm tới tray ≈ 0,1–0,5 s. Khi socket đứt, lệnh chờ heartbeat kế tiếp (≤ 10 s + 1,5 RTT); socket nửa mở được phát hiện sau ≤ 45 s (ping 25 s + timeout 20 s). Cả hai trường hợp vượt 5 s nhưng vẫn nằm gọn trong thời hạn 5 phút của `add_minutes` và 12 giờ của `request_decided`. Duyệt một báo chặn nhầm còn xuất bản chính sách mới: lệnh nhắc `refresh_policy` giao nó trong < 1 s, heartbeat trong ≤ 60 s + 1,5 RTT (§10.2).

Yêu cầu không được trả lời kết thúc sau 30 phút (báo chặn nhầm sau 24 giờ) cộng tối đa một vòng quét 60 s; một lần duyệt không tới được máy sẽ có một thông báo `not_delivered` khoảng 8 phút sau (thời hạn 5 phút + 2 phút ân hạn + vòng quét). Một trẻ điển hình (3 lần xin giờ và 2 báo chặn nhầm mỗi ngày) tốn ≈ 12 KB/ngày, cộng ≈ 20 KB tải chính sách cho mỗi báo chặn nhầm được duyệt: thấp hơn nhiều so với ngân sách ngày ở §10.3. Vòng quét là một transaction ghi tối đa 500 + 500 dòng và dùng chung khóa ghi của SQLite với heartbeat, giống rollup `[3-138]`.

### 10.9 Mail đăng ký và đặt lại mật khẩu (T-085)

T-085 thêm luồng ứng dụng gửi ra ngoài duy nhất của server: SMTP submission (RFC 6409) từ Uvicorn tới một máy chủ mail, một giao thức **đẩy** (push) trong đó server OGK là *client* `[2-58]`…`[2-67]`. Bản demo dùng `smtp.gmail.com:587` với STARTTLS, bản triển khai thật dùng relay của tổ chức, còn dự phòng trong lab là một sink trên `127.0.0.1` không mã hóa. Phụ huynh không bao giờ phải chờ luồng này: `POST /auth/register` và `POST /auth/password-reset/request` trả **202** sau một RTT dù email là gì (≈ 0,37 KB request, 0,2 KB response trên một kết nối HTTP/2 đang mở). Một job nền ghi dòng link rồi chuyển mail vào hàng gửi: mỗi mail một task, tối đa 2 phiên SMTP cùng lúc, nên không job nào chờ SMTP và thời điểm mail tới không tiết lộ email nào có tài khoản.

**Một mail = một phiên** (không dùng lại, không pipelining; ước lượng, Ethernet, có TCP timestamp):

| Bước | RTT | Byte |
|---|---|---|
| Bắt tay TCP `[3-104]` + lời chào `220` (gửi khi server đã accept, nửa RTT sau ACK của ta) | 2 | ≈ 0,35 KB |
| `EHLO`, `STARTTLS` dạng rõ | 2 | ≈ 0,5 KB |
| Bắt tay TLS 1.3 `[2-56]` (chuỗi chứng chỉ ≈ 3 KB) | 1 | ≈ 4,3 KB |
| `EHLO`, `AUTH PLAIN` (initial response), `MAIL FROM`, `RCPT TO`, `DATA`, nội dung thư (đo được: 0,69–0,71 KB EN / 0,95–0,97 KB VI), `QUIT` | 7 | ≈ 2,6 KB |
| ACK, đóng kết nối `[3-106]` | — | ≈ 0,9 KB |
| **Tổng** | **≈ 12** | **≈ 9 KB** |

Hiệu suất payload ≈ 7 %: bản thân link chưa tới 1 %, còn bắt tay TLS chiếm một nửa số byte. Với RTT 40 ms, một phiên tốn ≈ 0,5 s trên mạng cộng thời gian xử lý của máy chủ mail, tổng ≈ 1–1,5 s. TLS ngầm định trên cổng 465 bỏ được hai lượt đi-về dạng rõ; dùng lại một phiên cho cả loạt mail sẽ tiết kiệm ≈ 8 RTT (TCP + lời chào 2, `EHLO`, `STARTTLS`, TLS, `EHLO`, `AUTH`, `QUIT`) và 5,5 KB mỗi mail, cùng ý tưởng với HTTP bền vững (persistent) `[2-25]`. Ở mức hạn mức (50 mail đăng ký + 100 mail đặt lại + tối đa 100 mail "mật khẩu đã được đổi" sau khi đặt lại mỗi ngày), server gửi ≈ **2,3 MB/ngày**, cỡ lưu lượng heartbeat của hai agent trong một ngày (§10.3). Đổi mật khẩu khi đang đăng nhập (T-114) thêm mỗi lần một mail ≈ 9 KB, ngoài các hạn mức này (10 lần/giờ mỗi tài khoản) và không bao giờ qua Gmail.

**Timeout và gửi lại.** Mọi thao tác socket (kết nối tới từng địa chỉ phân giải được, mỗi lần chờ trả lời) có timeout 10 s `[3-86]`; việc tra DNS tên máy chủ SMTP không có timeout riêng mà dùng timeout của resolver hệ thống (glibc: 5 s mỗi lần thử, 2 lần thử cho mỗi name server). Lỗi tạm thời (mã 4xx, mất kết nối, timeout, kết nối TLS bị đóng giữa lúc bắt tay) được gửi lại sau khoảng 1, 5 và 25 s với jitter ±20 % (§7.4), không bao giờ sau khi link đã hết hạn, kể cả khi vừa chờ xong một phiên trống. Lỗi vĩnh viễn (5xx, lỗi TLS như chứng chỉ sai) không gửi lại. `AUTH` chỉ dùng một cơ chế (PLAIN). Một lần đăng nhập bị từ chối bằng mã 5xx (535) sẽ tạm dừng mọi việc gửi trong 15 phút kèm đúng một log ERROR; mã `454` là lỗi tạm thời (RFC 4954 §6) nên được gửi lại như thường. Vì vậy App Password bị thu hồi chỉ làm Google thấy tối đa hai lần đăng nhập sai mỗi 15 phút (cả hai phiên có thể đang ở bước `AUTH` trước khi lệnh tạm dừng được đặt), không phải mỗi mail một lần. `QUIT` chỉ là cố gắng và chỉ gửi sau một mail đã được nhận (phiên lỗi thì chỉ đóng socket): mất mã `221` không làm gửi lại một mail đã được nhận, cũng không che lỗi thật. Việc gửi là **ít nhất một lần**: mất mã `250` sau dấu chấm cuối (mất kết nối, hoặc trả lời chậm hơn 10 s trong khi RFC 5321 §4.5.3.2.6 cho phép 10 phút) trông giống lỗi tạm thời, nên cùng một thư (cùng `Message-ID` và link) có thể đến tối đa bốn lần; link chỉ dùng được một lần nên việc này vô hại. Không có giới hạn cứng cho một mail: máy chủ không bao giờ trả lời tốn 4 lần timeout kết nối cho mỗi địa chỉ phân giải được cộng ≈ 31 s chờ (≈ 71 s với một địa chỉ), nhưng máy chủ trả lời mỗi bước trong ≈ 12 bước ngay dưới 10 s có thể giữ một phiên khoảng 2 phút, chưa kể DNS. Điều quan trọng vẫn đúng: không lần thử nào bắt đầu sau khi link đã hết hạn. Thư vẫn có thể đến sau thời điểm hết hạn nếu lần thử cuối bắt đầu ngay trước đó, hoặc nếu nhà cung cấp làm chậm thư. Sau đó nhà cung cấp hộp thư của người nhận còn thêm vài giây tới vài phút (greylisting, chu kỳ lấy thư của ứng dụng trên điện thoại) `[1-47]`…`[1-49]`. Mail bị mất không được gửi lại; phụ huynh yêu cầu lại khi link đã hết hạn.

**`503 server_busy`.** Đăng nhập và hai bước xác nhận băm mật khẩu bằng Argon2id, mỗi lúc 2 lượt. Khi đã có 16 lượt đang chờ (≈ 1,2 s hàng đợi), các route này trả **503** `server_busy` kèm `Retry-After: 5` trước khi băm; mỗi lời gọi băm còn kiểm tra lại ngay trước khi vào hàng đợi, nên một loạt request cùng qua bước kiểm tra của route vẫn không thể xếp quá 16 lượt. 429 nghĩa là "bạn gửi quá nhiều"; 503 nghĩa là "server đang quá tải lúc này" `[2-26]`…`[2-30]`. Trang web chờ 5 s cộng jitter và không tự gửi lại.

**Bên thứ ba (chỉ bản demo).** Gmail thấy địa chỉ người nhận, link và ngôn ngữ của thư; không có dữ liệu của trẻ, không có IP của phụ huynh. IP của chính server và tên EHLO của nó (host của `OGK_PUBLIC_ORIGIN`, không bao giờ là tên máy) nằm trong header `Received`. Bản bắt gói chỉ thấy `220`, `EHLO` và `STARTTLS` ở dạng rõ, sau đó là các bản ghi TLS.

### 10.10 Thêm trẻ vào máy đã ghép đôi (T-110)

Agent gửi một `POST /devices/{did}/profiles` trên kết nối HTTP/2 đang mở `[2-25]`, `[2-49]`. Body 19 B, phản hồi 51 B. Trên Ethernet, request ≈ 662 B (≈ 3 % là payload), phản hồi ≈ 169 B, tổng ≈ 1 KB kể cả ACK (TLS record đo thật, các tầng dưới tính toán). `httpx` ghi request thành 3 TLS record trong 3 segment; chúng đi liền nhau nên vẫn chỉ tốn 1 RTT. Kết nối lạnh cộng thêm 2 RTT (TCP + TLS 1.3, `[3-104]`).

**Mất phản hồi.** Mã ghép đôi đóng vai trò số thứ tự như trong rdt 3.0 `[3-67]`: gửi lại đúng mã đó nhận 200 và không ghi thêm gì, kể cả khi mã đã hết hạn.

**Chuyển chính sách.** Sau commit, server thêm trẻ vào WebSocket đang mở của máy, nên thay đổi chính sách của trẻ đó thường tới trong < 1 s. Khi socket đứt, thay đổi chờ heartbeat kế tiếp (≤ 10 s + 1,5 RTT); nếu mất nudge thì ≈ 60 s + 1,5 RTT. Điều này cần agent hỗ trợ nhiều hồ sơ (T-084).

**Chi phí mỗi ngày.** Việc thêm trẻ chỉ xảy ra một lần. Trẻ thứ hai cộng 160 B vào mỗi request heartbeat và 110 B vào mỗi phản hồi (≈ 0,42 MB/ngày); trẻ thứ ba cộng 42 B mỗi chiều (≈ 0,13 MB/ngày), xem §10.3.

### 10.11 Ngân sách trang dashboard (T-104)

Trang dashboard là HTML dựng ở server, tải bằng `GET` trên một kết nối HTTP/2 `[2-49]`. Kích thước body đo trên ứng dụng thật với dữ liệu mẫu (10 ứng dụng × 7 ngày, 1 yêu cầu), gzip mức 6:

| Trang | Thô | gzip |
|---|---|---|
| Hôm nay (90 ngày để chọn) | ≈ 37 KB | ≈ 4 KB |
| Tuần | ≈ 10 KB | ≈ 2,1 KB |
| Hạn mức & Lịch (lưới 7×48) | ≈ 159 KB | ≈ 7,8 KB |
| Luật | ≈ 15 KB | ≈ 2,7 KB |
| Panel yêu cầu (rỗng / 1 yêu cầu) | ≈ 0,9 / 1,7 KB | ≈ 0,5 / 0,8 KB |

- **Nén quyết định độ trễ của trang Lịch:** bản thô ≈ 110 đoạn TCP, khoảng 4 RTT slow start; bản gzip 6 đoạn, vừa IW10, 1 RTT `[3-119]`…`[3-122]`. Ứng dụng không tự nén, nên cần bật `encode` ở Caddy (repo chưa có Caddyfile).
- **Lưu lịch** gửi 211 B JSON và nhận 28 B, không tải lại trang: ≈ 600 B trên Ethernet kể cả ACK (tính theo tầng từ header HPACK đo được).
- **Một lần hỏi trả 304** ≈ 290 B trên Ethernet cả hai chiều: header HPACK chỉ 18 B và 30 B vì hầu hết đã có trong bảng động. Một trang mở tốn tối đa 1 200 lần hỏi/giờ ≈ 350 KB/giờ; tab ẩn không gửi gì.
- **Yêu cầu hiện ra** chậm nhất ≈ 3 s + 3 RTT sau khi server lưu (hỏi + tải panel), tức ≈ 3,3 s với RTT 100 ms (ước lượng), trong mức 5 s của NT3. Script chỉ gửi `If-None-Match` khi danh sách trên màn hình đúng là danh sách mà `ETag` mô tả; nếu không, một lần tải panel hỏng sẽ bị các 304 sau đó che mất `[2-48]`. Khi đó lần hỏi kế tiếp tải lại, nên chậm thêm một vòng (≈ 6 s, đo trên Firefox).
- **Timeout:** đọc 5 s, ghi 10 s. Không có timeout, một kết nối chết khi điện thoại chuyển Wi-Fi sang 4G làm vòng hỏi dừng hẳn `[3-86]`. Lưu lịch và quyết định gửi lại được vì idempotent; "+15 phút" thì không, nên khi POST quá hạn trang nói "không rõ" thay vì "hãy thử lại".
- **Lệnh:** sau 202, trang đọc trạng thái mỗi 2 s, tối đa 5 lần (≈ 195 B mỗi lần). "Máy đã nhận lệnh" hiện sau ≈ 2 s + 2 RTT khi WebSocket đang mở, dù máy thực hiện sau ≈ 0,1–0,5 s.
- **Badge trên bộ chọn trẻ (T-127)** lấy từ `GET /children/{cid}/picker` mỗi 30 s khi trang đang hiển thị, và một lần sau mỗi thay đổi trong danh sách của trẻ đang mở (quyết định hoặc yêu cầu mới): 1,3 KB thô, ≈ 0,43 KB gzip (đo được, 2 trẻ). Như vậy tốn 2 trong 60 token mỗi phút của bucket. Yêu cầu của trẻ khác bình thường hiện ra sau tối đa 30 s + 1,5 RTT; một lần quá hạn làm thành ≈ 65 s, và menu đang mở thì chờ lượt sau. Hỏi mỗi 3 s như với trẻ đang mở sẽ tốn 20 token cho thứ phụ huynh không đang nhìn.
- **Bucket phiên (60/phút):** một cửa sổ Hôm nay đang hiển thị dùng 22 (20 lần hỏi + 2 lần tải bộ chọn), hai cửa sổ 44; ba cửa sổ cần 66 nên sẽ gặp 429. Các trang khác của trẻ dùng 2. Một lệnh tốn 2–6, một quyết định tốn 3 (POST + panel + bộ chọn).

### 10.12 Thông báo của server cho trẻ (T-108)

Agent (phần trên máy: #143) gửi `GET /notices` trên kết nối HTTP/2 đang mở `[2-25]`, `[2-49]`. Body phản hồi đo được: 14 B khi không có gì, 89–95 B với một thông báo, 252 B với mỗi loại một, tối đa 4 113 B với 50. Trên Ethernet, với một thông báo, request ≈ 416 B và phản hồi ≈ 228 B (TLS record đo thật, các tầng dưới tính toán). Mức tối đa vẫn nằm gọn trong cửa sổ khởi đầu 10 segment (≈ 14 KB, `[3-119]`…`[3-122]`), nên câu trả lời chỉ tốn 1 RTT; kết nối lạnh cộng thêm 2 RTT (TCP + TLS 1.3, `[3-104]`).

**Tần suất.** Agent hỏi một lần sau khi khởi động, sau đó chỉ hỏi khi trẻ mở tab và bản đang giữ đã quá 5 phút. Không hỏi định kỳ: 10 lần mỗi ngày tốn ≈ 8 KB, dưới 0,5 % lượng heartbeat (≈ 1,7 MB).

**Độ tin cậy.** GET không ghi gì, nên mất phản hồi thì gửi lại an toàn. Nếu quá giới hạn, 429 kèm `Retry-After` tính bằng giây. Không có `ETag`: agent hỏi ít và phản hồi thường nhỏ, nên một 304 tiết kiệm không đáng kể (nhiều nhất ≈ 4 KB mỗi lần).

### 10.13 Xóa tài khoản và tải dữ liệu của trẻ (T-125)

**Tải dữ liệu** (`GET /children/{cid}/export`) là phản hồi lớn nhất của API. Mỗi sự kiện chiếm khoảng 150–160 B JSON trước khi nén (đo được 159 B khi `ts` có micro giây), nên 200 000 sự kiện là khoảng 30 MB. Trong test với 200 000 sự kiện, bộ nhớ Python dùng để tạo file luôn dưới 8 MB (không tính bộ đệm của socket).

- **Không biết trước độ dài.** Server gửi khi còn đang đọc cơ sở dữ liệu, nên không có `Content-Length`: HTTP/1.1 giữa Uvicorn và Caddy dùng `Transfer-Encoding: chunked`; HTTP/2 giữa Caddy và trình duyệt dùng các frame DATA, frame cuối có `END_STREAM` `[2-49]`. Nếu trình duyệt dùng HTTP/3 (§3.5) thì cũng là frame DATA, nhưng điểm kết thúc là lúc stream QUIC đóng. Trình duyệt vì vậy không hiện được phần trăm.
- **Biết file có đủ không.** Khóa cuối là `"complete": true`. Kết nối đứt giữa chừng thì JSON chưa đóng ngoặc, nên không đọc được: file thiếu không thể bị nhầm là đủ. Không tải tiếp được từ giữa (`Range`); phải tải lại từ đầu.
- **Máy khách chậm.** Flow control đi qua hai chặng: cửa sổ nhận của trình duyệt đầy (TCP, và HTTP/2 theo stream và theo kết nối) thì Caddy ngừng đọc, cửa sổ TCP trên loopback đầy theo, và server ngừng đọc trang kế tiếp `[3-93]`…`[3-98]`. Việc này chỉ xảy ra khi các bộ đệm socket đã đầy: đo trực tiếp với Uvicorn, server dừng sau khoảng 2–3 MB, nên file nhỏ hơn mức đó được đọc hết ngay. Mỗi trang 1 000 dòng là một transaction đọc ngắn, nên một lượt tải chậm không giữ snapshot của SQLite và không chặn heartbeat hay upload. Máy khách không nhận thêm dữ liệu trong 120 s thì bị ngắt, để trả lại lượt tải.
- **Thời gian.** 200 000 sự kiện (≈ 32 MB) không nén qua đường 10 Mbps mất ≈ 27 s (tính), khi đó băng thông quyết định. Caddyfile của nhóm bật `encode zstd gzip`: JSON lặp lại tên khóa nên gzip còn khoảng 1/11 (đo trên dữ liệu giả), ≈ 2,3 s trên cùng đường truyền (tính). Khi đó server mới là chỗ chậm: tạo file được ≈ 4,6 MB/s (đo trên loopback, máy đang bận), tức ≈ 7 s cho 32 MB. Cả hai trường hợp, RTT không đáng kể.
- **Giới hạn:** 5 lượt mỗi giờ và 1 lượt cùng lúc cho mỗi tài khoản; lượt thứ hai cùng lúc nhận 429 kèm `Retry-After: 60`.

**Xóa tài khoản** (`POST /auth/delete-account`) gửi body khoảng 40–60 B (đo 43 B, thêm mã TOTP là 59 B) và nhận 202 không body, 1 RTT cộng thời gian kiểm mật khẩu Argon2id. Server trả lời ngay khi tài khoản đã đóng; việc xóa dữ liệu chạy sau đó, nên thời gian chờ không phụ thuộc vào số sự kiện. 202 nghĩa là "đã nhận, chưa xong" `[2-26]`…`[2-30]`. Mỗi cặp (trẻ, máy) có một lệnh `deprovision` có chữ ký: qua WebSocket nếu máy đang kết nối, nếu không thì ở heartbeat kế tiếp, tới 30 ngày. Mất phản hồi 202 rồi gửi lại thì nhận 401, vì phiên đã bị xóa: trang nên hiểu 401 sau một lần gửi quá hạn là tài khoản có thể đã được xóa.

## 11. Bài lab Wireshark

> Chỉ thực hiện trên máy của nhóm trong phòng lab. Không bắt gói trên mạng của người khác.

| Lab | Bắt ở đâu | Filter | Câu hỏi phải trả lời |
|-----|-----------|--------|----------------------|
| L1 DNS loopback | Npcap Loopback Adapter | `udp.port == 53 && ip.addr == 127.0.0.1` | Chỉ ra ID, cờ RD/RA, con trỏ nén `c0 0c`, TTL 60 của phản hồi chặn |
| L2 DNS upstream | Wi-Fi/Ethernet | `dns && !(ip.addr == 127.0.0.1)` | Cổng nguồn có ngẫu nhiên không? Có thấy truy vấn của trẻ ra ngoài dạng rõ không (→ lý do DoT) |
| L3 SafeSearch | Loopback | `dns.qry.name contains "google"` | Thấy CNAME `forcesafesearch.google.com`? |
| L4 TCP + TLS | Ethernet | `tcp.port == 443 && ip.addr == 192.168.1.10` | Đếm RTT của SYN/SYN-ACK; tìm ClientHello: SNI, ALPN, key_share |
| L5 Giải mã TLS (chỉ lab) | Ethernet | như L4 | Đặt `SSLKEYLOGFILE` cho agent bản dev → Wireshark *(Preferences → TLS → (Pre)-Master-Secret log)* → thấy HTTP/2 HEADERS/DATA, HPACK |
| L6 WebSocket | Ethernet | `websocket` (sau khi giải mã) | Tìm frame `101`, opcode ping 0x9/pong 0xA, bit MASK. Gửi một lệnh khóa từ dashboard: tìm frame text (opcode 0x1, server → agent, không MASK, khoảng 0,45 KB) và đo thời gian từ POST đến frame (T-044). Thu hồi thiết bị bằng CLI hoặc kết nối lại để thấy frame close mang mã `4403` / `4000` |
| L7 Keep-alive vs không | Ethernet | `tcp.flags.syn == 1` | Chạy 10 phút ở 2 chế độ, so số SYN và tổng byte (Statistics → Conversations) |
| L8 ARP | Ethernet | `arp` | Xóa ARP cache (`arp -d *`), quan sát request broadcast/reply |
| L9 DoH bị chặn | Ethernet | `tls.handshake.extensions_server_name contains "dns"` | Có ClientHello tới `cloudflare-dns.com` nào lọt không? |
| L10 Offline/online (T-040) | Loopback của server (Caddy → Uvicorn, HTTP/1.1 thuần, không cần giải mã) | `tcp.port == 8000 && (http.request.uri contains "events:batch" \|\| http.response_for.uri contains "events:batch")` | Rút mạng 5 phút, cắm lại: có bao nhiêu `POST /api/v1/events:batch`, `Content-Length` và `Content-Encoding` là gì, mỗi receipt lớn bao nhiêu, có `duplicate` hay 429 không (`Retry-After`, và khoảng cách thật trước lần gửi kế)? Trên card mạng của agent (`tcp.port == 443`) chỉ thấy kích thước và thời điểm: khung HTTP/2 đã mã hóa, và `frame contains` không thấy được `:path` đã mã hóa Huffman |
| L11 Heartbeat + 304 (chỉ trong lab) | Ethernet | `tcp.port == 443 && http2.type in {0, 1}` | Kích thước HPACK của heartbeat thứ 2; 304 có frame DATA không; ETag còn là `"v1"` sau khi Caddy nén không; request nào bị 429 và `retry-after` bằng bao nhiêu |
| L12 Lưu → giao (T-020, chỉ trong lab) | Loopback của server (Caddy → Uvicorn, HTTP/1.1 thuần, không cần giải mã) | `tcp.port == 8000 && http && (http.request.uri contains "/api/v1/" \|\| http.response)` | Phát hành bằng `OGK_ENV=dev uv run python tools/dev_enroll_code.py --publish --quota 3 3` và ghi lại thời điểm T0. (1) Tìm phản hồi heartbeat đầu tiên mang `latest_policy_version` mới và `GET /policy` 200 ngay sau đó: sau T0 bao lâu (trước T-044 WS đứt nên kỳ vọng trung bình ≈ 5 s và ≤ 10 s + 1,5 RTT, không phải 28 s hay 60 s), bao nhiêu phần của độ trễ là chờ heartbeat, RTT và thời gian truyền (`Content-Length` / tốc độ đường truyền)? Vì sao server không đẩy được ngay tại T0 (NAT, chưa có nudge trước T-044)? (2) So `If-None-Match` với `ETag` và 200 này với một 304 trước đó: phụ huynh đổi khoảng 10 byte, có bao nhiêu byte và đoạn TCP đi qua đường truyền, body có nằm trong IW10 không, vì sao không gửi phần chênh lệch (chữ ký phủ cả body)? (3) Phát hành 3 3, 4 4 và 5 5 trong vòng 10 s, rồi 5 5 lần nữa: agent gửi bao nhiêu `GET /policy` và nhận version nào, lần chạy thứ 4 in gì, có SYN nào giữa lúc phát hành và lúc giao không, vì sao không có 429? |
| L13 Đăng nhập phụ huynh (T-050, chỉ trong lab) | Ethernet/Wi-Fi của trình duyệt phụ huynh; Caddy `tls internal` trên `ogk.test` (`/etc/hosts`), `OGK_PUBLIC_ORIGIN=https://ogk.test`, tài khoản demo từ `tools/dev_enroll_code.py`; mở trình duyệt với `SSLKEYLOGFILE` và nạp key log vào Wireshark | `tcp.port == 443 && (tls.handshake.type in {1, 2} \|\| http2.headers.path contains "/auth/" \|\| http2.headers.set_cookie)` | (1) Kích thước frame HEADERS và DATA của POST đăng nhập và của phản hồi 200: trường header nào là literal HPACK, trường nào đã được đánh chỉ mục, HEADERS của `GET /auth/session` kế tiếp lớn bao nhiêu, hiệu suất payload là bao nhiêu (so với §10.5)? (2) Thời gian từ frame DATA của POST tới HEADERS của phản hồi (≈ Argon2) so với RTT SYN→SYN-ACK; gửi 5 mật khẩu sai: lần nào nhận 423 và `retry-after` là bao nhiêu; email không tồn tại có được trả lời nhanh hơn không (không được phép)? (3) Gửi 11 lần đăng nhập trong 60 s từ hai trình duyệt trên cùng máy: 429 mang `retry-after` bao nhiêu? Khi đang đăng nhập, dùng `curl` gửi hơn 300 request/phút không có cookie từ cùng máy: trình duyệt đã đăng nhập có bị 429 không? Giải thích bằng NAT (§10.2 mục 4). |
| L14 Sửa luật → tải gộp (T-032, chỉ trong lab) | Loopback của server (Caddy → Uvicorn, HTTP/1.1 thuần) và Ethernet của server; chạy server với `OGK_CATEGORIES_FILE` trỏ tới một CSV 250 dòng chỉ gồm tên `*.test` / `*.example` (file 3 dòng nằm gọn trong IW10 nên không thấy hiệu ứng) | loopback: `tcp.port == 8000 && (http.request.uri matches "/api/v1/(heartbeat\|policy\|children/)" \|\| http.response)`; Ethernet: `ip.addr == <agent> && tcp.srcport == 443 && tcp.len > 0` | Ghi T0 và chạy `OGK_ENV=dev uv run python tools/dev_enroll_code.py --preset 6-11`. (1) Tìm heartbeat mang `latest_policy_version` mới và `GET /policy` 200 sau đó: `Content-Length` (ước lượng 18,8 KB), số segment server gửi trong đợt đó (ước lượng 13), số đợt gửi trong Statistics → TCP Stream Graphs → Stevens (ước lượng 2)? `sysctl net.ipv4.tcp_slow_start_after_idle` cho giá trị gì; đặt về 0 và lặp lại: có gì đổi? (2) Trong vòng 10 s chạy `--domain kidsgame.test games block`, `--domain chat.test social block`, `--domain kidsgame.test games allow`, rồi lặp lại lệnh cuối: có bao nhiêu version, agent gửi bao nhiêu `GET /policy` với `If-None-Match` và `ETag` nào, vì sao lệnh thứ 4 không tạo version và không có lần tải, có SYN nào giữa lúc sửa và lúc giao không? (3) So một trẻ tạo ở tuổi 8 (preset trong v1) với một trẻ tạo ở tuổi 16: `Content-Length` và số segment; xác nhận `accept-encoding: identity` và không có `content-encoding`; lưu body và chạy `gzip -c \| wc -c`: có vừa IW10 không? Sau đó thêm `tc qdisc add dev eth0 root tbf rate 256kbit burst 32kbit latency 400ms` và đo thời gian tải ở mức trần. |
| L15 Báo cáo phụ huynh (T-041, chỉ trong lab) | Loopback của server (Caddy → Uvicorn, HTTP/1.1 thuần) và, để đo byte, Wi-Fi của phụ huynh với trình duyệt mở bằng `SSLKEYLOGFILE` | Loopback: `tcp.port == 8000 && http && (http.request.uri contains "/report/" \|\| http.request.uri contains "/heartbeat" \|\| http.response)`; trình duyệt: `tcp.port == 443 && (http2.headers.path contains "/report/" \|\| http2.type == 0)` | (1) Độ dài frame DATA của `/report/today` so với `Content-Length` trên loopback (≈ 2,3 KB): bao nhiêu bản ghi TLS và đoạn TCP chở nó, hiệu suất payload là bao nhiêu (so với §10.7), có header `content-encoding` không (Caddy `encode` có bật không) và body khi đó lớn bao nhiêu, phản hồi có nằm trong IW10 hay có quãng nghỉ một RTT ở giữa? (2) today và week có cùng một `tcp.stream` với stream id HTTP/2 khác nhau không? Tách thời gian từ HEADERS yêu cầu tới HEADERS phản hồi thành phần mạng (RTT SYN→SYN-ACK) và phần server (`http.time` trên loopback); kiểm tra có `cache-control: no-store` và không có `etag`, rồi bấm Back hoặc tải lại: trình duyệt có gửi lại yêu cầu không? (3) Tạo khoảng 20 trẻ với 90 ngày sự kiện (subject `*.example`) và khởi động lại server; vòng đầu bắt đầu sau ≈ 45 s. Từ giây 45 tới giây 50 gửi `POST /heartbeat` từ agent dev trong lúc tải lại báo cáo: cái nào chậm đi, chậm bao nhiêu, và có quá một phần đọc (≈ 60 ms) không? Giải thích bằng `BEGIN IMMEDIATE` so với đọc WAL, rồi lặp lại với `OGK_ROLLUP_SEC=0`. |
| L16 Gỡ trẻ → `deprovision` → thu hồi (T-094, chỉ trong lab) | NIC của máy agent với `SSLKEYLOGFILE` của agent dev (như L5), hoặc loopback của server để xem HTTP rõ (như L10/L12) | `websocket \|\| (tcp.port == 443 && http2.type in {0, 1})` | (1) Từ HEADERS của `DELETE` đến khung text WS mất bao lâu: bao nhiêu là RTT, bao nhiêu là thời gian xử lý ở server? Độ dài khung (≈ 397 B cả header WS) và hiệu suất dữ liệu (so với §10.3)? (2) Chặn cổng WS rồi gỡ lại: phản hồi heartbeat nào mang lệnh, sau bao nhiêu giây, `cmd_id` có giống nhau ở mọi phản hồi cho đến `not_after` rồi mới đổi không? (3) Sau ack cuối cùng, bao lâu thì có khung đóng `4403` và các FIN, và agent làm gì tiếp theo? |
| L17 Vòng đời một yêu cầu của trẻ (T-048, chỉ trong lab) | Loopback của server (Caddy → Uvicorn, HTTP/1.1 thường, không cần giải mã) | `tcp.port == 8000 && (http.request.uri contains "/requests" \|\| http.request.uri contains "/ack" \|\| http.request.uri contains "/heartbeat" \|\| websocket)` | (1) Bấm "xin thêm giờ", rồi gửi lại đúng body đó bằng `curl`: so sánh 201 với 200 và body của chúng. Từ POST tới lần hỏi đầu tiên trả 200 có yêu cầu đó mất bao lâu? Trình duyệt có bao giờ gửi `If-None-Match` không? (2) Bấm Duyệt: đo thời gian từ POST quyết định tới khung WebSocket; so độ dài khung với 474 B, xem các bit FIN, opcode và MASK; tìm POST ack. (3) Chặn WebSocket của agent (firewall cổng đó) rồi duyệt: lệnh tới trong `pending_commands` của heartbeat nào, sau bao lâu, có đạt ≤ 5 s không? Giải thích bằng NAT và nhịp 10 s. |
| L18 Mail đăng ký qua SMTP (T-085, chỉ trong lab) | Loopback `lo` của server với Mailpit trên `127.0.0.1:1025`, `OGK_SMTP_SECURITY=none`, `OGK_SMTP_HOST=127.0.0.1`, `OGK_SMTP_PORT=1025` (Decode As → SMTP); sau đó card mạng của server với Gmail trên 587 và 465 | Bắt `tcp port 1025 or tcp port 8000` / `tcp port 587 or tcp port 465 or port 53`; hiển thị `smtp \|\| imf \|\| http \|\| tls.handshake.type in {1, 2} \|\| dns.qry.name == "smtp.gmail.com"` | (1) Liệt kê từng cặp lệnh/trả lời từ SYN tới `221`: bao nhiêu RTT, và vì sao không có lệnh pipelining dù server có PIPELINING? (2) Follow TCP stream: vì sao link EN hiện `#t=3D…` còn nội dung VI trông không đọc được; với bộ lọc `http` trên cổng 8000 (Caddy → Uvicorn), kiểm tra `GET /complete-signup` không mang token. (3) Gửi 3 mail qua 587, rồi qua 465: đếm SYN, số byte dạng rõ và tổng số byte (Statistics → Conversations); tên EHLO nào đã được gửi? **Không giải mã phiên Gmail:** nó mang App Password trong `AUTH PLAIN`. Server không bao giờ ghi khóa phiên SMTP vào `SSLKEYLOGFILE` (biến được export cho L5 và L15), nên TLS của nó vẫn được mã hóa kể cả khi server chạy từ shell đó. |
| L19 Thêm trẻ vào máy đã ghép đôi (T-110, chỉ trong lab) | Loopback của server (Caddy → Uvicorn, HTTP/1.1 thường); thiết bị thử điều khiển bằng `curl`, không dùng agent đang chạy | `tcp.port == 8000 && (http.request.uri contains "/profiles" \|\| http.response_for.uri contains "/profiles" \|\| http.request.uri contains "/policy" \|\| websocket)` | (1) Gửi cùng một mã hai lần: so sánh 201 và 200; trường nào đóng vai trò số thứ tự? (2) Khi WebSocket đang mở, thêm trẻ rồi lưu một luật cho trẻ đó: từ `PUT` đến khung WebSocket mất bao lâu, khung dài bao nhiêu (≈ 396 B)? Lặp lại khi socket đã đóng. (3) Gửi 6 mã sai: request nào nhận 429, `Retry-After` là bao nhiêu, vì sao giới hạn theo thiết bị? |
| L20 Dashboard khi để yên (T-104, chỉ trong lab) | Ethernet/Wi-Fi của phụ huynh, trình duyệt chạy với `SSLKEYLOGFILE` | `tcp.port == 443 && (http2.type in {0 1} \|\| tcp.flags.syn == 1)` | Mở trang Hôm nay 2 phút, gửi một yêu cầu của trẻ, rồi ẩn tab 30 s. (1) So lần hỏi thứ nhất với lần thứ ba: khối HEADERS dài bao nhiêu (dự kiến ≈ 18 B), 304 có frame DATA không? (2) Có bao nhiêu SYN trong lúc hỏi; mở kết nối mới cho mỗi lần hỏi thì tốn thêm gì (`[3-104]`, `[2-56]`)? (3) Từ lần hỏi trả 200 đến phản hồi `requests-panel` mất bao lâu, và khi tab ẩn có gói nào được gửi? |
| L21 Content negotiation & đổi một phần HTML (T-058, chỉ trong lab) | Loopback của server (`127.0.0.1:8000`, chạy với `OGK_ENV=dev`, HTTP/1.1 thuần, không cần giải mã) | `tcp.port == 8000 && http && (http.request.uri contains "/web/" \|\| http.response)` | (1) Gửi `GET /web/demo/schedule` với `Accept-Language: en-US,en;q=0.9,vi;q=0.8`, rồi `vi,en;q=0.5`, rồi `fr-FR,fr;q=0.9`: kiểm tra `Content-Language` (`en`/`vi`/`vi`) và `Vary: Accept-Language, Cookie`. (2) Lấy cookie + `csrf_token` từ `GET`, gửi `POST /web/prefs/locale` kèm `X-CSRF-Token` đặt `locale=en`: tìm `Set-Cookie: ogk_lang=en; HttpOnly; SameSite=Lax`, sau đó gửi `GET` với `Accept-Language: vi` nhưng kèm cookie đó (cookie thắng) và thử `?lang=vi` (ghi đè 1 request). (3) So sánh `Content-Length` trên trang demo (`?lang=vi`): `GET /web/demo/rules` (18 449 B, có `<!DOCTYPE html>`) với `POST /web/demo/rules` kèm `X-CSRF-Token` (16 507 B, chỉ mảnh HTML — tiết kiệm ≈ 10,5%; bản EN là 17 670 B / 15 793 B; server không phụ thuộc `HX-Request`); bỏ `X-CSRF-Token` để kiểm 403. So sánh với cách lưu JSON API trên dashboard thật (§3.4b, §10.10). Lệnh `curl` đầy đủ: `docs/specs/T-058.md`; kiểm chứng tự động: `pytest apps/server/tests/web/test_network_lab_t058.py`. |
| L22 Đăng nhập hai bước (T-099, chỉ trong lab) | Loopback của server (Caddy → Uvicorn, HTTP/1.1 không mã hóa), tài khoản demo đã bật TOTP; câu (3) bắt trên card LAN của server, điện thoại ở cùng mạng. Khi trang đăng nhập chưa có bước mã, gửi request bằng `curl` | `tcp.port == 8000 && (http.request.uri contains "/auth/" \|\| http.request.uri contains "/login" \|\| http.response_for.uri contains "/auth/" \|\| http.response_for.uri contains "/login")`; câu (3): `eth.addr == <MAC điện thoại>` | (1) Đăng nhập một lần: tìm hai `POST` và lần tải lại `/login` ở giữa. Mỗi phản hồi đặt hoặc xóa cookie nào, và `Max-Age` bao nhiêu? So `http.time` của hai `POST`: vì sao bước mã nhanh hơn nhiều? (2) Gửi lại nguyên request mã vừa thành công, kể cả cookie cũ: nhận mã lỗi gì? Làm lại bước mật khẩu rồi gửi đúng mã đó trong vòng 30 s: lần này nhận lỗi gì, vì sao khác? Đặt giá trị `__Host-ogk_mfa` vào `__Host-ogk_sid` rồi gọi `GET /api/v1/auth/session`: nhận gì? (3) Đăng nhập khi điện thoại đang dùng Wi-Fi: nó có gửi gói tin nào tới địa chỉ IP của server không? Làm lại ở chế độ máy bay: mã còn đúng không? Giải thích bằng RFC 6238. |

Quy trình, script sinh traffic và script kiểm capture cho lab L1–L3, L8, L9: `docs/guides/WIRESHARK_LABS.md`.

Code bật keylog **chỉ khi** biến môi trường `OGK_DEV=1` (và bản release bị build loại bỏ):

```python
ctx = ssl.create_default_context(cafile=OGK_CA_PATH)
if settings.dev and (path := os.getenv("SSLKEYLOGFILE")):
    ctx.keylog_filename = path
```

## 12. Bảng tổng hợp

| Tính năng | Tầng chính | Giao thức / cơ chế | Slide tham chiếu |
|-----------|-----------|--------------------|------------------|
| F1 Đếm giờ, lịch | Ứng dụng (host) | Đồng hồ đơn điệu, giờ server qua heartbeat | `[1-47]` (độ trễ), `[3-86]` (timeout) |
| F2.1–2 Chặn ứng dụng | Host (không mạng) | WMI, SHA-256 | — |
| F2.3 Lọc web | 7 + 4 + 3 | DNS forwarder, UDP/TCP 53, firewall | `[2-68]`…`[2-83]`, `[3-21]`, `[3-27]`…`[3-37]` |
| F2.5 SafeSearch | 7 | CNAME tổng hợp | `[2-79]` (RR types) |
| F2.6 Chống DoH | 7 + 3 | Canary, policy, firewall | `[2-16]`, `[4-88]` |
| F3 Sự kiện | 7 + 4 | HTTP/2 POST lô gzip, idempotency | `[2-49]`, `[3-119]` (IW) |
| F4 Heartbeat | 7 + 4 | Persistent HTTP, ETag/304 | `[2-25]`, `[2-48]` |
| F4 Lệnh khẩn | 7 + 4 + 3 | WebSocket, ping, NAT traversal | `[4-64]`…`[4-68]`, `[3-104]` |
| F4 Ghép đôi | 7 | REST + token, mã trạng thái 404/409/410/429 | `[2-26]`…`[2-30]`, `[2-32]` |
| F1.1–F1.2 Sửa luật | 7 | `PUT` + đồng thời lạc quan (`base_version`, 409), version mới có chữ ký, giao qua heartbeat + ETag | `[2-26]`…`[2-30]`, `[2-48]`, `[1-47]`…`[1-49]` |
| F2.1, F2.3–F2.5 Danh sách luật, preset | 7 + 4 | `PUT`/`DELETE` một luật không có `base_version` (idempotent), `POST` preset có `base_version`; mỗi thay đổi là nguyên một version mới có chữ ký, giao qua heartbeat + ETag; body lớn → slow start | `[2-26]`…`[2-30]`, `[2-48]`, `[3-119]`…`[3-122]`, `[1-47]`…`[1-49]` |
| F5 Kênh truyền | 5/6 (TLS) | TLS 1.3, ALPN, SNI, pinning | `[2-16]`, `[2-56]`, `[1-60]`…`[1-64]` |
| F5 Phiên | 7 | Cookie HttpOnly/Secure/SameSite | `[2-32]`…`[2-41]` |
| F3.2 Báo cáo phụ huynh | 7 + 4 | Hai GET HTTP/2, JSON, `no-store`, IW10; tổng hợp phía server (không qua mạng) | `[2-25]`, `[2-42]`…`[2-52]`, `[3-119]`…`[3-122]`, `[1-47]`…`[1-49]` |
| NT3 Yêu cầu của trẻ | 7 + 4 | `POST` idempotent theo `eid` (201/200), polling có ETag, đẩy WS có chữ ký với heartbeat dự phòng, vòng quét hết hạn | `[2-25]`, `[2-48]`, `[2-49]`, `[3-86]`, `[3-104]`, `[4-64]`…`[4-68]` |
| F5 Mail đăng ký / đặt lại mật khẩu | 7 + 4 | SMTP submission + STARTTLS (đẩy, server là client), mỗi mail một phiên, gửi lại có jitter; trả 202 trước khi có mail; 503 `server_busy` | `[2-58]`…`[2-67]`, `[2-56]`, `[2-26]`…`[2-30]`, `[3-86]`, `[3-104]`, `[3-106]` |
| F3.4 Xóa tài khoản / tải dữ liệu của trẻ | 7 + 4 | `POST` trả 202 rồi mới xóa; file JSON lớn gửi theo luồng, không `Content-Length` (chunked, frame DATA), flow control khi máy khách chậm | `[2-26]`…`[2-30]`, `[2-49]`, `[3-93]`…`[3-98]` |
| Mạng lab | 3 + 2 | DHCP, ARP, subnet, IPv6 | `[4-44]`…`[4-57]`, `[4-70]`, `[6-44]`…`[6-47]` |
| Wi-Fi | 2 + 1 | CSMA/CA, association | `[7-59]`…`[7-74]`, `[7-100]` |
| Quản lý | 7 | heartbeat/metrics ~ SNMP | `[5-107]`…`[5-109]` |
