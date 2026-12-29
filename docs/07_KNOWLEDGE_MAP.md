# 07 — Bản đồ kiến thức và câu hỏi vấn đáp

> Dành cho sinh viên: cần biết gì, học ở đâu, áp dụng vào chỗ nào trong OGK, và các câu hỏi vấn đáp hay gặp kèm gợi ý trả lời.

## 1. Bản đồ kiến thức

```mermaid
mindmap
  root((OGK))
    Mạng máy tính
      Phân tầng & đóng gói [1-67..88]
      Độ trễ: proc/queue/trans/prop [1-47..49]
      HTTP, cookie, conditional GET, HTTP/2/3 [2-18..57]
      DNS: phân cấp, cache, định dạng thông điệp [2-68..83]
      Socket UDP/TCP [2-100..116]
      Mux/Demux, UDP, checksum [3-11..37]
      rdt, TCP handshake, flow/congestion [3-40..140]
      IP, subnet, DHCP, NAT, IPv6 [4-43..70]
      Longest prefix match, match+action, middlebox [4-18..20, 4-80..90]
      Quản lý mạng SNMP/NETCONF [5-107..]
      Ethernet, ARP, switch, VLAN [6-44..80]
      Day in the life [6-100..107]
      Wi-Fi CSMA/CA, association [7-59..100]
    Bảo mật
      CIA, STRIDE
      TLS 1.3, PKI, pinning
      Ed25519, HMAC, AES-GCM, Argon2
      OWASP: IDOR, CSRF, XSS
    Hệ thống Windows
      Service, SCM, Session 0
      WMI/ETW, process
      Named pipe, ACL, DPAPI
      Firewall/WFP, DNS client
    Kỹ thuật phần mềm
      OOP, SOLID
      Hexagonal, DI
      Design patterns
      Test pyramid, CI
      asyncio
```

## 2. Lộ trình học theo tuần (song song với code)

| Tuần | Kiến thức mạng | Kiến thức hệ thống/bảo mật | Bài tập nhỏ trước khi code |
|------|---------------|---------------------------|---------------------------|
| 1 | Ch.1 phân tầng, đóng gói, độ trễ; Ch.2 socket | Python asyncio, OOP/SOLID | Viết UDP echo server + client bằng asyncio; bắt gói bằng Wireshark |
| 2 | Ch.2 HTTP, cookie, HTTP/2; Ch.3 TCP handshake | TLS cơ bản, JWT | `curl -v --http2 https://…`, đọc từng dòng; dùng `openssl s_client` xem chứng chỉ |
| 3 | Ch.3 rdt, timeout, flow control | Windows service, Session 0 | Viết service "hello" bằng pywin32, xem trong `services.msc` |
| 4 | Ch.2 DNS sâu; Ch.4 IP, DHCP, NAT | Firewall, WFP | Viết DNS forwarder 50 dòng (không lọc), `nslookup` qua nó |
| 5 | WebSocket (RFC 6455); Ch.4 NAT traversal | Ed25519, replay | Chat WebSocket 2 client; thử mất mạng và reconnect |
| 6 | Ch.6 ARP, Ethernet; Ch.7 Wi-Fi | OWASP Top 10, Argon2, CSRF | Thử IDOR trên chính API của nhóm |
| 7 | Ôn "day in the life" | Threat modeling | Trình bày "day in the life của OGK" 5 phút |

## 3. Câu hỏi vấn đáp thường gặp (và hướng trả lời)

### Mạng

1. **Vì sao lọc web ở tầng DNS mà không ở tầng HTTP?**
   Hơn 95% web là HTTPS: muốn đọc URL phải giải mã TLS (MITM, cài CA giả) → vi phạm quyền riêng tư và danh mục cấm. DNS là điểm *mọi* kết nối theo tên đều đi qua, rẻ (UDP, ~50 byte), không cần giải mã. Đổi lại: chỉ chặn được theo tên miền, không theo đường dẫn; bị vượt qua bằng DoH/IP trực tiếp → có biện pháp bổ sung ở tầng 3/4.

2. **Vì sao trả 0.0.0.0 với TTL 60 thay vì NXDOMAIN hay trang chặn?** → [03 §5.3](03_NETWORK_ANALYSIS.md). Ý chính: HTTPS + HSTS làm trang chặn vô dụng; TTL ngắn để mở chặn có hiệu lực ≤ 60 s; NT4 được đảm bảo bằng thông báo tray.

3. **Server làm sao gửi lệnh "khóa ngay" xuống máy trẻ đang sau NAT?**
   Không thể mở kết nối từ ngoài vào (NAT không có ánh xạ). Agent mở sẵn kết nối WSS ra server và giữ nó (ping 25 s để ánh xạ NAT không hết hạn); server đẩy lệnh qua kết nối có sẵn. Độ trễ ≈ ½ RTT.

4. **Một heartbeat có bao nhiêu byte trên dây? Hiệu suất?** → [03 §2](03_NETWORK_ANALYSIS.md): ~250 B payload, ~665 B trên Ethernet, ~38% (token bearer không bao giờ được HPACK nén); keep-alive tiết kiệm 4–6 KB mỗi lần so với mở kết nối mới.

5. **Vì sao DNS dùng UDP? Khi nào dùng TCP?** Nhỏ, 1 RTT, không bắt tay; mất thì hỏi lại. TCP khi phản hồi bị cắt (TC=1) hoặc zone transfer. DnsGuard phải nghe cả hai.

6. **200 agent cùng kết nối cổng 443, server phân biệt thế nào?** TCP demux theo 4-tuple. Mỗi kết nối có socket riêng ở server.

7. **Vì sao đặt `TCP_NODELAY` cho WebSocket?** Tắt thuật toán Nagle để gói lệnh nhỏ không bị giữ lại chờ gộp (kết hợp delayed ACK có thể trễ hàng chục–hàng trăm ms).

8. **Nếu laptop chuyển từ Wi-Fi sang Ethernet thì sao?** IP nguồn đổi → 4-tuple cũ vô hiệu → kết nối TCP chết lặng lẽ. Agent nghe sự kiện đổi interface và ping WS để phát hiện, reconnect với backoff.

9. **IPv6 ảnh hưởng gì tới lọc DNS?** Máy có thể nhận DNS IPv6 qua RA/DHCPv6 và bỏ qua 127.0.0.1 → phải đặt `::1` cho mọi adapter và chặn AAAA bằng `::`.

10. **Checksum của TCP có đủ bảo vệ policy không?** Không: checksum chống lỗi ngẫu nhiên, kẻ tấn công tính lại được. Toàn vẹn chống tấn công cần MAC/chữ ký (TLS AEAD trên đường truyền, Ed25519 cho dữ liệu lưu trên máy).

11. **So sánh OGK với SNMP/NETCONF?** Heartbeat ~ poll/trap trạng thái; policy có version, ký, agent tự hội tụ ~ cấu hình khai báo NETCONF/YANG.

12. **Ước lượng độ trễ lệnh khẩn trong LAN.** d_trans 400 B @100 Mbps = 32 µs; d_prop ~ 0; chủ yếu xử lý phần mềm + `LockWorkStation` → 0.1–0.4 s.

23. **Đổi ngôn ngữ thì liên quan gì tới môn Mạng?** Tầng Trình diễn (OSI 6: mã hóa UTF-8, định dạng) do ứng dụng đảm nhận `[1-86]`; thương lượng nội dung bằng `Accept-Language`/`Content-Language`, cache phải có `Vary` `[2-42]`; gửi mã thay câu đã dịch → nhỏ hơn và người xem tự dịch.

### Bảo mật

13. **Vì sao Ed25519 mà không HMAC?** HMAC cần khóa bí mật trên máy trẻ để kiểm → trích khóa là giả được. Ed25519: máy trẻ chỉ có public key.
14. **Certificate pinning chống được gì? Rủi ro?** Chống MITM bằng chứng chỉ do CA khác cấp (proxy trường học, Wi-Fi giả). Rủi ro: xoay khóa server làm agent "mù" → ghim 2 khóa (hiện tại + dự phòng) hoặc ghim CA riêng.
15. **IDOR là gì, chống ở đâu?** Đổi ID trong URL để truy cập dữ liệu người khác. Chống ở **tầng truy vấn** (repository luôn lọc theo chủ sở hữu), không chỉ ẩn nút.
16. **Trẻ lùi đồng hồ thì sao?** Đếm bằng monotonic, ngày theo giờ server, high-water mark; phát hiện lệch > 120 s và ghi nhận.
17. **Fail-open hay fail-closed?** → ADR-0004 (lai: nội dung fail-closed, thời gian fail-soft sau 7 ngày, lịch đêm giữ).
18. **Nếu kẻ tấn công chiếm server?** Có khóa ký → giả được policy. Giảm thiểu: khóa ký tách file 0600, có thể dùng khóa offline ký policy (nâng cao), audit hash chain, backup; dữ liệu nhạy cảm mã hóa trường.

### Phần mềm

19. **Thêm luật "giờ làm bài chỉ mở app học tập" thì sửa những đâu?** Lớp `HomeworkRule` + `HomeworkFilter` (DNS) + đăng ký Registry + form dashboard; không sửa engine (Open/Closed).
20. **Làm sao test agent Windows trên Linux CI?** Hexagonal: logic ở `ogk_core` + module dùng Port; adapter giả trong `platform/fake`.
21. **Một module chết có làm sập agent không?** Không: Supervisor cô lập và restart từng module với backoff; SCM restart cả tiến trình.
22. **Vì sao gửi sự kiện theo lô 500?** 500 sự kiện gzip ≈ 8–10 KB < cửa sổ khởi đầu TCP IW10 (~14.6 KB) → 1 RTT; ít request; server dễ xử lý.

## 4. Tài liệu tham khảo

- Kurose & Ross, *Computer Networking: A Top-Down Approach*, 9th ed. — slide Ch.1–7 (đính kèm khóa học).
- RFC 1035 (DNS), RFC 6891 (EDNS0), RFC 2308 (negative caching), RFC 7766 (DNS over TCP), RFC 8484 (DoH), RFC 7858 (DoT).
- RFC 9110/9113 (HTTP semantics / HTTP/2), RFC 6455 (WebSocket), RFC 8446 (TLS 1.3), RFC 8785 (JCS), RFC 9457 (Problem Details), RFC 9562 (UUIDv7), RFC 2606/6761 (miền dành riêng thử nghiệm).
- OWASP ASVS 4.0, OWASP Password Storage Cheat Sheet.
- Microsoft Docs: Services (Session 0 isolation), `WTSRegisterSessionNotification`, `Win32_ProcessStartTrace`, Windows Filtering Platform, `Set-DnsClientServerAddress`, `CryptProtectData` (DPAPI).
- Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 và Nghị định 356/2025/NĐ-CP (hiệu lực từ 01/01/2026).
