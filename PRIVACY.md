# PRIVACY.md — Dữ liệu OGK thu thập, vì sao, giữ bao lâu, ai xem

> Nguyên tắc: **trường nào không giải thích được mục đích thì không được tồn tại.** Mọi thay đổi bảng này phải được duyệt trong PR có nhãn `privacy` (agent coding được cấu hình để từ chối thêm trường mà không cập nhật file này).
>
> Cơ sở: Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân — dữ liệu của trẻ em được xử lý khi có sự đồng ý của cha mẹ/người giám hộ (ghi nhận tại bước ghép đôi thiết bị). Dữ liệu chỉ nằm trên máy chủ do gia đình/nhà trường vận hành; **không gửi cho bất kỳ bên thứ ba nào**.

## 1. Sự kiện sử dụng (bảng `usage_event`)

| Trường | Ví dụ | Mục đích | Thời hạn lưu | Ai xem được |
|--------|-------|---------|--------------|-------------|
| `ts` | `2026-10-27T09:15:00Z` | Vẽ biểu đồ theo ngày/tuần; xác định khung giờ | 90 ngày, tự xóa | Phụ huynh của trẻ; trẻ (màn hình "Hôm nay em…") |
| `device_id` | UUID | Phân biệt máy khi trẻ có nhiều máy; gửi lệnh đúng máy | 90 ngày (sự kiện); đến khi gỡ thiết bị (bảng device) | Phụ huynh; trẻ |
| `child_id` | UUID | Gắn sự kiện với đúng trẻ (1 phụ huynh : n trẻ) | 90 ngày | Phụ huynh; trẻ đó |
| `type` | `blocked_domain` | Phân loại hoạt động (9 giá trị cố định) | 90 ngày | Phụ huynh; trẻ |
| `subject` | `youtube.com` / `minecraft.exe` | Top 10 ứng dụng/trang; giải thích lần chặn. **Chỉ tên ứng dụng hoặc tên miền cấp hai (eTLD+1), không URL, không tiêu đề cửa sổ** | 90 ngày | Phụ huynh; trẻ |
| `duration_sec` | `1260` | Tính tổng thời gian; với `domain_query` là *ước lượng số giây có hoạt động trong giờ đó* (số phút có truy vấn × 60) | 90 ngày | Phụ huynh; trẻ |
| `policy_id` | UUID | Biết sự kiện xảy ra dưới luật nào (giải thích "vì sao bị chặn" — NT4) | 90 ngày | Phụ huynh; trẻ |
| `eid` *(metadata vận chuyển)* | UUIDv7 | Khóa chống trùng khi đồng bộ lại sau mất mạng; **không chứa thông tin cá nhân** | Cùng sự kiện | Không hiển thị |

## 2. Tài khoản và thiết bị

| Trường | Mục đích | Bảo vệ | Thời hạn | Ai xem |
|--------|---------|--------|----------|--------|
| Email phụ huynh | Đăng nhập | AES-256-GCM + HMAC để tra cứu | Đến khi xóa tài khoản | Chính phụ huynh; admin (chỉ khi hỗ trợ) |
| Tên hiển thị của phụ huynh (`parent.account_name_enc`, ví dụ "Mẹ") | Cho trẻ biết ai đặt luật / ai khóa máy (NT4: "Luật do **Mẹ** đặt") **mà không lộ email hay id** | AES-256-GCM | Đến khi xóa tài khoản | Phụ huynh; trẻ |
| Người gửi lệnh (`command.created_by`) | Biết ai đã gửi lệnh khóa / thêm giờ (NT4, kiểm toán) | Id nội bộ của tài khoản (không phải email); NULL khi tài khoản bị xóa | Cùng lệnh | Không hiển thị (trẻ chỉ thấy tên hiển thị ở trên) |
| Băm mật khẩu | Xác thực | Argon2id (không đảo ngược) | Đến khi xóa tài khoản | Không ai |
| Bí mật TOTP | Xác thực 2 yếu tố | AES-256-GCM | Đến khi tắt 2FA | Không ai |
| Tên hiển thị của trẻ | Hiển thị trên dashboard | AES-256-GCM | Đến khi xóa trẻ | Phụ huynh; trẻ |
| Ngôn ngữ giao diện của phụ huynh (`parent.locale`: `vi`/`en`) | Hiển thị dashboard đúng ngôn ngữ đã chọn trên mọi thiết bị | Không cần mã hóa (không nhạy cảm) | Đến khi xóa tài khoản | Chính phụ huynh |
| Năm sinh của trẻ | Chọn preset theo độ tuổi (6–11, 12–15) — **không lưu ngày sinh** | AES-256-GCM | Đến khi xóa trẻ | Phụ huynh |
| Fingerprint thiết bị | Nhận biết thiết bị đã ghép đôi, chống ghép trùng | `SHA256(MachineGuid ‖ salt)` — không lưu MAC/serial | Đến khi gỡ thiết bị | Không hiển thị |
| Tên máy (hostname) | Phụ huynh nhận ra "Laptop của An" | AES-256-GCM | Đến khi gỡ thiết bị | Phụ huynh |
| Public key thiết bị | Xác thực thiết bị | Công khai theo bản chất | Đến khi gỡ thiết bị | Không hiển thị |
| Băm refresh token | Phiên thiết bị | SHA-256 | 30 ngày | Không ai |
| Băm mã ghép đôi (`enroll_code`) | Ghép đôi máy mới với đúng trẻ | SHA-256 (không lưu mã gốc) | Hiệu lực 10 phút, dùng 1 lần; xóa cùng trẻ | Không ai |
| Lần cuối thấy thiết bị (`device.last_seen`) | Cảnh báo "máy im lặng N phút" | Không cần mã hóa (chỉ là thời điểm) | Ghi đè mỗi heartbeat; xóa cùng thiết bị | Phụ huynh |
| Phiên bản policy máy đang chạy (`device.last_policy_version`) | Phát hiện máy kẹt ở policy cũ | Không cần mã hóa (một con số) | Ghi đè mỗi heartbeat; xóa cùng thiết bị | Phụ huynh |
| Phiên bản agent (`device.agent_version`) | Hỗ trợ kỹ thuật: biết máy đang cài bản nào | Không cần mã hóa | Ghi đè mỗi heartbeat; xóa cùng thiết bị | Phụ huynh |
| Cờ cảnh báo của heartbeat gần nhất (`device.last_flags`, ví dụ `clock_tamper`, `tray_unavailable`) | Báo phụ huynh khi đồng hồ máy bị chỉnh hoặc tray bị đóng | Chỉ là mã cố định, không chứa nội dung | Ghi đè mỗi heartbeat, không giữ lịch sử; xóa cùng thiết bị | Phụ huynh (cờ do chính máy của trẻ tạo ra) |

Heartbeat (khoảng mỗi phút) còn gửi `state`, `used_today_sec`, `budget_used`, `outbox_len`, `mono_uptime_sec`, `wall_clock_skew_sec`: server chỉ kiểm tra rồi bỏ, **không lưu**. Thời gian dùng máy được tính từ sự kiện (§1). Khi cờ `clock_tamper` vừa bật, server ghi một dòng nhật ký kiểm toán `device.clock_tamper_detected` (không có độ lệch giờ, không có IP; §4).

Cookie `ogk_lang` (`vi`/`en`, 1 năm) chỉ lưu lựa chọn ngôn ngữ ở trang đăng nhập; không dùng để theo dõi.

## 3. Yêu cầu của trẻ (bảng `child_request`)

| Trường | Mục đích | Thời hạn | Ai xem |
|--------|---------|----------|--------|
| `kind` (`more_time` / `wrong_block`) | NT3 — trẻ có tiếng nói | 90 ngày | Phụ huynh; trẻ |
| `subject` (miền/ứng dụng bị chặn) | Phụ huynh biết trẻ khiếu nại cái gì | 90 ngày | Phụ huynh; trẻ |
| `minutes` | Số phút xin thêm | 90 ngày | Phụ huynh; trẻ |
| `reason` (một trong `homework` / `unfinished` / `other`, chỉ với `more_time`) | Lý do xin thêm giờ — **trẻ chọn từ danh sách, không tự gõ chữ**, nên không thu văn bản tự do | 90 ngày | Phụ huynh; trẻ |
| `device_id` | Biết gửi thêm giờ tới máy nào khi phụ huynh duyệt | 90 ngày | Không hiển thị |
| `eid` *(metadata vận chuyển)* | UUIDv7 do agent sinh — chống tạo trùng yêu cầu khi gửi lại sau mất mạng; **không chứa thông tin cá nhân** | Cùng yêu cầu | Không hiển thị |
| `status`, `decided_at` | Phản hồi cho trẻ | 90 ngày | Phụ huynh; trẻ |

## 4. Nhật ký kiểm toán (bảng `audit_log`)

| Trường | Mục đích | Thời hạn | Ai xem |
|--------|---------|----------|--------|
| `ts`, `actor_id`, `actor_role`, `action`, `target` | Minh bạch hai chiều (NT5), trách nhiệm giải trình | 1 năm (dài hơn sự kiện vì là bằng chứng thay đổi luật; không chứa dữ liệu sử dụng) | Phụ huynh; **trẻ xem được thay đổi luật của mình**; admin |
| `ip` | Phát hiện truy cập bất thường vào tài khoản phụ huynh; ghi nơi diễn ra ghép đôi thiết bị (bằng chứng đồng ý `consent_recorded`, Nghị định 13/2023) và nơi phát sinh nghi vấn đánh cắp token thiết bị (`token_reuse_detected`) | 1 năm | Phụ huynh; admin (trẻ không thấy IP) |
| `old_value`, `new_value` | Biết luật thay đổi thế nào | 1 năm | Phụ huynh; trẻ |
| `prev_hash`, `hash` | Phát hiện sửa/xóa nhật ký | 1 năm | Không hiển thị |

Dòng `device.clock_tamper_detected` do hệ thống ghi khi máy của trẻ báo đồng hồ bị chỉnh: chỉ có mã thiết bị và thời điểm (không có độ lệch giờ, không có IP), tối đa 1 dòng/giờ/máy. Như mọi dòng nhật ký, nó được giữ 1 năm kể cả khi máy bị gỡ. Trẻ xem được dòng này cùng các thay đổi luật của mình (NT5).

## 5. Dữ liệu chỉ nằm trên máy trẻ

| Dữ liệu | Mục đích | Thời hạn |
|---------|---------|----------|
| Policy đã ký gần nhất | Hoạt động khi mất mạng | Đến khi có policy mới |
| Outbox sự kiện | Đồng bộ sau khi có mạng | Xóa ngay khi server xác nhận; xóa khi có lệnh `purge` |
| Cache SHA-256 file thực thi (`path, size, mtime, hash`) | Không băm lại file lớn | Đến khi gỡ cài đặt |
| Cache DNS (RAM) | Tăng tốc | Theo TTL, mất khi tắt máy |
| Log kỹ thuật (không chứa `subject`) | Gỡ lỗi | 5 file × 2 MB xoay vòng |
| Ngôn ngữ tray của trẻ (`%APPDATA%\OGK\prefs.json`) | Hiển thị đúng ngôn ngữ trẻ chọn; **không gửi lên server**, phụ huynh không ép được | Đến khi gỡ cài đặt |
| Nhật ký thay đổi quy tắc (`rule_changes.jsonl`): mã quy tắc, số liệu, tên miền và ứng dụng bị chặn, phán quyết theo danh mục và mức SafeSearch, tên hiển thị của phụ huynh, thời điểm phát hành policy và bản chụp quy tắc để so sánh (gồm mã băm file thực thi) | Trẻ xem được cha mẹ đã thay đổi quy tắc nào, kể cả khi mất mạng | Giữ tối đa 100 mục mới nhất. Lệnh `purge` giữ lại tệp vì tệp lưu quy tắc. Xóa khi gỡ cài đặt |

## 6. Những gì OGK **KHÔNG BAO GIỜ** thu thập

URL đầy đủ · tiêu đề cửa sổ · nội dung tin nhắn/email/tài liệu · phím gõ · ảnh chụp màn hình · camera/micro · vị trí · danh bạ · lịch sử trình duyệt chi tiết · MAC/serial thiết bị thô · nội dung truy vấn tìm kiếm.

## 7. Quyền của phụ huynh và trẻ

- **Xem:** cả hai cùng xem một bộ báo cáo (trẻ xem bản thân thiện).
- **Xóa:** nút "Xóa toàn bộ dữ liệu của con tôi" xóa ngay trên server (1 transaction) và gửi lệnh xóa bộ đệm tới mọi thiết bị của trẻ.
- **Gỡ thiết bị:** thu hồi token, xóa dữ liệu thiết bị; gỡ cài đặt khôi phục cấu hình mạng.
- **Xuất dữ liệu:** (có thì tốt) tải JSON toàn bộ dữ liệu của trẻ.
