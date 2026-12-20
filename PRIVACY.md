# PRIVACY.md — Dữ liệu OGK thu thập, vì sao, giữ bao lâu, ai xem

> Nguyên tắc: **trường nào không giải thích được mục đích thì không được tồn tại.** Mọi thay đổi bảng này phải được duyệt trong PR có nhãn `privacy` (agent coding được cấu hình để từ chối thêm trường mà không cập nhật file này).
>
> Các dòng đánh dấu *(T-084)* mô tả dữ liệu của thiết kế nhiều hồ sơ đã được duyệt trong `docs/specs/T-084.md`; dữ liệu này chỉ tồn tại sau khi thiết kế được triển khai.
>
> Cơ sở: Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân — dữ liệu của trẻ em được xử lý khi có sự đồng ý của cha mẹ/người giám hộ (ghi nhận tại bước ghép đôi thiết bị). Dữ liệu chỉ nằm trên máy chủ do gia đình/nhà trường vận hành; **không gửi cho bất kỳ bên thứ ba nào**. Ngoại lệ **duy nhất** của dự án, do cả nhóm quyết định: thư đăng ký và thư đặt lại mật khẩu của phụ huynh trong **bản demo** được gửi qua Gmail (xem đoạn "Gửi email qua Gmail" ở mục 2); dữ liệu của trẻ không bao giờ nằm trong các thư này. Dữ liệu tài khoản của chính phụ huynh (email, tên hiển thị, hash mật khẩu, ngôn ngữ) được xử lý để cung cấp tài khoản mà phụ huynh tự đăng ký, với sự đồng ý của họ khi tạo tài khoản; tổ chức hoặc công ty vận hành máy chủ chịu trách nhiệm về dữ liệu trên máy chủ đó.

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
| Email phụ huynh | Đăng nhập | AES-256-GCM + HMAC để tra cứu | Đến khi xóa tài khoản | Chính phụ huynh; bên vận hành, qua CLI trên server (chỉ khi hỗ trợ) |
| Tên hiển thị của phụ huynh (`parent.account_name_enc`, ví dụ "Mẹ") | Cho trẻ biết ai đặt luật / ai khóa máy (NT4: "Luật do **Mẹ** đặt") **mà không lộ email hay id** | AES-256-GCM | Đến khi xóa tài khoản | Phụ huynh; trẻ |
| Người gửi lệnh (`command.created_by`) | Biết ai đã gửi lệnh khóa / thêm giờ (NT4, kiểm toán) | Id nội bộ của tài khoản (không phải email); NULL khi tài khoản bị xóa | Cùng lệnh. Chưa có job xóa lệnh cũ: dự kiến 30 ngày ở T-046 (chưa có code), đến lúc đó lệnh nằm trong bảng đến khi xóa trẻ | Không hiển thị (trẻ chỉ thấy tên hiển thị ở trên) |
| Luật đã ký của trẻ trên máy chủ (bảng `policy`: quota, lịch 7×48, ngân sách theo nhóm, ứng dụng (tên, mã băm) và tên miền được cho phép hoặc chặn, phán quyết theo nhóm, mức SafeSearch, tên hiển thị của phụ huynh trong `set_by`, người phát hành `created_by`) | Gửi luật đã ký xuống máy của trẻ (`GET /policy`); biết một sự kiện xảy ra dưới luật nào (NT4). Mỗi lần phụ huynh sửa luật là một phiên bản mới, bản cũ không bị sửa. Khoảng 4 ngày một lần server cũng lưu một phiên bản gia hạn với đúng luật cũ để chính sách không hết hạn (F4.7); bản gia hạn không ghi audit | Chữ ký Ed25519 (chống sửa); `created_by` là id tài khoản nội bộ, không phải email | Bản mới nhất: đến khi xóa trẻ. Bản cũ hơn: 90 ngày kể từ khi bị thay bằng bản mới hơn (khớp thời hạn của sự kiện), sau đó tự xóa (đã lên kế hoạch ở T-046, chưa có code: đến lúc đó bản cũ vẫn nằm trong bảng) | Phụ huynh; trẻ (luật trên máy của mình và nhật ký thay đổi) |
| Băm mật khẩu | Xác thực | Argon2id (không đảo ngược) | Đến khi xóa tài khoản | Không ai |
| Phiên đăng nhập của phụ huynh (`session`: SHA-256 của mã phiên, id tài khoản, thời điểm hết hạn, bí mật CSRF của phiên) | Giữ phụ huynh đăng nhập 12 giờ trên một thiết bị; chống CSRF cho mọi thao tác ghi (T-050) | Chỉ lưu SHA-256 của mã phiên (cookie mới có mã gốc); bí mật CSRF ngẫu nhiên, khác nhau mỗi phiên | 12 giờ. Đăng xuất xóa dòng ngay; dòng hết hạn bị xóa khi cookie đó được gửi lại hoặc ở lần đăng nhập kế tiếp của phụ huynh (chưa có job dọn định kỳ) | Không ai |
| Bộ đếm đăng nhập sai (`parent.failed_logins`, `parent.locked_until`) | Khóa đăng nhập 15 phút sau 5 lần sai mật khẩu (04 §5.2) | Không cần mã hóa (một con số và một thời điểm) | Về 0 khi đăng nhập đúng; bên vận hành có thể mở khóa bằng CLI (`unlock-parent`) | Không ai |
| Bí mật TOTP | Xác thực 2 yếu tố | AES-256-GCM | Đến khi tắt 2FA | Không ai |
| Tên hiển thị của trẻ | Hiển thị trên dashboard | AES-256-GCM | Đến khi xóa trẻ | Phụ huynh; trẻ |
| Ngôn ngữ giao diện của phụ huynh (`parent.locale`: `vi`/`en`) | Hiển thị dashboard đúng ngôn ngữ đã chọn trên mọi thiết bị | Không cần mã hóa (không nhạy cảm) | Đến khi xóa tài khoản | Chính phụ huynh |
| Năm sinh của trẻ | Chọn preset theo độ tuổi (6–11, 12–15) — **không lưu ngày sinh** | AES-256-GCM | Đến khi xóa trẻ | Phụ huynh |
| Fingerprint thiết bị | Nhận biết thiết bị đã ghép đôi, chống ghép trùng | `SHA256(MachineGuid ‖ salt)` — không lưu MAC/serial | Đến khi gỡ thiết bị | Không hiển thị |
| Tên máy (hostname) | Phụ huynh nhận ra "Laptop của An" | AES-256-GCM | Đến khi gỡ thiết bị | Phụ huynh |
| Public key thiết bị | Xác thực thiết bị | Công khai theo bản chất | Đến khi gỡ thiết bị | Không hiển thị |
| Băm refresh token | Phiên thiết bị | SHA-256 | 30 ngày | Không ai |
| Băm mã ghép đôi (`enroll_code`) | Ghép đôi máy mới với đúng trẻ, hoặc thêm một trẻ khác vào máy đã ghép đôi | SHA-256 (không lưu mã gốc) | Hiệu lực 10 phút, dùng 1 lần; xóa cùng trẻ | Không ai |
| Yêu cầu đăng ký (`signup_request`: email đã mã hóa, HMAC của email, băm token, ngôn ngữ, thời điểm tạo, hết hạn, đã dùng) | Xác minh người đăng ký đọc được hộp thư của email đó trước khi tạo tài khoản, để không ai đăng ký được bằng email của người khác (T-085) | Email: AES-256-GCM, tra cứu bằng HMAC; token: chỉ lưu SHA-256 | Link hết hạn sau 15 phút, dùng một lần; email mã hóa bị xóa ngay khi link được dùng; dòng dữ liệu giữ 24 giờ kể từ lúc tạo (để đếm giới hạn 3 mail mỗi địa chỉ và 50 mail mỗi ngày), rồi xóa trong ngày kế tiếp cùng email mã hóa nếu link chưa dùng | Không ai |
| Mã đặt lại mật khẩu (`password_reset`: băm token, thời điểm tạo, hết hạn, đã dùng) | Cho phụ huynh tự đặt lại mật khẩu qua link gửi email (T-085) | Chỉ lưu SHA-256 (link không được lưu ở server) | Link hết hạn sau 5 phút, dùng một lần; dòng dữ liệu giữ 24 giờ kể từ lúc tạo (để đếm giới hạn 20 mail/ngày), rồi xóa trong ngày kế tiếp | Không ai |
| Lần cuối thấy thiết bị (`device.last_seen`) | Cảnh báo "máy im lặng N phút" | Không cần mã hóa (chỉ là thời điểm) | Ghi đè mỗi heartbeat; xóa cùng thiết bị | Phụ huynh |
| Phiên bản policy máy đang chạy (`device.last_policy_version`) | Phát hiện máy kẹt ở policy cũ | Không cần mã hóa (một con số) | Ghi đè mỗi heartbeat; xóa cùng thiết bị | Phụ huynh |
| Phiên bản agent (`device.agent_version`) | Hỗ trợ kỹ thuật: biết máy đang cài bản nào | Không cần mã hóa | Ghi đè mỗi heartbeat; xóa cùng thiết bị | Phụ huynh |
| Cờ cảnh báo của heartbeat gần nhất (`device.last_flags`, ví dụ `clock_tamper`, `tray_unavailable`) | Báo phụ huynh khi đồng hồ máy bị chỉnh hoặc tray bị đóng | Chỉ là mã cố định, không chứa nội dung | Ghi đè mỗi heartbeat, không giữ lịch sử; xóa cùng thiết bị | Phụ huynh (cờ do chính máy của trẻ tạo ra) |
| *(T-084)* Chủ sở hữu thiết bị (`device.parent_id`) | Máy thuộc về phụ huynh đã ghép đôi nó, nên xóa một trẻ không bao giờ xóa máy hay dữ liệu của anh/chị/em | Id tài khoản nội bộ | Đến khi gỡ thiết bị hoặc xóa tài khoản | Không hiển thị |
| *(T-084)* Việc gỡ một trẻ khỏi máy đang chờ hoàn tất (`device_removal`: `device_id`, `child_id`, `created_at`, id của lệnh gửi gần nhất, `done_at`) | Bảo đảm máy xóa dữ liệu của trẻ trên máy sau khi gỡ liên kết hoặc xóa trẻ, kể cả khi máy đang offline, bằng một lệnh có chữ ký | Chỉ có id nội bộ | Đến khi máy báo đã dọn xong (dòng đã xong bị xóa ở lần chạy dọn dữ liệu hằng ngày), hoặc đến khi thiết bị bị thu hồi; ghép đôi lại cùng trẻ đó thì dòng đang chờ bị xóa ngay | Phụ huynh |
| *(T-084)* Liên kết giữa thiết bị và trẻ (`device_profile`: `device_id`, `child_id`, `created_at`) | Nhiều trẻ có thể dùng chung một máy và một trẻ có thể dùng nhiều máy; kiểm tra sự kiện hoặc lệnh nêu đúng trẻ thật sự dùng máy đó. **Không chứa tên tài khoản Windows hay SID** | Chỉ có id nội bộ | Đến khi xóa trẻ, thiết bị hoặc liên kết | Phụ huynh |
| *(T-084)* Trẻ được lệnh nhắm tới (`command.child_id`) | Lệnh khóa, thêm giờ hoặc xóa dữ liệu chỉ tác động lên một trẻ (là một phần của lệnh đã ký) | Id nội bộ | Như lệnh | Không hiển thị |
| Kết quả lệnh (`command.result`, `command.code`) và hạn của lệnh (`command.not_after`) *(T-044)* | Cho phụ huynh biết lệnh khóa / thêm giờ đã có hiệu lực chưa ("xong" hay "chưa áp dụng: tray đã đóng"); giới hạn lệnh sống 5 phút để một lệnh cũ không bất ngờ khóa máy của trẻ | Chỉ là mã cố định (`done`/`rejected`, ví dụ `gate_closed`) và một thời điểm; không chứa dữ liệu sử dụng | Như lệnh | Phụ huynh |
| Tên người gửi lệnh (`command.actor_display_enc`) *(T-044)* | Để trẻ biết ai đã khóa máy hay cho thêm giờ (NT4); **dự kiến**: màn hình khóa hiện vẫn ghi người đặt policy, việc hiện người gửi lệnh là phần SV-Client làm tiếp. Lưu một bản để khi gửi lại lệnh qua heartbeat, chữ ký vẫn đúng từng byte dù phụ huynh sau đó đổi tên hay xóa tài khoản. Là tên hiển thị phụ huynh đã chọn, sao chép từ `parent.account_name_enc`, nằm trong lệnh đã ký, tối đa 64 ký tự | **Dự kiến** AES-256-GCM qua `FieldCipher` (T-051); hiện lưu **dạng rõ** (`PlainFieldCipher`), như tên hiển thị ở trên | Như lệnh | Phụ huynh; trẻ (dự kiến hiện trên màn hình khóa, chưa có) |

**Tạm thời, tới khi xong T-051:** email, tên hiển thị của phụ huynh (kể cả bản sao trong `command.actor_display_enc`), tên hiển thị của trẻ và năm sinh của trẻ đang được lưu **dạng rõ** trong cơ sở dữ liệu, chưa mã hóa AES-256-GCM như cột "Bảo vệ" ghi. Mật khẩu vẫn được băm bằng Argon2id, và email được tra cứu bằng HMAC-SHA256 với một khóa riêng nằm ngoài cơ sở dữ liệu (`OGK_LOOKUP_KEY_FILE`, T-050). Mọi chỗ ghi các trường này đều đi qua một lớp mã hóa (`FieldCipher`), nên T-051 chỉ cần thay lớp đó và chuyển các dòng cũ.

Để giới hạn tốc độ (04 §5.2), server giữ **trong RAM** (không ghi đĩa, mất khi khởi động lại): địa chỉ IP của client (IPv6 tính theo khối /64) và mã phiên đã băm của phụ huynh đã đăng nhập, mỗi mục chỉ đến khi bộ đếm của nó hồi đầy (tối đa 1 phút sau request cuối của IP hay phiên đó; mục được xóa ở request kế tiếp mà server nhận); và HMAC của những email **không có tài khoản** bị nhập sai mật khẩu (để email không tồn tại cũng bị khóa giống email thật, không ai dò được email nào đã đăng ký). Bộ đếm HMAC email này không tự hết hạn theo thời gian, vì nếu hết hạn thì nó sẽ khác bộ đếm của tài khoản thật (lưu trong cơ sở dữ liệu) và để lộ email nào đã đăng ký: nó được giữ đến khi server khởi động lại, hoặc bị đẩy ra khi bảng đầy (tối đa 10 000 mục, mục cũ nhất chưa bị khóa đi trước).

Heartbeat (khoảng mỗi phút) còn gửi `state`, `used_today_sec`, `budget_used`, `outbox_len`, `mono_uptime_sec`, `wall_clock_skew_sec`: server chỉ kiểm tra rồi bỏ, **không lưu**. Thời gian dùng máy được tính từ sự kiện (§1). Khi cờ `clock_tamper` vừa bật, server ghi một dòng nhật ký kiểm toán `device.clock_tamper_detected` (không có độ lệch giờ, không có IP; §4).

Cookie `ogk_lang` (`vi`/`en`, 1 năm) chỉ lưu lựa chọn ngôn ngữ ở trang đăng nhập; không dùng để theo dõi.

Cookie `__Host-ogk_pre` (giá trị ngẫu nhiên, 1 giờ) chỉ dùng chống CSRF trên các trang khi chưa đăng nhập: trang đăng nhập (T-050) và bốn trang của T-085 (đăng ký, hoàn tất đăng ký, quên mật khẩu, đặt mật khẩu mới); nó bị xóa khi đăng nhập hoặc đăng ký xong. Thời điểm phát trang (dùng để chặn bot gửi form quá nhanh) nằm trong token của trang, không lưu ở đâu khác. Cookie phiên `ogk_sid` (`HttpOnly; Secure; SameSite=Lax`, 12 giờ) chỉ chứa một mã phiên ngẫu nhiên. Không cookie nào dùng để theo dõi.

Chưa có chức năng tự xóa tài khoản (T-085): tài khoản và dữ liệu đi kèm được giữ đến khi bên vận hành máy chủ xóa. Việc xóa gồm hai bước: trước hết gỡ mọi hồ sơ trẻ khỏi các máy để từng máy tự dọn dữ liệu cục bộ và xác nhận; sau đó mới xóa tài khoản và dữ liệu trên máy chủ, khi mọi máy đã xác nhận hoặc đã quá 30 ngày không kết nối (T-046, T-084). Log kỹ thuật của máy chủ không chứa email, mật khẩu, tên hiển thị hay `subject`: log của ứng dụng chỉ giữ các khóa trong một danh sách cho phép (id nội bộ kể cả `cmd_id`, mã lỗi, số đếm, loại lệnh `kind` và cờ `pushed`; bộ lọc `keep_allowed_keys`), và thông báo lỗi cơ sở dữ liệu trong traceback không kèm giá trị của câu lệnh. Riêng log truy cập của uvicorn ghi địa chỉ IP của client, method, đường dẫn (có thể chứa id nội bộ của trẻ hay thiết bị) và mã trạng thái của từng request; bên vận hành có thể tắt nó bằng `--no-access-log`. Mọi log được giữ theo cấu hình xoay vòng log của bên vận hành.

Khi phụ huynh đăng ký hoặc yêu cầu đặt lại mật khẩu (T-085), địa chỉ email của họ và link (đăng ký: 15 phút; đặt lại: 5 phút; dùng một lần) được gửi qua máy chủ SMTP: Gmail trong bản demo (đoạn dưới), máy chủ mail của tổ chức vận hành khi triển khai thật. Email không chứa dữ liệu của trẻ hay địa chỉ IP. Sau đó, như mọi email, thư còn đi qua nhà cung cấp hộp thư của chính phụ huynh (ví dụ Gmail hoặc Outlook, do phụ huynh chọn khi đăng ký bằng địa chỉ đó). Mail báo "mật khẩu đã được đổi", và mail báo "đã tắt xác minh hai bước" (khi bên vận hành tắt theo yêu cầu hỗ trợ của phụ huynh), chỉ có thời điểm và cách liên hệ bên vận hành, không có link. Máy chủ không gửi thư nào khác (không có thư "bạn đã có tài khoản", không có thư quảng cáo).

**Gửi email qua Gmail (chỉ trong bản demo của đồ án; ngoại lệ duy nhất về bên thứ ba).** Trong bản demo, thư đăng ký và thư đặt lại mật khẩu được gửi qua máy chủ SMTP của Google (`smtp.gmail.com`), từ một tài khoản Gmail riêng mà nhóm chỉ dùng cho đồ án.
- *Lý do:* máy lab không gửi thư tới hộp thư thật được (nhà mạng chặn cổng 25 gửi ra, thư từ IP gia đình bị coi là spam). Không có Gmail thì phụ huynh không nhận được link trên điện thoại, nên không đăng ký hay đặt lại mật khẩu được.
- *Dữ liệu gửi đi:* địa chỉ email của phụ huynh, link (có token dùng một lần, hết hạn sau 15 phút với đăng ký, 5 phút với đặt lại), thời điểm gửi và ngôn ngữ thư. Không có dữ liệu của trẻ, không có địa chỉ IP, không có mật khẩu.
- *Ai đọc được:* Google; nhà cung cấp hộp thư của phụ huynh; thành viên nhóm giữ tài khoản Gmail gửi (Gmail tự lưu một bản sao mỗi thư vào mục Đã gửi).
- *Bảo vệ:* tài khoản bật xác minh 2 bước, chỉ một thành viên giữ; App Password chỉ nằm trong một file mà chỉ máy chủ đọc được; tối đa 50 thư đăng ký và 100 thư đặt lại mỗi ngày.
- *Thời gian lưu:* mục Đã gửi được xóa sau mỗi buổi test hoặc demo; App Password bị thu hồi và tài khoản Gmail bị xóa khi kết thúc học phần. Link trong thư hết tác dụng sau thời hạn hoặc sau một lần dùng, vì máy chủ chỉ lưu hash của token. Thư trong hộp thư của phụ huynh do phụ huynh tự quản lý.
- *Bản triển khai thật:* dùng máy chủ mail của tổ chức vận hành, không dùng tài khoản Gmail của nhóm.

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
| `ts`, `actor_id`, `actor_role`, `action`, `target` | Minh bạch hai chiều (NT5), trách nhiệm giải trình | 1 năm (dài hơn sự kiện vì là bằng chứng thay đổi luật; không chứa dữ liệu sử dụng) | Phụ huynh; **trẻ xem được thay đổi luật của mình**; bên vận hành (qua CLI) |
| `ip` | Phát hiện truy cập bất thường vào tài khoản phụ huynh; ghi nơi phụ huynh tạo mã ghép đôi (`device.enroll_code_issued`) và tạo hồ sơ trẻ (`child.created`), nơi diễn ra ghép đôi thiết bị (bằng chứng đồng ý `consent_recorded`, Nghị định 13/2023) và nơi phát sinh nghi vấn đánh cắp token thiết bị (`token_reuse_detected`); **không** ghi khi tạo tài khoản (`parent.registered` để `ip` trống, T-085) | 1 năm | Phụ huynh; bên vận hành, qua CLI (trẻ không thấy IP) |
| `old_value`, `new_value` | Biết luật thay đổi thế nào | 1 năm | Phụ huynh; trẻ |
| `prev_hash`, `hash` | Phát hiện sửa/xóa nhật ký | 1 năm | Không hiển thị |

Dòng `device.clock_tamper_detected` do hệ thống ghi khi máy của trẻ báo đồng hồ bị chỉnh: chỉ có mã thiết bị và thời điểm (không có độ lệch giờ, không có IP), tối đa 1 dòng/giờ/máy. Như mọi dòng nhật ký, nó được giữ 1 năm kể cả khi máy bị gỡ. Trẻ được dự định xem dòng này cùng các thay đổi luật của mình (NT5); hiện chưa có màn hình tray hay trang nhật ký nào hiển thị nó, nên cho tới khi có task làm việc đó, trẻ chưa thấy được những gì được báo cáo.

Dòng `policy.quota_updated` và `policy.schedule_updated` do phụ huynh sửa luật tạo ra (T-020): mỗi dòng chứa quota hoặc lưới lịch cũ và mới, id tài khoản và IP của phụ huynh, và số phiên bản mới. Như mọi dòng nhật ký, chúng được giữ 1 năm kể cả sau khi trẻ bị xóa, vì là bằng chứng ai đã đổi luật và khi nào (NT5). IP được giữ vì cùng lý do với cột `ip` ở trên: phát hiện một người lạ dùng tài khoản phụ huynh để đổi luật. Trẻ xem được các dòng này nhưng không thấy IP.

*(T-032)* Các dòng luật được ghi khi phụ huynh sửa luật theo nhóm, miền, ứng dụng hoặc SafeSearch, hoặc áp preset theo tuổi, và một lần khi tạo trẻ 6–11 tuổi kèm preset: `policy.category_blocked`, `policy.category_unblocked`, `policy.category_updated`, `policy.budget_updated`, `policy.domain_blocked`, `policy.domain_unblocked`, `policy.domain_rule_updated`, `policy.app_blocked`, `policy.app_unblocked`, `policy.app_rule_updated`, `policy.safesearch_updated` và `policy.preset_applied`. `old_value` và `new_value` chứa luật phụ huynh đã đặt (đuôi miền, tên file và hash của ứng dụng, nhóm, verdict, ngân sách theo phút) và số phiên bản mới: là luật của chính gia đình, **không bao giờ là trang trẻ đã xem hay ứng dụng trẻ đã chạy**. `policy.preset_applied` chỉ chứa số đếm (số miền và ứng dụng đã thêm, số dòng bị bỏ qua vì thuộc allowlist NT6), không liệt kê hàng trăm luật. Các dòng này được giữ 1 năm kể cả sau khi trẻ bị xóa, nên luật của một gia đình tồn tại lâu hơn các phiên bản policy cũ (xóa 90 ngày sau khi bị thay, mục 2); đó là cái giá của bằng chứng ai đã đổi gì (NT5). Mỗi dòng cũng chứa id tài khoản và IP của phụ huynh như ở trên. Trẻ xem được các dòng này nhưng không thấy IP; hiện chưa có màn hình tray hay trang nhật ký nào hiển thị chúng (T-047).

Dòng `command.issued` do phụ huynh bấm Khóa / Mở khóa / Thêm giờ tạo ra (T-044): chứa id tài khoản và IP của phụ huynh, loại lệnh, số phút (nếu có), id thiết bị và id lệnh; không có dữ liệu sử dụng và không có tên. Như mọi dòng nhật ký, được giữ 1 năm kể cả sau khi trẻ bị xóa (NT5). Trẻ xem được dòng này nhưng không thấy IP. Kết quả lệnh nằm ở bảng `command`, không phải nhật ký.

*(T-084, T-094)* Dòng `device.deprovisioned` sẽ do hệ thống ghi khi server thu hồi một máy **idle**, tức máy không còn hồ sơ trẻ nào mà mọi lệnh `deprovision` có chữ ký đều có kết quả `done`, hoặc máy đã idle 30 ngày (T-084 §3.10). Không heartbeat nào thu hồi máy. Dòng này chỉ có mã thiết bị và thời điểm (không có IP, không có dữ liệu sử dụng), mỗi máy một dòng. Như mọi dòng nhật ký, nó được giữ 1 năm kể cả khi máy bị gỡ; phụ huynh xem được.

Dòng `child.created` (T-050) ghi khi phụ huynh tạo hồ sơ trẻ: id tài khoản và IP của phụ huynh, mã trẻ, nhóm tuổi (`age_preset`) và số phiên bản policy đầu tiên; **không có tên, không có năm sinh** của trẻ. Dòng `device.enroll_code_issued` (T-050) ghi khi phụ huynh tạo mã ghép đôi: id tài khoản và IP của phụ huynh, mã trẻ, thời điểm mã hết hạn và phiên bản của tài liệu này mà phụ huynh đã đọc trước khi đồng ý (`consent_version`, Nghị định 13/2023); **không có mã ghép đôi**. Trẻ xem được hai dòng này nhưng không thấy IP. Đăng nhập thành công **không** được ghi vào nhật ký, để thời điểm và IP đăng nhập của phụ huynh không vào một nhật ký mà trẻ xem được một phần.

Với thao tác chạy qua CLI trên server, audit ghi `actor_role = system` và tên user Linux của người vận hành (`operator`, kèm `via = "cli"`), để biết ai chịu trách nhiệm (T-085). Hai lệnh hiện có ghi `device.revoked` (thu hồi một máy) và `account.unlocked` (mở khóa đăng nhập của một phụ huynh; chỉ xóa bộ đếm sai mật khẩu, không đụng tới máy của trẻ). Lệnh `list-devices` chỉ in mã, trạng thái và lần cuối thấy của thiết bị, không ghi nhật ký. Không có tài khoản admin.

Khi máy chủ dùng hết hạn mức mail trong ngày, audit ghi một dòng `mail.quota_exhausted` (`actor_role = system`) chỉ với tên luồng (đăng ký hoặc đặt lại), để bên vận hành biết; dòng này không có email hay IP (T-085).

IPC `PolicyChanges` và góc nhìn của trẻ trên trang nhật ký kiểm toán chỉ hiển thị thay đổi luật đã ký và tên hiển thị (`actor_display`); không gửi IP, email hay dữ liệu sử dụng bổ sung.

## 5. Dữ liệu chỉ nằm trên máy trẻ

| Dữ liệu | Mục đích | Thời hạn |
|---------|---------|----------|
| Policy đã ký gần nhất của **từng trẻ** gắn với máy này (`policies\<child_id>.json`) và mốc chống rollback (`<child_id>.floor`) | Hoạt động khi mất mạng; nhiều trẻ có thể dùng chung máy, mỗi trẻ có quy tắc riêng | Đến khi có policy mới; bị xóa cho một trẻ khi trẻ bị gỡ liên kết hoặc khi gỡ cài đặt máy |
| *(T-084)* Ánh xạ tài khoản–trẻ (`profiles.json`: SID tài khoản Windows → `child_id`) | Biết quy tắc của trẻ nào áp dụng khi một tài khoản Windows đang dùng máy. **Không bao giờ gửi lên server, không bao giờ ghi vào bất kỳ log nào, chỉ SYSTEM và Administrators đọc được**; tên tài khoản hoàn toàn không được lưu | Xóa khi hồ sơ bị gỡ liên kết hoặc khi gỡ cài đặt |
| *(T-084)* Bộ đếm theo từng trẻ (`state.json`: ngày, số giây đã dùng, ngân sách theo danh mục, và các trường agent đã giữ sẵn ở đó — mốc thời gian tin cậy, trạng thái cảnh báo, số phút cộng thêm, tên phụ huynh đã khóa, lịch ghi đè) | Giữ hạn mức hằng ngày đúng qua các lần khởi động lại và khi các trẻ đổi tài khoản. Lệnh `purge` không đặt lại các bộ đếm này (làm vậy sẽ tặng thêm giờ miễn phí) | Đến khi trẻ bị gỡ liên kết hoặc gỡ cài đặt máy |
| Sổ thời lượng sử dụng theo chương trình hôm nay (`state.json`): tên tệp thực thi, mã danh mục và số giây đã dùng hôm nay, tối đa 100 mục | Hiển thị cho trẻ trong khay hệ thống («Hôm nay con đã dùng gì»). Cho đến khi có ánh xạ tài khoản–trẻ (T-084), tài khoản Windows nào đang dùng máy đều xem được sổ này, nên máy chỉ nên do một trẻ dùng. Không bao giờ gửi lên máy chủ, ghi vào nhật ký hay tệp trạng thái. Tệp `state.json` chỉ SYSTEM và Administrators đọc được sau khi bộ cài đặt siết quyền thư mục dữ liệu (T-060/T-053); trước đó các tài khoản cục bộ khác có thể đọc được | Xóa khi sang ngày mới và khi chạy lệnh `purge` (giữ nguyên bộ đếm). *(Dự kiến: khi trẻ bị gỡ liên kết, T-084, và khi gỡ cài đặt, T-060; cho đến lúc đó script gỡ dịch vụ khi phát triển vẫn giữ lại tệp.)* |
| *(T-084)* Dấu đang dọn dữ liệu (`deprovision.json`: các `child_id` đang được xóa, có đang hủy ghép đôi cả máy hay không, thời điểm bắt đầu) | Xóa xong dữ liệu của trẻ kể cả khi máy bị treo hoặc khởi động lại giữa chừng, và không bao giờ kích hoạt lại một trẻ đang bị xóa | Xóa ngay khi dọn xong |
| *(T-084)* Giá trị cũ của thiết lập chuyển đổi người dùng nhanh của Windows (do installer lưu) | Khôi phục thiết lập của máy khi gỡ cài đặt; áp dụng cho cả máy, không theo từng trẻ | Đến khi gỡ cài đặt |
| Outbox sự kiện (`outbox.sqlite3`, tệp WAL/SHM và bản lỗi được cách ly) | Đồng bộ sự kiện sau khi có mạng | Hàng đợi tối đa 50.000 sự kiện. Xóa từng sự kiện khi server xác nhận; lệnh `purge` xóa cả hàng đợi và bản cách ly *(T-084: mỗi dòng mang `child_id` và `purge` của một trẻ chỉ xóa các dòng của trẻ đó)* |
| Mã lệnh đã dùng và hạn dùng (`seen_commands.json`) | Ngăn chạy lại lệnh đã ký. Tệp chỉ chứa mã lệnh, hạn dùng (`not_after`) và hai mốc chống phát lại (đặt khi phát hiện tệp bị hỏng, hoặc khi dọn mã cũ); không chứa dữ liệu về trẻ | Mỗi mã được giữ ít nhất đến `not_after` + 1 giờ và được dọn ở lần ghi nhận lệnh kế tiếp sau đó. Tối đa 512 mã; khi đầy, lệnh mới bị từ chối chứ không bỏ mã cũ. Hai mốc được giữ lại trong tệp. Lệnh `purge` giữ lại tệp, nếu không lệnh cũ có thể bị phát lại. Tệp được xóa khi gỡ cài đặt bằng bộ cài đặt dự kiến ở T-060 (script gỡ dịch vụ dùng khi phát triển hiện vẫn giữ lại thư mục dữ liệu) |
| Refresh token và dấu băm khi đang xoay token (`secrets/refresh_token.bin`, `secrets/refresh_uncertain.bin` trên Windows, mã hóa bằng DPAPI) | Xác thực thiết bị và tránh dùng lại token khi chưa rõ kết quả xoay | Thay token khi xoay thành công. Xóa dấu băm khi biết kết quả an toàn; nếu kết quả chưa rõ thì giữ dấu băm. Access token chỉ nằm trong bộ nhớ. Được xóa khi gỡ cài đặt bằng bộ cài đặt dự kiến ở T-060 (script gỡ dịch vụ dùng khi phát triển hiện vẫn giữ lại thư mục dữ liệu). Lệnh `purge` giữ lại cả hai tệp vì chúng là thông tin xác thực của thiết bị chứ không phải dữ liệu của trẻ |
| Cache SHA-256 file thực thi (`path, size, mtime, hash`) | Không băm lại file lớn | Đến khi gỡ cài đặt |
| Cache DNS (RAM) | Tăng tốc | Theo TTL, mất khi tắt máy |
| Log kỹ thuật (không chứa `subject`; chỉ có mã sự kiện cố định, ví dụ `dot_fallback`, `dot_pin_mismatch`, `dot_connected`; không bao giờ có tên truy vấn, địa chỉ resolver hay pin) | Gỡ lỗi | 5 file × 2 MB xoay vòng |
| Cài đặt DNS-over-TLS tùy chọn trong `%ProgramData%\OGK\config.toml` (`dot_mode`, `dot_server` = địa chỉ IP của resolver, `dot_pin_sha256` = hash của khóa công khai của nó) | Mã hóa chặng tới resolver của gia đình và ghim khóa của nó (T-064); do phụ huynh hoặc quản trị viên đặt, tài khoản Standard không sửa được file (T-053); **không bao giờ gửi lên server** | Đến khi gỡ cài đặt; phụ huynh/quản trị viên xem được |
| Bộ nhớ "không có DoT" (theo từng địa chỉ resolver) | Không thử lại resolver đã không trả lời DoT ở mọi truy vấn | 10 phút, chỉ trong RAM, mất khi khởi động lại |
| Ngôn ngữ tray của trẻ (`%APPDATA%\OGK\prefs.json`) | Hiển thị đúng ngôn ngữ trẻ chọn; **không gửi lên server**, phụ huynh không ép được | Đến khi gỡ cài đặt |
| Nhật ký thay đổi quy tắc, mỗi trẻ một tệp (`rule_changes\<child_id>.jsonl`): mã quy tắc, số liệu, tên miền và ứng dụng bị chặn, phán quyết theo danh mục và mức SafeSearch, tên hiển thị của phụ huynh, thời điểm phát hành policy và bản chụp quy tắc để so sánh (gồm mã băm file thực thi) | Trẻ xem được cha mẹ đã thay đổi quy tắc nào, kể cả khi mất mạng | Giữ tối đa 100 mục mới nhất cho mỗi trẻ. Lệnh `purge` giữ lại tệp vì tệp lưu quy tắc. Tray của một trẻ chỉ đọc tệp của trẻ đó. Xóa khi trẻ bị gỡ liên kết hoặc khi gỡ cài đặt |
| Tin nhắn giữa tray và service qua kênh cục bộ (named pipe): trạng thái, thời gian còn lại, số giây đã dùng hôm nay theo từng chương trình, mã lý do, tên ứng dụng hoặc tên miền bị chặn, số giây không thao tác, tên file chương trình đang dùng, lời xin của trẻ | Hiển thị cho trẻ và đếm giờ đúng; **kênh này không gửi gì ra khỏi máy** | Chỉ trong bộ nhớ, kênh này không lưu |

## 6. Những gì OGK **KHÔNG BAO GIỜ** thu thập

Tên tài khoản Windows (chỉ SID của tài khoản được giữ, trên máy, trong ánh xạ ở §5; cả hai không bao giờ rời khỏi máy) · URL đầy đủ · tiêu đề cửa sổ · nội dung tin nhắn/email/tài liệu · phím gõ · ảnh chụp màn hình · camera/micro · vị trí · danh bạ · lịch sử trình duyệt chi tiết · MAC/serial thiết bị thô · nội dung truy vấn tìm kiếm.

Các câu hỏi DNS đi tới resolver mà mạng của gia đình dùng; DoT tùy chọn (§5) chỉ mã hóa chặng đó, resolver vẫn thấy các câu hỏi, và OGK không có resolver cài sẵn.

## 7. Quyền của phụ huynh và trẻ

- **Xem:** cả hai cùng xem một bộ báo cáo (trẻ xem bản thân thiện).
- **Xóa:** nút "Xóa toàn bộ dữ liệu của con tôi" xóa ngay trên server (1 transaction) và gửi lệnh xóa bộ đệm (chỉ cho trẻ đó) tới mọi thiết bị mà trẻ được gắn vào. Liên kết được giữ nguyên; lịch sử của trẻ bị xóa sạch. Lệnh `purge` xóa sổ thời lượng theo chương trình hôm nay trên máy của trẻ.
- **Gỡ thiết bị:** thu hồi token, xóa dữ liệu thiết bị; các trẻ gắn với máy đó không bị xóa; gỡ cài đặt khôi phục cấu hình mạng.
- **Gỡ liên kết một trẻ khỏi một máy:** máy xóa policy, bộ đếm (gồm sổ thời lượng theo chương trình), các dòng outbox, nhật ký thay đổi quy tắc và ánh xạ tài khoản của trẻ đó; dữ liệu của trẻ trên server và trên các máy khác được giữ nguyên.
- **Xuất dữ liệu:** (có thì tốt) tải JSON toàn bộ dữ liệu của trẻ.
