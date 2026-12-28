# Sổ tay chạy demo trên Windows: từ máy trống đến bản demo đầy đủ trên một máy

Tài liệu này hướng dẫn từng bước để chạy buổi demo: chuẩn bị máy tính, khởi động máy chủ **thật**, đóng gói bộ cài, ghép nối máy bằng mã, trình diễn đầy đủ các tính năng bắt buộc và khôi phục máy về trạng thái ban đầu. Mỗi bước đều nêu rõ cần làm gì, phải thấy gì, bên trong hệ thống xử lý ra sao, vì sao thiết kế như vậy và cách xử lý khi gặp lỗi.

| Bạn cần | Đọc tài liệu |
|---|---|
| Chạy demo theo đúng thứ tự kèm giải thích chi tiết | tài liệu này |
| Mọi dòng nghiệm thu kèm cột "Measured" trống để điền số đo | [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) (các dòng V, A, U) |
| Các bài bắt gói tin kèm đáp án giải thích | [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) (các bài L1-L3, L8, L9) |
| Kiểm thử riêng từng module trên nhánh phát triển | [`WINDOWS_TESTING.md`](WINDOWS_TESTING.md) |

> **Đã kiểm chứng những gì, và ở đâu.** Các bước chạy máy chủ, lệnh của phụ huynh, ghép nối, xử lý yêu cầu khi trẻ rời máy và luồng nhiều trẻ của mục 7 (có T-110 trên máy chủ) đã được chạy thử qua TLS trên một máy phát triển không phải Windows, với các thành phần đặc thù của Windows được thay bằng bản giả lập (fake). Ngày 2026-12-27, các mục 5.2, 5.3, 6.1 đến 6.4, 6.8, 6.10, 6.11 và 7 được chạy lại theo cách đó trên `main`. **Chưa có bước nào trong tài liệu này được chạy thử trên Windows.** Hãy ghi đúng kết quả bạn quan sát được vào mục 11; tuyệt đối không chép lại giá trị kỳ vọng.

> **Chỉ dùng máy của nhóm.** Chỉ thực hiện trên máy thử nghiệm của nhóm. Không cài lên máy của trẻ thật hay máy của người khác. Không ghi tên máy thật, địa chỉ thật hay mật khẩu vào tài liệu này.

## 0. Cài gì, trên máy nào

**Chỉ cần đúng một máy tính Windows 10/11.** Máy chủ, chương trình OGK, trang web của phụ huynh và tài khoản của trẻ đều nằm trên máy đó. "Máy của phụ huynh" và "máy của trẻ" trong bản demo này là **hai tài khoản Windows trên cùng một máy**, không phải hai máy.

| Thiết bị | Cần không? | Cài hoặc làm gì trên đó |
|---|---|---|
| **Máy Windows demo** | **bắt buộc** | tất cả: Git, uv, Inno Setup, mã nguồn, máy chủ, `OGK-Setup.exe`, trình duyệt, Wireshark |
| Máy lập trình (Mac, Linux hoặc Windows khác) | không | không cài gì cho buổi demo. Không đóng gói bộ cài trên Mac hay Linux được: PyInstaller chỉ tạo tệp `.exe` khi chạy trên Windows |
| Điện thoại hoặc máy thứ hai của phụ huynh | không dùng được | máy chủ demo chỉ lắng nghe ở `127.0.0.1`, nên thiết bị khác không kết nối tới được. Trang web của phụ huynh mở ngay trên máy Windows demo |

Trên máy Windows đó, mỗi phần nằm ở đâu và ai dùng:

| Phần | Nằm ở | Cài ở mục | Ai dùng |
|---|---|---|---|
| Git, uv, Inno Setup | cả máy hoặc tài khoản phụ huynh | 2 | phụ huynh (chỉ để dựng demo) |
| Mã nguồn | `C:\ogk` | 2 | phụ huynh |
| Máy chủ, cơ sở dữ liệu và khóa bí mật | `C:\ogk-real`, chạy bằng tác vụ "OGK demo server" | 3 | chạy nền; tài khoản trẻ không đọc được |
| OGK (`OGKService` và biểu tượng khay) | `C:\Program Files\OGK`, dữ liệu ở `C:\ProgramData\OGK` | 4 (đóng gói), 5 (cài) | cài **một lần** từ tài khoản phụ huynh; áp luật cho `kid` và `minh` |
| Chứng chỉ để mở trang web | tài khoản phụ huynh | 6.10 | phụ huynh |
| Wireshark | cả máy | 8 | phụ huynh |

**Không cài gì trong tài khoản `kid` và `minh`.** Biểu tượng OGK tự hiện khi trẻ đăng nhập.

**Mỗi mục làm ở tài khoản nào.** "Đang đăng nhập" là tài khoản đang ngồi ở màn hình; "Cửa sổ quản trị" là PowerShell mở bằng "Run as administrator".

| Mục | Đang đăng nhập | Thao tác ở |
|---|---|---|
| 2. Chuẩn bị máy | phụ huynh | cửa sổ quản trị (đăng nhập `kid` và `minh` mỗi tài khoản một lần rồi quay lại) |
| 3. Máy chủ | phụ huynh | cửa sổ quản trị |
| 4. Đóng gói | phụ huynh | cửa sổ quản trị |
| 5.1, 5.2 Mã ghép nối, cài đặt | phụ huynh | cửa sổ quản trị, trình cài đặt |
| 5.3 Kiểm tra | **`kid`** | cửa sổ quản trị mở trong phiên `kid` |
| 6.1 đến 6.9 Kịch bản demo | **`kid`** | `[kid]`: màn hình của trẻ; `[parent]`: cửa sổ quản trị mở trong phiên `kid` |
| 6.10 Trang web | phụ huynh | trình duyệt Edge |
| 6.11 Xóa dữ liệu | **`kid`** | cửa sổ quản trị mở trong phiên `kid` (làm sau cùng, sau cả mục 7 và 8) |
| 7.1, 7.2, 7.4 Thêm và gỡ Minh | phụ huynh | cửa sổ quản trị, trình cài đặt |
| 7.3 So sánh luật | lần lượt `kid`, `minh`, phụ huynh | cửa sổ quản trị mở trong từng phiên |
| 8. Wireshark | **`kid`** | Wireshark mở bằng "Run as administrator" trong phiên `kid` |
| 10. Khôi phục | phụ huynh | Settings và cửa sổ quản trị |

## 1. Bức tranh tổng thể

```
 Một máy tính Windows 10/11
 ├─ "OGK demo server"  tác vụ định kỳ    https://127.0.0.1:8443    máy chủ FastAPI thật + SQLite
 ├─ OGKService         Windows service   chạy dưới quyền SYSTEM    đếm thời gian, lọc DNS trên 127.0.0.1:53, đóng ứng dụng bị chặn
 ├─ phiên [parent]     Administrator     đóng vai phụ huynh        cửa sổ lệnh real_server.py console
 └─ phiên [kid]        Standard user     đóng vai trẻ              biểu tượng khay OGK (tray), trình duyệt, Notepad
```

**Giải thích nhanh hai khái niệm nền tảng:**

- **Service (dịch vụ Windows):** chương trình chạy nền do hệ điều hành quản lý, tự khởi động độc lập với việc ai đang đăng nhập. `OGKService` chạy dưới quyền `SYSTEM` (quyền cao nhất của Windows) để trẻ không thể tự tắt hay sửa tệp cấu hình.
- **Loopback:** giao diện mạng ảo nội bộ ngay trong chính máy tính, có địa chỉ `127.0.0.1` (IPv4) và `::1` (IPv6). Mọi gói tin gửi tới loopback chỉ đi vòng bên trong máy, không đi ra card mạng vật lý hay mạng ngoài.

Máy chủ và service vẫn tiếp tục chạy dù ai đang đăng nhập. Nhãn `[parent]` và `[kid]` trước mỗi bước cho biết bạn cần thao tác ở đâu:

- **`[parent]`** là một cửa sổ PowerShell được mở bằng **Run as administrator**. Ở các mục từ 2 đến 5, bạn đăng nhập bằng tài khoản phụ huynh. **Từ mục 5.3 trở đi, hãy giữ nguyên phiên đăng nhập `kid`** (trừ các mục 6.10, 7 và 10, xem bảng ở mục 0) và mở cửa sổ này ngay trong phiên đó: nhấp chuột phải vào PowerShell, chọn "Run as administrator", rồi nhập mật khẩu của tài khoản phụ huynh.
- **`[kid]`** là mọi thao tác thực hiện ngoài cửa sổ quản trị đó: biểu tượng khay hệ thống (tray), trình duyệt, hoặc một cửa sổ PowerShell thường.

**Vì sao cửa sổ phụ huynh lại mở ngay trong phiên của trẻ.** OGK áp dụng luật cho tài khoản *đang trực tiếp ngồi ở màn hình (console)*. Nếu bạn đăng xuất (Sign out) khỏi `kid` để đăng nhập vào tài khoản phụ huynh, lúc đó không có trẻ nào đang ngồi máy: lệnh `agent status` sẽ không có policy (chính sách), lệnh `lock` không khóa gì và bộ lọc cũng không chặn gì. Hành vi này là đúng thiết kế (phụ huynh không bao giờ bị giới hạn), nhưng trong buổi demo sẽ dễ bị nhầm là lỗi. Mở một cửa sổ bằng "Run as administrator" không làm thay đổi người đang ngồi ở màn hình. Một đoạn lệnh đang chạy trong cửa sổ đó vẫn tiếp tục chạy kể cả khi màn hình đã bị khóa. Nhớ đóng cửa sổ này khi xong việc để `kid` không dùng được.

**Vì sao phía phụ huynh dùng cửa sổ lệnh (console).** `real_server.py console` đăng nhập đúng như trình duyệt (tải trang đăng nhập, nhận session cookie và CSRF token) rồi gọi đúng các đường dẫn `/api/v1`, nên máy chủ vẫn kiểm tra quyền, ký số, ghi nhật ký và đẩy lệnh xuống máy giống hệt môi trường thật. Ngoài ra, công cụ console còn in ra độ trễ của từng lệnh khẩn cấp, điều mà trang web không hiển thị. Khi bản build có T-104, hầu hết các thao tác cũng làm được trực tiếp trên trình duyệt: xem mục 6.10.

### 1.1 Bản build cần có những phần nào

| Bước demo | Cần có trên nhánh dùng để build |
|---|---|
| Ghép nối bằng mã (mục 5) | T-109 |
| "Xin thêm giờ" ("Ask for more time", mục 6.3) | T-100 (phía service) **và** T-049 (hộp thoại phía trẻ gửi số phút và lý do) |
| Màn hình khóa riêng của OGK thay cho màn hình khóa Windows (mục 6.2) | T-080 và bản sửa đóng gói T-060 |
| "Bố mẹ đã thay đổi gì" ("What my parents changed", mục 6.7) | T-098, T-077 và T-075 (lệnh khóa, mở khóa, cộng phút) |
| Trang web phụ huynh dùng dữ liệu thật (mục 6.10) | T-104 |
| Trang `"Hồ sơ trẻ"` (mục 6.10) | T-095 (phần giao diện) |
| Nhiều trẻ dùng chung một máy (mục 7) | T-084, T-109 và đường dẫn phía máy chủ của T-110 |

Tất cả các phần trên đã có trong `main`, nên hãy build từ `main` mới nhất; lệnh `git log --oneline -60` cho thấy các phần đã có trong mã nguồn. Nếu thiếu phần nào, hãy bỏ qua bước tương ứng và ghi "not in this build" vào mục 11. Chạy thử trên bản build cũ sẽ phát sinh lỗi rất dễ nhầm với lỗi chương trình.

## 2. Chuẩn bị máy tính (làm một lần, 15 phút)

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, cửa sổ PowerShell quản trị.

**Mục đích:** Tạo điểm khôi phục an toàn, lưu lại cấu hình DNS ban đầu để đối chiếu lúc gỡ cài đặt, tạo tài khoản chuẩn (Standard) cho trẻ và cài sẵn các công cụ cần thiết.

**Làm** (`[parent]`, PowerShell **as Administrator**):

```powershell
Enable-ComputerRestore -Drive "C:\"
Checkpoint-Computer -Description "before-ogk" -RestorePointType MODIFY_SETTINGS
Get-DnsClientServerAddress | Out-File "$HOME\dns-before.txt"; Get-Content "$HOME\dns-before.txt"
net user kid * /add
net user minh * /add
winget install --id Git.Git; winget install --id astral-sh.uv; winget install --id JRSoftware.InnoSetup
```

**Phải thấy:** Danh sách máy chủ DNS hiện tại của máy, và dòng `"The command completed successfully"` sau khi bạn nhập mật khẩu cho từng tài khoản. Tài khoản `minh` chỉ cần dùng ở mục 7. Hãy đăng nhập một lần vào `kid` và một lần vào `minh` để Windows tạo thư mục hồ sơ (profile) cho hai tài khoản này, sau đó đăng xuất (Sign out). Nếu chạy lại lần hai mà thấy `"The account already exists"` thì không sao.

**Vì sao thiết kế như vậy:** Khi hoạt động, OGK sẽ đổi máy chủ DNS của mọi card mạng về bộ lọc cục bộ. Tệp `dns-before.txt` là bằng chứng ở cuối buổi demo cho thấy bộ gỡ cài đặt đã khôi phục DNS về đúng như cũ. Tài khoản của trẻ bắt buộc phải là tài khoản *Standard* (tài khoản thường): tài khoản Administrator có quyền gỡ mọi chương trình, nên bộ cài OGK sẽ chủ động từ chối nếu bạn chọn tài khoản quản trị. Nếu có máy ảo (VM), chụp snapshot sẽ nhanh và chắc chắn hơn điểm khôi phục (restore point) của Windows.

Tiếp theo, tải mã nguồn và kiểm tra bộ test. Mở một cửa sổ PowerShell **mới** (chạy với quyền Administrator) để Windows nhận được lệnh `git` và `uv` vừa cài:

```powershell
git clone https://github.com/kietttrinh/cs10008-project.git C:\ogk; Set-Location C:\ogk
icacls C:\ogk /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" | Out-Null
uv sync --all-packages --extra build --extra tray
uv run python tools/dev.py check
```

**Phải thấy:** `RESULT: OK`.

**Nếu không được:** Phải sửa cho tới khi kiểm tra đạt trước khi đi tiếp. Demo trên một bản mã nguồn không qua kiểm tra sẽ không chứng minh được gì.

**Vì sao cần lệnh `icacls`:** Tác vụ định kỳ chạy dưới quyền `SYSTEM` sẽ thực thi mã nguồn trực tiếp từ thư mục `C:\ogk`. Mặc định trên Windows, thư mục mới tạo ngay dưới ổ `C:\` cho phép mọi người dùng đã đăng nhập ghi thêm tệp; nếu không khóa quyền bằng `icacls` (chỉ cấp quyền cho `SYSTEM` có SID `S-1-5-18` và nhóm `Administrators` có SID `S-1-5-32-544`), tài khoản `kid` có thể chèn hoặc sửa mã chạy dưới quyền `SYSTEM`.

## 3. Khởi động máy chủ thật (5 phút)

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, cửa sổ PowerShell quản trị. Máy chủ chạy trên **chính máy này**, không phải máy khác.

### 3.1 Chuẩn bị thư mục làm việc

**Mục đích:** Tạo toàn bộ khóa mã hóa, chứng chỉ TLS cục bộ, cơ sở dữ liệu thật và thư mục kết nối (`connection\`) để bộ cài biết cách liên lạc với máy chủ.

**Làm** (`[parent]`):

```powershell
Set-Location C:\ogk
Set-TimeZone -Id "SE Asia Standard Time"
Get-Date   # phải đúng cả ngày lẫn giờ, nếu sai hãy chỉnh lại trước khi chạy tiếp
New-Item -ItemType Directory C:\ogk-real | Out-Null
icacls C:\ogk-real /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"
uv run python apps/agent/devkit/real_server.py prepare --work C:\ogk-real
```

**Phải thấy:** Các bước khởi tạo lược đồ cơ sở dữ liệu (migration) chạy qua, rồi hiện dòng `ready. Connection folder for the installer: C:\ogk-real\connection`.

**Bên trong (công cụ đã tạo những gì):**

| Thành phần được tạo | Vai trò |
|---|---|
| `keys\` gồm 4 khóa ngẫu nhiên dài 32 byte | mỗi khóa phục vụ một mục đích riêng: ký access token, ký policy, tra cứu địa chỉ email, và mã hóa tên. Lộ một khóa không làm lộ các phần còn lại |
| `ca\` gồm một tổ chức cấp chứng chỉ (CA) riêng và chứng chỉ máy chủ | kết nối TLS cần chứng chỉ cho địa chỉ `127.0.0.1`, điều mà không một CA công cộng nào cấp |
| `ogk.db` | cơ sở dữ liệu SQLite với lược đồ thật do Alembic tạo, giống hệt trên máy chủ triển khai |
| tài khoản phụ huynh mẫu, hồ sơ trẻ **An** và policy ký số đầu tiên | dữ liệu sẵn sàng để ghép nối ngay |
| `connection\` gồm `config.toml` và `ca.pem` | thông tin tối thiểu để bộ cài nhận diện máy chủ: địa chỉ, chứng chỉ CA và *pin* (mã băm SHA-256 của khóa công khai máy chủ). Thư mục này **không chứa bí mật** nào |

**Giải thích nhanh các thuật ngữ mật mã vừa xuất hiện:**

- **SPKI (SubjectPublicKeyInfo):** phần cấu trúc bên trong chứng chỉ X.509 chứa trực tiếp khóa công khai của máy chủ.
- **Pin (ghim khóa công khai):** chuỗi base64 của mã băm SHA-256 tính trên SPKI của máy chủ. Nhờ ghim theo SPKI, agent chỉ tin đúng khóa công khai này (kể cả khi chứng chỉ được ký lại cùng khóa), chống trường hợp một CA bị xâm nhập cấp chứng chỉ giả.
- **JCS (JSON Canonicalization Scheme, RFC 8785):** quy tắc chuẩn hóa dữ liệu JSON thành một chuỗi byte duy nhất (sắp xếp khóa, bỏ khoảng trắng thừa). Trước khi ký số policy hay command bằng thuật toán Ed25519, máy chủ chuẩn hóa nội dung qua JCS để phía agent luôn xác minh chữ ký trên đúng chuỗi byte đó.

**Vì sao thiết kế như vậy:** Lệnh `icacls` được chạy trước khi sinh khóa vì `C:\ogk-real` chứa khóa bí mật và mật khẩu của phụ huynh mẫu. Sau lệnh này, chỉ `SYSTEM` và `Administrators` mới đọc được; tài khoản `kid` không truy cập được.

**Vì sao phải đúng giờ trước:** Chứng chỉ máy chủ chỉ có hiệu lực từ lúc nó được tạo. Nếu đồng hồ đang chạy nhanh hơn 5 phút khi chạy `prepare`, sau này đồng hồ được chỉnh về đúng thì mọi kết nối báo lỗi `certificate is not yet valid`.

**Đừng mở `C:\ogk-real` bằng File Explorer.** Nếu bấm `"Continue"` ở hộp thoại hỏi quyền, Windows cấp thêm quyền vĩnh viễn cho riêng tài khoản của bạn, và bộ cài sẽ không tự gợi ý thư mục kết nối nữa. Hãy xem bằng PowerShell quản trị: `dir C:\ogk-real`.

### 3.2 Chạy máy chủ để không bị tắt khi "Sign out"

**Mục đích:** Đăng ký máy chủ thành một tác vụ định kỳ (Scheduled Task) chạy dưới quyền `SYSTEM` để máy chủ không bị dừng khi bạn đăng xuất khỏi tài khoản phụ huynh sang tài khoản `kid`.

**Làm** (`[parent]`):

```powershell
$run = '/c ""C:\ogk\.venv\Scripts\python.exe" apps\agent\devkit\real_server.py run --work C:\ogk-real >> C:\ogk-real\server.log 2>&1"'
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $run -WorkingDirectory "C:\ogk"
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask "OGK demo server" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $set -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask "OGK demo server"; Start-Sleep 8
curl.exe --ssl-no-revoke --cacert C:\ogk-real\ca\ca.pem https://localhost:8443/healthz
```

**Phải thấy:** `{"status":"ok"}`.

**Vì sao thiết kế như vậy:** Chương trình chạy trực tiếp trong cửa sổ PowerShell sẽ tự tắt ngay khi bạn chọn Sign out; còn tác vụ của `SYSTEM` thì chạy độc lập theo máy. Tham số `--ssl-no-revoke` là cần thiết vì `curl.exe` có sẵn trên Windows mặc định kiểm tra xem chứng chỉ có bị thu hồi (CRL/OCSP) hay không, trong khi CA tự tạo của phòng lab không có máy chủ trả lời câu hỏi đó. Tham số này chỉ bỏ qua bước kiểm tra thu hồi; chứng chỉ vẫn được xác thực đầy đủ bằng `ca.pem`.

**Nếu không được:** Xem nhật ký bằng lệnh `Get-Content C:\ogk-real\server.log -Tail 20`.
- `curl: (7)`: không có tiến trình nào đang lắng nghe trên cổng 8443 (đọc file log để tìm nguyên nhân).
- `curl: (60)`: nếu thông báo có `failed to match connection hostname (127.0.0.1)` thì bạn đã gõ `127.0.0.1` thay cho `localhost`: bản `curl.exe` có sẵn trên một số máy Windows chỉ so tên miền trong chứng chỉ, không so địa chỉ IP. Trường hợp khác là dùng sai tệp `ca.pem`. Chỉ lệnh `curl` này dùng `localhost`; trang web của phụ huynh vẫn phải mở bằng `https://127.0.0.1:8443`.
- `curl: (35)` kèm thông báo về revocation: quên tham số `--ssl-no-revoke`.
- `"address already in use"`: đã có một máy chủ khác đang giữ cổng 8443.

### 3.3 Lệnh ngắn dùng cho cả buổi demo

**Mục đích:** Tạo hai hàm gõ nhanh `ogk` và `agent` trong cửa sổ PowerShell `[parent]`, kiểm tra báo cáo ban đầu và mở khung giờ dùng máy để buổi tập dượt buổi tối không bị khóa ngay.

**Làm:** Gõ 4 dòng sau trong mỗi cửa sổ `[parent]` mới mở:

```powershell
Set-Location C:\ogk
function ogk($action) { & C:\ogk\.venv\Scripts\python.exe apps\agent\devkit\real_server.py $action --work C:\ogk-real @args }
function agent { & "C:\Program Files\OGK\ogk-service\ogk-service.exe" @args }
ogk console report An
```

**Phải thấy:** Dòng `logged in as …` và bản báo cáo JSON có `"used_sec": 0` cùng danh sách thiết bị rỗng. Đây là góc nhìn của phụ huynh trước khi ghép nối máy tính nào.

Sau đó mở toàn bộ khung giờ trong tuần bằng lệnh: `ogk console quota An 300 300`. Policy đầu tiên mặc định khóa máy từ 22:00 đến 06:00, nên nếu bạn chạy thử vào buổi tối mà không mở khung giờ, tài khoản `kid` sẽ bị khóa ngay lần đăng nhập đầu tiên.

**Mẹo dùng console:** Gõ `ogk console` không kèm đối số sẽ mở dấu nhắc tương tác cho phép gửi nhiều lệnh liên tiếp chỉ với **một** lần đăng nhập (gõ `help` để xem danh sách lệnh). Hãy dùng chế độ này khi cần gửi nhiều lệnh liên tiếp, vì máy chủ giới hạn tối đa 10 lần đăng nhập mỗi phút và sẽ trả về mã `429` nếu vượt quá (cơ chế chống dò mật khẩu). Lưu ý rằng tên rút gọn `PC` được tra cứu ngay lúc console khởi động, nên sau khi ghép nối xong ở mục 5 hãy mở lại console để nhận tên `PC`.

## 4. Đóng gói bộ cài (10 phút)

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, cửa sổ PowerShell quản trị. Bước này không làm trên Mac hay Linux được.

**Mục đích:** Đóng gói `ogk-service` và `ogk-tray` thành tệp thực thi độc lập rồi gom vào một bộ cài `OGK-Setup.exe` chuẩn Windows.

**Làm** (`[parent]`):

```powershell
uv run --no-sync python apps\agent\installer\build.py
Get-Item dist\OGK-Setup.exe, dist\ogk-service\ogk-service.exe, dist\ogk-tray\ogk-tray.exe | Select-Object Name, Length
```

**Phải thấy:** Đủ 3 tệp `OGK-Setup.exe`, `ogk-service.exe` và `ogk-tray.exe` kèm dung lượng của từng tệp.

**Vì sao thiết kế như vậy:** PyInstaller đóng gói sẵn Python và thư viện phụ thuộc vào trong service và tray, nên máy của trẻ không cần cài Python. Inno Setup gom cả hai phần vào một trình cài đặt (wizard) thống nhất và tự đăng ký bộ gỡ cài đặt chuẩn trong Windows.

**Nếu không được:**
- Thấy thông báo `"Inno Setup 6.4 or newer was not found"`: script đã tìm trong `Program Files` và trong thư mục cài theo tài khoản (`%LOCALAPPDATA%\Programs`, nơi winget hay cài vào). Hãy cài Inno Setup 6.4 trở lên, hoặc truyền đường dẫn trực tiếp bằng `--iscc "<path>"`.
- Thiếu `ogk-tray.exe`: bộ cài vẫn đóng gói được, nhưng nếu không có tray thì OGK sẽ không thực thi bất kỳ luật nào (quy tắc minh bạch NT1). Hãy dừng lại và đọc kỹ nhật ký build để sửa.

**Lưu ý quan trọng trước khi cài:** Hãy thực hiện ngay các bài kiểm tra đòi hỏi máy **chưa cài** OGK, vì sau khi cài sẽ không lặp lại được trong cùng trạng thái: các dòng V02, V08, V09, V10, V11 và V27 trong [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §3.1. Mỗi bài chứng minh bộ cài chủ động từ chối *trước khi* thay đổi bất cứ gì trên máy. Hai bài V11 và V27 có bước tạo điều kiện lỗi riêng: nhớ hoàn tác các thiết lập đó trước khi sang mục 5.

## 5. Cài đặt và ghép nối (10 phút)

### 5.1 Lấy mã ghép nối

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, cửa sổ PowerShell quản trị.

**Làm** (`[parent]`): chạy `ogk code An`

**Phải thấy:** `Pairing code: XXXX-XXXX (child …, valid 10 minutes, single use)` (mã gồm 8 ký tự, hiệu lực 10 phút, chỉ dùng một lần).

### 5.2 Chạy trình cài đặt (wizard)

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, chạy trình cài đặt. Không chạy trong phiên `kid`.

**Mục đích:** Cài đặt OGK, ghi nhận sự đồng ý của phụ huynh, kiểm chứng xử lý mã sai và ghép nối an toàn máy tính với tài khoản của An.

**Làm:** Chạy `dist\OGK-Setup.exe`. Windows SmartScreen sẽ cảnh báo vì bản build phòng lab chưa có chữ ký số thương mại: chọn `"More info"`, sau đó chọn `"Run anyway"`. Cửa sổ đầu tiên hỏi ngôn ngữ: chọn `Tiếng Việt`.

1. **Trang thỏa thuận của phụ huynh.** Gồm 9 mục. Cuộn tiếp trong chính ô đó là toàn văn thông báo riêng tư (`PRIVACY.md`). Hãy tóm tắt cho hội đồng nghe: OGK thu thập gì, không bao giờ thu thập gì, giữ bao lâu, và không có biểu tượng khay thì không áp dụng luật (NT1). Không có lựa chọn nào được chọn sẵn; chọn đồng ý để tiếp tục.
2. **Tài khoản của con:** chọn `kid` trong danh sách. Tài khoản quản trị hiện mờ, không chọn được; nút `?` ở góc giải thích lý do. Nếu chưa có tài khoản, bấm `"Tạo tài khoản…"` để mở phần cài đặt của Windows, tạo xong quay lại bấm `"Tải lại danh sách"`.
3. **Thư mục kết nối:** đây là thư mục để OGK *đọc* địa chỉ máy chủ, không phải nơi cài. Bộ cài tự điền `C:\ogk-real\connection` và hiện `https://127.0.0.1:8443`. Nếu ô còn trống, bấm `"Chọn thư mục…"` và chọn thư mục đó: bộ cài chỉ tự điền khi ngoài `Administrators` và `SYSTEM` không ai ghi được vào thư mục. Để lần sau nó tự điền, chạy `icacls C:\ogk-real /remove:g (whoami) /T` rồi mở lại bộ cài.
4. **Mã ghép nối:** cố tình nhập sai trước, ví dụ `AAAA-AAAA`, rồi bấm tiếp. Trang tóm tắt cho biết chương trình nằm ở `C:\Program Files\OGK`, dữ liệu ở `C:\ProgramData\OGK`, tài khoản và máy chủ đã chọn. Bấm cài và chờ hết bước sao chép tệp.
5. **Phải thấy** thông báo mã không đúng `"Mã không đúng. Hãy kiểm tra lại."` ("The code is not correct. Check it and try again.") kèm ô cho nhập lại mã mới. Lúc này nhập mã thật vừa tạo ở mục 5.1.
6. Hoàn tất ở trang kết thúc.

**Nếu bộ cài báo thư mục "đã có sẵn và không an toàn":** Trên máy còn thư mục `C:\ProgramData\OGK` của một lần chạy thử, do tài khoản thường tạo ra. Bộ cài từ chối vì trẻ có thể đã đặt sẵn tệp trong đó. Chỉ khi `Get-Service OGKService` báo không có service, hãy mở PowerShell bằng quyền quản trị, chạy `Rename-Item C:\ProgramData\OGK OGK.old`, rồi chạy lại bộ cài.

**Bên trong (điều gì xảy ra theo đúng thứ tự):** Bản `ogk-service.exe` vừa chép vào máy mở kết nối TLS tới máy chủ, kiểm tra chứng chỉ theo `ca.pem` **đồng thời** đối chiếu khóa công khai (SPKI) của máy chủ với `pin`. Chỉ khi cả hai đều khớp, nó mới gửi mã ghép nối lên máy chủ. Máy chủ trả về mã thiết bị (`device_id`), refresh token và khóa công khai dùng để kiểm tra policy. Công cụ cài đặt niêm phong các bí mật này bằng **DPAPI** (`Data Protection API`, cơ chế mã hóa có sẵn của Windows gắn khóa giải mã với tài khoản hệ thống nên tài khoản thường như `kid` không đọc được), ghi tệp `config.toml` **sau cùng**, rồi mới khởi động service.

**Vì sao thiết kế như vậy:** Mã ghép nối chỉ dùng một lần nên công cụ không bao giờ tự gửi lại một cách mù quáng: nếu phản hồi từ máy chủ bị mất trên đường truyền, trình cài đặt sẽ báo không rõ kết quả và yêu cầu tạo mã mới. Tệp cấu hình `config.toml` được ghi ở bước cuối cùng để nếu mất điện giữa chừng, máy luôn rơi vào trạng thái rõ ràng là "chưa cài xong", tuyệt đối không bị ghép nối dở dang.

**Chứng minh kiểm tra chứng chỉ là thật (tùy chọn, mất 2 phút, rất tốt cho phần vấn đáp):**
1. Sao chép thư mục `C:\ogk-real\connection` sang một thư mục khác và sửa 1 ký tự ở **giữa** chuỗi `pin` trong bản sao đó.
2. Tạo một mã ghép nối mới bằng `ogk code An`, chạy lại `OGK-Setup.exe`, chọn `"Ghép nối lại máy này"` ("Pair this PC again") và trỏ tới thư mục bản sao vừa sửa.
3. **Phải thấy:** `"Chứng chỉ của máy chủ không khớp. Chưa gửi thông tin nào."` ("The server's certificate does not match. Nothing was sent."). Trình cài đặt không hỏi nhập mã khác vì đổi mã không thể sửa lỗi sai chứng chỉ, và kết thúc ngay sau thông báo này. Lúc này OGK đã dừng và máy có lại DNS bình thường.
4. Chạy lại trình cài đặt một lần nữa, chọn `"Ghép nối lại máy này"`, trỏ về thư mục **đúng** (`C:\ogk-real\connection`) và nhập **chính mã vừa rồi**: ghép nối vẫn thành công, chứng minh ở lần lỗi trước mã chưa hề rời khỏi máy.

### 5.3 Kiểm tra sau khi cài đặt

> **Ở đâu:** máy Windows demo, chuyển sang đăng nhập **`kid`**, rồi mở cửa sổ quản trị trong phiên đó.

**Làm:** Đăng xuất (Sign out) khỏi tài khoản phụ huynh, đăng nhập vào tài khoản **`kid`**, quan sát xem biểu tượng OGK đã hiện ở khay hệ thống (tray) chưa, sau đó mở cửa sổ `[parent]` ngay trong phiên này ("Run as administrator"). Gõ lại 3 dòng đầu của mục 3.3 để tạo hàm `ogk` và `agent`, rồi kiểm tra bảng sau:

| Lệnh `[parent]` | Phải thấy | Ý nghĩa kiểm chứng |
|---|---|---|
| `sc.exe query OGKService` | `RUNNING` | service đang hoạt động (V01) |
| `agent status` | `policy_version : 2` trở lên trong vòng 60 giây, `last_policy_error : none`, `gate_open : yes` | policy đã tải qua mạng **và** chữ ký Ed25519 hợp lệ (V04); biểu tượng khay đang chạy |
| `sc.exe qfailure OGKService` | tự khởi động lại sau 5, 5 và 30 giây | Windows tự bật lại service nếu bị sập (V06) |
| `icacls C:\ProgramData\OGK` | chỉ có `SYSTEM` và `Administrators` | trẻ không thể sửa luật hay bộ đếm thời gian (V05) |
| `Get-DnsClientServerAddress` | `127.0.0.1` và `::1` | mọi truy vấn tên miền đều đi qua bộ lọc cục bộ |
| `ogk console report An` | có 1 thiết bị, `"online": true` | máy chủ đã thấy máy tính đang trực tuyến |

**Nếu không được (trường hợp `policy_version` vẫn bằng 0):** Trước hết kiểm tra xem ai đang đăng nhập ở màn hình chính. Nếu đang ở tài khoản phụ huynh thì `policy_version` luôn là 0 vì không có trẻ nào ngồi máy. Nếu đang ở tài khoản `kid`, đọc nhật ký bằng `Get-Content C:\ProgramData\OGK\logs\* -Tail 30`. Nếu thấy lỗi TLS hoặc pin, nghĩa là thư mục `connection` không khớp với máy chủ đang chạy (ví dụ do chạy lại `prepare` sau khi đã ghép nối): cần ghép nối lại.

**Lưu ý về chuyển tài khoản:** Từ lúc này Windows sẽ ẩn nút **Switch user**, nên bạn cần dùng Sign out để đổi tài khoản. Bộ cài bật thiết lập `HideFastUserSwitching` để trẻ không mở song song phiên thứ hai nhằm né luật. Bộ gỡ cài đặt sẽ trả thiết lập này về giá trị cũ.

## 6. Kịch bản demo

Các mục từ 6.1 đến 6.8 đi theo đúng kịch bản demo trong `docs/en/06_TEST_PLAN.md` §6. Nên chạy thử một lần với đồng hồ bấm giờ trước buổi bảo vệ. Suốt phần này bạn đang đăng nhập ở phiên `kid`, còn cửa sổ `[parent]` mở cạnh các chương trình của trẻ. Mọi phần trình diễn phía trẻ đều yêu cầu biểu tượng OGK hiển thị trên khay hệ thống: **không có biểu tượng khay thì không thực thi luật**, đúng theo thiết kế minh bạch (NT1).

> **Đừng tự khóa mình ngoài máy.** Phiên `kid` một khi đã bị khóa sẽ không thể mở lại bằng cách gõ mật khẩu Windows: hệ thống sẽ khóa lại ngay lập tức, mà nút "Switch user" cũng đang bị ẩn. Do đó mọi bước có hành động khóa đều phải chạy sẵn lệnh hẹn giờ mở lại *trước khi* khóa, đúng như mẫu bên dưới. Lối thoát khẩn cấp nếu lỡ bị kẹt: khởi động lại (Restart) máy ngay từ màn hình khóa, đăng nhập bằng tài khoản phụ huynh rồi chạy `ogk console send PC An unlock` (lệnh này có tác dụng cả khi trẻ không ngồi máy), sau đó chạy `ogk console quota An 300 300`.

> **Thời gian đã dùng được cộng dồn trong ngày.** Hạn mức (quota) tính cho cả ngày, bao gồm cả thời gian bạn đã tập dượt trước đó. Trước mỗi bước cần đặt hạn mức nhỏ, hãy xem `used_sec` trong `agent status` và đặt hạn mức bằng *số phút đã dùng + 3*.

### 6.1 D1: hạn mức thời gian, cảnh báo và thời gian lưu bài (F1.1, F1.4)

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh OGK đếm thời gian sử dụng thực tế, hiện cảnh báo đúng mốc, cho 60 giây lưu bài (grace period) rồi mới khóa máy, và mở lại được sau khi tăng hạn mức.

**Làm** (`[parent]`, chạy gộp trong một lần để lệnh mở khóa tự chạy sẵn trước khi màn hình bị khóa):

```powershell
$used = [math]::Ceiling([int]((agent status | Select-String '^used_sec').Line -replace '\D') / 60)
ogk console quota An ($used + 3) ($used + 3); Get-Date
Start-Sleep 330; ogk console quota An 300 300
```

Thao tác trên máy (di chuyển chuột để máy không rơi vào trạng thái nghỉ) và bấm đồng hồ theo dõi.

**Phải thấy:** Lệnh `quota` trả về `"changed": true` và số phiên bản policy tăng lên. Hai thông báo mốc 10 phút và 5 phút (`"Còn 10 phút nữa là hết giờ hôm nay."` và `"Còn 5 phút nữa là hết giờ hôm nay."`) hiện ra cùng lúc ngay lập tức vì thời gian còn lại đã ít hơn cả hai mốc này. Khoảng 2 phút sau hiện thông báo mốc 1 phút. Tiếp theo là thẻ đếm ngược 60 giây lưu bài (`"Lưu bài nhé!"`, `"Máy sẽ khóa sau {count} giây."`), rồi màn hình bị khóa. Ghi lại thời điểm khóa: phải khớp với thời điểm hết hạn mức cộng 60 giây, sai số trong khoảng ± 5 giây. Sau khi hết 330 giây chờ, hạn mức tự tăng lại thành 300 phút và bạn có thể đăng nhập lại vào `kid`.

Nếu muốn quan sát từng mốc cảnh báo hiện riêng rẽ, hãy đặt hạn mức bằng *số phút đã dùng + 12* phút.

**Bên trong:** Máy chủ chuẩn hóa policy phiên bản *n* qua JCS rồi ký số bằng Ed25519. Service nhận biết có bản mới (qua tin đẩy trên kết nối **WebSocket** đang mở, hoặc chậm nhất ở lần **heartbeat** định kỳ mỗi 60 giây), tải policy về, xác minh chữ ký và số phiên bản lớn hơn bản hiện tại rồi mới áp dụng. Lần đổi luật đầu tiên tới máy trong khoảng 1 giây; các lần đổi tiếp theo trong vòng 15 giây được máy chủ gộp lại và báo một lần khi hết 15 giây. Vì vậy khi demo, hãy chờ ít nhất 15 giây giữa hai lần đổi luật nếu muốn thấy luật có hiệu lực ngay. Yêu cầu F4.2 cho policy là ≤ 60 giây; chỉ **lệnh khẩn cấp** ở mục 6.4 mới phải dưới 5 giây. Thời gian dùng máy được đếm bằng **monotonic clock** (đồng hồ đơn điệu chỉ tăng đều theo thời gian thực đã trôi qua, không ai chỉnh lùi được).

**Vì sao thiết kế như vậy:**
- **WebSocket** là kết nối hai chiều chạy bền vững trên nền TCP, giúp máy chủ báo tin có luật mới mà không phải đợi tới chu kỳ heartbeat.
- **Heartbeat** là tín hiệu điểm danh định kỳ mỗi 60 giây mà máy gửi lên máy chủ để báo trạng thái và đồng bộ khi WebSocket tạm gián đoạn.

**Câu hỏi vấn đáp:**
- *Vì sao phải có thời gian lưu bài (grace)?* Để trẻ kịp lưu bài tập hoặc công việc đang làm dở trước khi máy khóa.
- *Vì sao thời gian không thao tác (idle) không bị tính vào hạn mức?* Đề bài yêu cầu đo thời gian sử dụng thực tế: khi màn hình đã khóa hoặc không có thao tác bàn phím/chuột quá 5 phút, bộ đếm sẽ dừng (dòng A03).

### 6.2 Khóa theo lịch và màn hình khóa (F1.2)

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh khóa ngay khi rơi vào khung giờ nghỉ theo lịch hàng tuần, và giới thiệu màn hình khóa riêng của OGK.

**Làm** (`[parent]`, đóng khung nửa giờ hiện tại và nửa giờ kế tiếp trong lịch, sau 30 giây thì mở lại):

```powershell
ogk console quota An 300 300 close-now; Start-Sleep 30; ogk console quota An 300 300
```

**Phải thấy:** Máy khóa trong vòng 5 giây kể từ khi policy mới tới máy (dòng A02); nếu vừa đổi luật chưa quá 15 giây trước đó thì phải chờ thêm phần còn lại của 15 giây (mục 6.1). Khi bước vào khung giờ đóng trên lịch mới, máy khóa ngay mà không có 60 giây lưu bài vì đây là giờ nghỉ đã định sẵn, không phải vừa dùng cạn hạn mức.

**Bên trong và lựa chọn màn hình khóa:** Mặc định OGK dùng chính màn hình khóa của Windows (`lock_mode = "windows"`). Chỉ khi bản build có **T-080**, OGK mới có màn hình khóa riêng (`overlay`) hiển thị thêm các số điện thoại khẩn cấp (`111`, `113`, `114`, `115`) và các trang hỗ trợ thiết yếu (NT6). Nếu bản build không có T-080 thì tuyệt đối giữ nguyên cấu hình mặc định, nếu đổi sang `overlay` máy sẽ không khóa được. Khi đã có T-080, chuyển sang màn hình khóa riêng bằng lệnh:

```powershell
$file = 'C:\ProgramData\OGK\config.toml'
(Get-Content $file) -replace '^lock_mode = .*', 'lock_mode = "overlay"' | Set-Content -Encoding ascii $file
Restart-Service OGKService
```

**Lưu ý:** Dòng `lock_mode = ...` đã tồn tại sẵn trong `config.toml` sau khi ghép nối nên lệnh trên sẽ thay thế trực tiếp dòng đó. Nếu tự thêm một dòng `lock_mode` thứ hai, tệp TOML sẽ sai cú pháp và service không khởi động được.

### 6.3 Trẻ xin thêm giờ, phụ huynh phản hồi (NT3)

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh cơ chế trao đổi minh bạch hai chiều giữa trẻ và phụ huynh, kể cả khi trẻ rời máy trước lúc phụ huynh duyệt.

**Làm:**
1. `[kid]` Nhấp vào biểu tượng khay OGK, chọn `"Xin thêm giờ"` ("Ask for more time"), chọn 30 phút và một lý do, rồi bấm gửi. Hãy gửi khi vẫn còn thời gian sử dụng: khi đã vào màn hình khóa thì chỉ còn nút xin thêm giờ trên thẻ đếm ngược hoặc màn hình khóa overlay.
2. `[parent]` Chạy `ogk console requests An` để lấy mã `id` của yêu cầu đang chờ. Sau đó chạy `ogk console decide An <id> approved` với đúng `id` vừa xem.
3. `[kid]` Quan sát khay hệ thống.

**Phải thấy:**
- Sau bước 1, hộp thoại báo đang chờ duyệt: `"Đã gửi yêu cầu tới bố mẹ. Chờ bố mẹ duyệt nhé."` ("Request sent to your parents. Waiting for a reply.").
- Sau bước 3, trẻ nhận thêm 30 phút và hiện thông báo phản hồi `"Bố mẹ đã đồng ý cộng thêm 30 phút!"` ("Your parents approved +30 minutes!").

**Trường hợp trẻ rời máy trước khi phụ huynh duyệt:** Lặp lại quy trình trên, nhưng sau khi gửi yêu cầu thì cho `kid` đăng xuất (Sign out), rồi duyệt yêu cầu từ chính phiên của phụ huynh. Số phút cộng thêm vẫn được ghi vào dữ liệu ngày hôm đó của trẻ, và khi `kid` đăng nhập lại, tray sẽ hiện thông báo đã được duyệt. Đúng trình tự này đã được chạy thử với máy chủ thật và máy khách giả lập: 30 phút đã được cộng và thông báo đã được chuyển tới trẻ.

**Bên trong:** Quyết định của phụ huynh được gửi xuống máy dưới dạng một command có chữ ký số riêng. Máy kiểm tra chữ ký Ed25519, kiểm tra lệnh có đúng dành cho máy này và trẻ này không, kiểm tra lệnh chưa quá hạn (`not_after`) và `cmd_id` chưa từng được dùng trước đó.

**Vì sao thiết kế như vậy:** Kiểm tra chữ ký, hạn dùng và danh sách `cmd_id` đã dùng giúp chống tấn công phát lại (replay attack): kẻ xấu có bắt được gói tin lệnh cộng giờ rồi gửi lại nhiều lần cũng không cộng thêm phút lần thứ hai.

### 6.4 Lệnh khẩn cấp dưới 5 giây (F4.2)

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh phụ huynh có thể cộng giờ, khóa hoặc mở khóa máy từ xa với độ trễ dưới 5 giây qua đường truyền thật.

**Làm** (`[parent]`):

```powershell
ogk console send PC An add_minutes 15
ogk console send PC An lock; Start-Sleep 20; ogk console send PC An unlock
```

**Phải thấy:** Mỗi lệnh in ra `done after 0.… s`, và máy bị khóa đúng 20 giây rồi mở lại. Con số thời gian này đo từ lúc phụ huynh gửi lệnh cho đến khi nhận được xác nhận từ máy trẻ qua đầy đủ đường đi thật: HTTPS từ phụ huynh lên máy chủ, WebSocket đẩy từ máy chủ xuống máy trẻ, và HTTPS gửi xác nhận (`ack`) ngược về máy chủ. Sau khi mở khóa, mọi cửa sổ ứng dụng của `kid` vẫn mở nguyên vẹn.

**Ý nghĩa các mã trả về:**

| Kết quả trả về | Ý nghĩa |
|---|---|
| `done` | máy đã xác minh chữ ký hợp lệ và thực thi lệnh |
| `rejected gate_closed` | trẻ đang ngồi máy nhưng không có tray đang chạy, nên OGK tạm ngừng kiểm soát (NT1) |
| `rejected not_applied` | trẻ đã đạt mức cộng thêm phút tối đa trong ngày |
| `done`, nhưng máy không khóa | trẻ được chỉ định hiện không ngồi ở máy. Lệnh `lock` cho trẻ vắng mặt không khóa người khác; còn `unlock` và `add_minutes` vẫn cập nhật vào trạng thái ngày đã lưu của trẻ đó |

Để lấy số đo ghi vào mục 11, hãy gửi 20 lệnh. Máy chủ giới hạn mỗi máy nhận tối đa 5 lệnh liên tiếp ngay lập tức, sau đó cứ 30 giây mới cấp thêm 1 lượt, nên 20 lệnh sẽ mất khoảng 8 phút. Nếu thấy `HTTP 429` nghĩa là bạn gửi nhanh hơn giới hạn này.

**Vì sao thiết kế như vậy (tại sao không chờ heartbeat?):** Heartbeat chỉ gửi mỗi 60 giây, nên độ trễ trung bình sẽ là 30 giây, không đạt ngưỡng dưới 5 giây của F4.2. WebSocket là kết nối TCP do chính máy khách chủ động mở ra và giữ sẵn, nhờ đó máy chủ đẩy lệnh xuống ngay lập tức kể cả khi máy trẻ nằm sau NAT (router gia đình).

### 6.5 D1 và D2: chỉnh lùi đồng hồ và đổi tên ứng dụng

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Phần 1: Chống chỉnh lùi đồng hồ (F1.5)**

**Mục đích:** Chứng minh việc chỉnh lùi đồng hồ hệ thống không làm tăng thêm thời gian dùng máy, đồng thời hệ thống phát hiện và gắn cờ cảnh báo.

**Lưu ý thời điểm chạy:** Chỉ thực hiện bước này sau khi chạy `prepare` ở mục 3.1 ít nhất **3 giờ**. Chứng chỉ TLS của phòng lab chỉ có hiệu lực từ khoảng thời điểm chạy `prepare` (trước đó 5 phút); nếu chỉnh lùi 3 giờ sớm hơn mốc đó, máy sẽ từ chối kết nối tới máy chủ vì tưởng chứng chỉ chưa tới ngày hiệu lực.

**Làm** (`[parent]`):

```powershell
agent status; Set-Date (Get-Date).AddHours(-3); Start-Sleep 5; agent status
Set-Date (Get-Date).AddHours(3); Start-Service w32time; w32tm /resync
```

**Phải thấy:** Giá trị `remaining_sec` giữ nguyên như trước (chỉ giảm đi đúng vài giây đã trôi qua) và mục `flags` xuất hiện `clock_tamper`. Dòng lệnh cuối đưa đồng hồ máy về lại giờ chuẩn ngay lập tức. Ở bản demo một máy, máy chủ và máy trẻ dùng chung đồng hồ hệ thống; khi máy chủ đặt ở máy khác, `ogk console report An` cũng có cờ `clock_tamper` (trang web hiện chưa hiển thị cờ này).

**Phần 2: Chặn ứng dụng dù bị đổi tên tệp (F2.1, F2.2)**

**Mục đích:** Chứng minh OGK nhận diện ứng dụng bằng mã băm nội dung SHA-256 chứ không chỉ dựa vào tên tệp `.exe`.

**Làm:**
- `[parent]`:

```powershell
$hash = (Get-FileHash C:\Windows\System32\notepad.exe -Algorithm SHA256).Hash
ogk console app An notepad.exe $hash games block
```

- `[kid]`: chạy `Copy-Item C:\Windows\System32\notepad.exe $HOME\game.exe; & $HOME\game.exe`.

**Phải thấy:** Chương trình `game.exe` bị đóng trong vòng 1 giây, kèm cửa sổ thông báo rõ tên ứng dụng nào bị dừng, vì sao bị chặn và ai là người đặt luật (NT4). Nếu trên Windows 11 lệnh chạy Notepad mở bản Microsoft Store thay vì tệp truyền thống, hãy dùng `charmap.exe` cho cả lệnh lấy hash và lệnh sao chép.

**Bên trong:** Windows thông báo cho service mỗi khi có tiến trình mới được tạo. Service tính mã băm SHA-256 của tệp thực thi. Đổi tên tệp không làm thay đổi nội dung bên trong nên mã băm vẫn giữ nguyên và khớp với luật chặn.

**Câu hỏi vấn đáp (hạn chế cần nói rõ trước hội đồng):** Chỉ cần nội dung tệp thay đổi 1 byte thì mã băm SHA-256 sẽ khác hoàn toàn, nên khi một trò chơi cập nhật phiên bản mới sẽ cần thêm luật hash mới hoặc đặt luật theo tên tệp.

### 6.6 D3: bộ lọc web, SafeSearch và chặn DoH (F2.3, F2.5, F2.6)

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh bộ lọc DNS chặn đúng tên miền và tên miền con (subdomain), ép bật SafeSearch, đạt tỷ lệ chặn tối thiểu 95% mà không chặn nhầm trang giáo dục, và chặn được DNS-over-HTTPS (DoH).

**Làm:**
1. `[parent]` chạy `ogk console domain An blocked-1.example games block`
2. `[kid]` kiểm tra phân giải tên miền:

   ```powershell
   Resolve-DnsName sub.blocked-1.example -Type A    # 0.0.0.0: tên miền con cũng bị chặn
   Resolve-DnsName wikipedia.org -Type A            # trả về địa chỉ IP thật
   nslookup www.google.com 127.0.0.1                # forcesafesearch.google.com
   ```
3. Mở trình duyệt và tìm kiếm trên Google: kiểm tra thấy chế độ SafeSearch đang bật.
4. Đo tỷ lệ chặn (F2.3, dòng A07). `[parent]` in danh sách lệnh thêm luật rồi mở **một** phiên `ogk console` và dán các dòng đó vào:

   ```powershell
   Get-Content data\test_domains.csv | Where-Object { $_ -match ',(simulated|social|games),block' -and $_ -notmatch '^sub\.' } | ForEach-Object { "domain An $(($_ -split ',')[0]) games block" }
   ogk console
   ```

   Lệnh này cố ý bỏ qua các dòng bắt đầu bằng `sub.`: các tên miền con đó phải bị chặn nhờ luật của tên miền cha, và đó chính là điều cần kiểm chứng.

   Sau đó, vẫn giữ `kid` ở màn hình chính, chạy bộ kiểm thử DNS: `& C:\ogk\.venv\Scripts\python.exe apps\agent\devkit\dns_suite.py --server 127.0.0.1`.
5. Kiểm tra DoH (F2.6): `[parent]` chạy `agent doh-apply`, sau đó mở Firefox có bật DNS-over-HTTPS và thử vào `blocked-1.example` sẽ vẫn bị chặn. **Nhớ hoàn tác ngay sau khi thử xong:** chạy `agent doh-restore`. Các luật tường lửa này vẫn có tác dụng kể cả khi không có tray, nên không được để bật sau khi kiểm tra xong.

**Phải thấy:**
- `sub.blocked-1.example` trả về `0.0.0.0`; `wikipedia.org` trả về IP thật; `www.google.com` trả về bản ghi CNAME `forcesafesearch.google.com`.
- Bộ kiểm thử `dns_suite.py` in ra `RESULT: PASS`: chặn ít nhất 29 trên 30 tên miền cần chặn và cả 20 trang giáo dục đều mở bình thường. Năm máy chủ DoH không cần tạo luật tay vì agent đã mang sẵn danh sách này.

**Bên trong:** Máy chủ DNS của máy tính lúc này chính là OGK lắng nghe trên `127.0.0.1:53`. Khi gặp tên miền bị chặn, OGK trả về địa chỉ `0.0.0.0` (với bản ghi A) hoặc `::` (với bản ghi AAAA) kèm **TTL** (`Time to Live`, thời gian máy khách được phép lưu tạm kết quả DNS trong bộ nhớ đệm) là 60 giây, nhờ đó nếu phụ huynh gỡ chặn thì trang web sẽ mở lại được trong vòng 1 phút. Các tên miền không bị chặn được chuyển tiếp tới máy chủ DNS cũ đã lưu trước khi cài. Với những tên miền giả lập chưa bị chặn (như tên miền `.example` không có luật chặn), máy chủ DNS phía trên sẽ trả về **NXDOMAIN** (`Non-Existent Domain`, mã báo tên miền không tồn tại), khác hoàn toàn với phản hồi chặn `0.0.0.0` của OGK.

**Câu hỏi vấn đáp (hạn chế cần nói rõ trước hội đồng):** Bộ lọc DNS chỉ nhìn thấy tên miền chứ không thấy đường dẫn trang cụ thể hay nội dung bên trong (OGK không giải mã HTTPS). Vì vậy nó không thể chặn riêng một video trên một trang web, và một kết nối VPN hoặc một máy chủ DoH nằm ngoài danh sách có thể đi vòng qua bộ lọc.

### 6.7 D4: tính minh bạch với trẻ và đa ngôn ngữ (NT2, NT5, F6)

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh trẻ luôn thấy rõ mình đã dùng gì và phụ huynh đã thay đổi những luật nào, hệ thống không thu thập dữ liệu nhạy cảm, và giao diện hỗ trợ chuyển đổi Việt/Anh.

**Làm:**
1. `[kid]` Nhấp biểu tượng khay OGK, mở `"Hôm nay em đã dùng gì"` ("What I used today") và `"Bố mẹ đã thay đổi gì"` ("What my parents changed"). Thử đổi ngôn ngữ khay sang tiếng Anh rồi chuyển lại tiếng Việt.
2. `[parent]` Chạy `ogk console report An` và `ogk console audit An`.

**Phải thấy:** Trẻ thấy đúng các luật vừa đặt ở các bước trên (hạn mức, lịch, trang web, ứng dụng) kèm thời gian và tên người đặt. Phía phụ huynh cũng thấy cùng dữ kiện đó trong `audit`. Lệnh khóa, mở khóa và cộng phút (mục 6.3, 6.4) cũng hiện ở cả hai phía. Hãy chỉ rõ cho hội đồng thấy những gì **không hề tồn tại** trong dữ liệu: không có đường dẫn URL đầy đủ, không có tiêu đề cửa sổ, không có nội dung tin nhắn hay văn bản.

### 6.8 D5: hoạt động khi mất mạng và đồng bộ không trùng lặp (F4.6, xem thêm mục 8)

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh khi máy chủ không liên lạc được, luật vẫn tiếp tục có hiệu lực, và khi có mạng lại các sự kiện sử dụng ngoại tuyến chỉ được cộng đúng một lần.

**Làm:** Vì đang chạy trên một máy qua giao diện loopback nên rút dây mạng sẽ không cắt được kết nối tới máy chủ. Thay vào đó, ta dừng máy chủ trong 10 phút và vẫn tiếp tục sử dụng máy ở phiên `kid`. `[parent]` chạy:

```powershell
function stop-server { Stop-ScheduledTask "OGK demo server"; Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force } }
stop-server; Start-Sleep 600; Start-ScheduledTask "OGK demo server"
```

Hàm `stop-server` chủ động dừng cả tiến trình Python vì tiến trình này đôi khi vẫn chạy tiếp sau khi dừng tác vụ định kỳ.

**Phải thấy:** Trong suốt 10 phút máy chủ tắt, các luật vẫn có hiệu lực bình thường (thử truy cập một trang đang bị chặn để chứng minh). Sau khi máy chủ bật lại, làm tiếp ba bước:

1. Chờ 1 phút để máy kết nối lại, rồi ghi lại `used_sec` trong `agent status` và đổi hạn mức một chút: `ogk console quota An 299 299`. Đổi luật khiến máy chốt và gửi ngay phần thời gian đang gom.
2. Chờ thêm 6 phút: máy gửi dữ liệu trong khoảng 1 phút, máy chủ cộng tổng 5 phút một lần.
3. Chạy `ogk console report An`: `used_sec` xấp xỉ số vừa ghi ở bước 1 (có thể lệch vài giây), tức là thời gian lúc ngoại tuyến đã có đủ và chỉ được tính **đúng một lần**.

**Nếu số trên máy chủ chưa tăng:** không phải lỗi. Máy gom thời gian dùng theo từng giờ tròn (09:00 đến 10:00, …) rồi mới gửi, để báo cáo không chứa dòng thời gian chi tiết từng phút của trẻ. Nếu không đổi luật, số trên báo cáo và trên trang web chỉ tăng sau khi hết giờ. `agent status` mới là số tức thời.

**Bên trong:** Mỗi sự kiện đều mang một mã định danh duy nhất (`eid`). Nếu phản hồi từ máy chủ bị mất trên mạng, máy trẻ sẽ gửi lại lô sự kiện đó, và máy chủ sẽ bỏ qua mọi `eid` đã lưu trước đó.

**Vì sao thiết kế như vậy:** Kết hợp cơ chế gửi *ít nhất một lần* (at-least-once delivery) ở phía máy khách với lưu trữ **idempotent** (tính lũy đẳng: xử lý cùng một dữ liệu lặp lại nhiều lần vẫn cho đúng một kết quả như chạy một lần) ở phía máy chủ giúp không bị mất dữ liệu khi rớt mạng mà cũng không bao giờ đếm trùng phút sử dụng.

### 6.9 Không có biểu tượng khay thì không kiểm soát (NT1)

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh tính minh bạch là điều kiện bắt buộc để thực thi luật, không phải yếu tố trang trí.

**Làm:** `[kid]` Mở Task Manager và kết thúc (End task) tiến trình `ogk-tray.exe`.

**Phải thấy:** Biểu tượng khay tự khởi động lại trong vòng 10 giây. Trong khoảng thời gian biểu tượng khay chưa hiện lại, `agent status` hiển thị `gate_open : no`. Nếu tray vắng mặt đủ lâu để máy kịp gửi heartbeat, `ogk console report An` có cờ `tray_unavailable` trong mục `flags` của máy (trang web hiện chưa hiển thị cờ này).

**Vì sao thiết kế như vậy:** Một chương trình theo dõi chạy ngầm không hiển thị sẽ vi phạm nguyên tắc đầu tiên của đề bài (NT1). Vì vậy service chỉ mở "cửa kiểm soát" (`gate_open`) khi xác nhận được biểu tượng khay đang hiện diện trong phiên của trẻ.

### 6.10 Trang web của phụ huynh (cần T-104)

> **Ở đâu:** máy Windows demo, đăng xuất `kid`, đăng nhập tài khoản **phụ huynh**, trình duyệt Edge.

**Mục đích:** Trình diễn giao diện web thật dành cho phụ huynh trên trình duyệt với đầy đủ dữ liệu từ máy chủ.

**Làm** (`[parent]`, thực hiện trong **chính phiên đăng nhập của phụ huynh**, vì trình duyệt lưu danh sách tổ chức cấp chứng chỉ tin cậy riêng theo từng tài khoản Windows):

```powershell
Import-Certificate -FilePath C:\ogk-real\ca\ca.pem -CertStoreLocation Cert:\CurrentUser\Root
(Get-Content C:\ogk-real\env.json | ConvertFrom-Json).OGK_DEMO_PASSWORD | Set-Clipboard
Start-Process msedge https://127.0.0.1:8443/login
```

Đăng nhập bằng email `demo-parent@ogk.example` và dán mật khẩu đang có trong bộ nhớ tạm (clipboard). Bắt buộc mở đúng địa chỉ `127.0.0.1`: nếu gõ `localhost`, máy chủ sẽ từ chối đăng nhập vì nó so sánh địa chỉ nguồn (`Origin`) của trang với địa chỉ gốc của máy chủ (biện pháp chống giả mạo biểu mẫu CSRF).

**Phải thấy các trang và chức năng sau:**

| Trang | Hiển thị hoặc thao tác |
|---|---|
| `"Hôm nay"` ("Today") | thời gian đã dùng (cập nhật theo từng giờ, xem mục 6.8), nhóm ứng dụng và trang web dùng nhiều nhất, trạng thái máy tính, các yêu cầu đang chờ kèm nút `"Duyệt"` ("Approve") và `"Từ chối"` ("Decline"), cùng các nút `"Khóa ngay"` ("Lock now"), `"Mở khóa"` ("Unlock"), `"Cộng 15 phút"` ("Add 15 minutes") |
| `"Hạn mức & Lịch"` ("Quota & Schedule") | số phút mỗi ngày và lưới lịch 7×48 ô, lưu thành một bản policy ký số mới |
| `"Luật"` ("Rules") | danh sách trang web, ứng dụng theo tên, mức lọc SafeSearch |
| `"Theo tuần"` ("By week") | biểu đồ thống kê sử dụng theo tuần |
| `"Hồ sơ trẻ"` (cần T-095) | thêm hồ sơ trẻ, lấy mã ghép nối bằng nút `"Thêm máy"` rồi `"Đồng ý và tạo mã"`, gỡ trẻ khỏi một máy, xóa dữ liệu của trẻ, xóa hồ sơ trẻ. **Không bấm các nút gỡ hoặc xóa với An trước khi demo xong**: dữ liệu và hồ sơ đã xóa không khôi phục được |

Mã lấy trên trang web và mã lấy bằng `ogk code An` có tác dụng như nhau; với máy ghép nối lần đầu, trình cài đặt vẫn cần thêm thư mục kết nối (mục 5).

Các thao tác hiện vẫn chỉ thực hiện qua cửa sổ lệnh console: chặn ứng dụng theo mã băm hash (mục 6.5), xem danh sách nhật ký kiểm toán (`audit`) và xem độ trễ chính xác từng lệnh.

Nút đăng xuất và trang `"Cài đặt"` (xác thực hai bước) nằm trong menu tài khoản ở góc trên bên phải.

**Lưu ý:** Không bật xác thực hai bước cho tài khoản phụ huynh mẫu. `real_server.py console` chỉ đăng nhập bằng mật khẩu nên sẽ không dùng được nữa.

### 6.11 Xóa toàn bộ dữ liệu của trẻ (NT2). Làm bước này cuối cùng

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`. `[parent]` là cửa sổ quản trị mở ngay trong phiên này.

**Mục đích:** Chứng minh phụ huynh có thể xóa sạch lịch sử hoạt động của trẻ trên cả máy chủ lẫn máy trẻ, mà không tạo kẽ hở đặt lại hạn mức ngày.

**Làm** (`[parent]`): chạy `ogk console clear-data An`.

**Phải thấy:** Báo cáo của An trống sạch. Máy trẻ nhận lệnh `purge` có chữ ký số và tự xóa kho lưu trữ cục bộ của mình. Số phút đã dùng trong ngày hôm nay vẫn được giữ nguyên, nếu không thao tác xóa dữ liệu sẽ vô tình cấp lại cho trẻ một hạn mức mới.

## 7. Nhiều trẻ dùng chung một máy (F4.1)

**Mục đích tổng quan:** Chứng minh hai trẻ An và Minh dùng chung một máy tính, mỗi trẻ có tài khoản Windows riêng, hạn mức riêng, danh sách trang web bị chặn riêng và bộ đếm thời gian riêng; còn tài khoản phụ huynh không bị giới hạn.

**Điều kiện:** Cần có T-084, T-109 và đường dẫn phía máy chủ của T-110. Máy tính giữ nguyên trạng thái đã ghép nối từ mục 5, không ghép nối lại từ đầu.

### 7.1 Tạo hồ sơ cho Minh và đặt luật cho Minh

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, cửa sổ quản trị.

**Làm** (`[parent]`):

```powershell
ogk console create-child Minh 2016
ogk console quota Minh 250 250
ogk console domain Minh minh-only.example games block
ogk console quota An 300 300
ogk console domain An an-only.example games block
```

**Vì sao dùng hai tên miền mới:** hồ sơ tạo bằng `create-child` nhận ngay bộ luật mẫu theo độ tuổi, trong đó đã chặn sẵn `blocked-1.example` và `blocked-2.example`. Dùng hai tên đó thì không chứng minh được luật của hai trẻ khác nhau.

### 7.2 Thêm Minh vào máy này

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, cửa sổ quản trị và trình cài đặt.

**Làm:**
1. `[parent]`, đăng nhập ở phiên phụ huynh: chạy `ogk code Minh`.
2. Chạy lại `OGK-Setup.exe`, chọn `"Thêm một trẻ vào máy này"` ("Add a child to this PC"), chọn tài khoản `minh` và nhập mã ghép nối vừa tạo. Bước này sẽ không có trang chọn thư mục cấu hình vì máy đã biết sẵn máy chủ của mình.

**Phải thấy:** Trang hoàn tất. Có hai tình huống bẫy rất hay để trình diễn thêm: nếu nhập nhầm tài khoản `kid` thì bộ cài từ chối ngay với thông báo `"Tài khoản này đã gắn với một trẻ khác."` ("This account already belongs to another child.") trước khi tiêu thụ mã; và mỗi mã chỉ dùng được một lần.

**Nếu không được:** Nếu thấy thông báo `"Máy chủ chưa hỗ trợ thêm trẻ."` ("The server does not support adding a child yet."), nghĩa là máy chủ đang chạy chưa có mã của T-110.

**Bên trong:** Trình cài đặt không trực tiếp gọi lên máy chủ. Chỉ duy nhất service mới được phép sử dụng bí mật ghép nối của máy; nếu một chương trình khác cũng dùng bí mật đó, máy chủ sẽ coi là dấu hiệu bị đánh cắp. Do đó trình cài đặt chỉ ghi tệp yêu cầu vào thư mục mà chỉ quản trị viên mới mở được; service đọc tệp này trong vòng 2 giây, xóa tệp đi, tự gọi lên máy chủ rồi ghi lại mã kết quả ngắn. Trên máy chủ, toàn bộ thao tác nằm trong một giao dịch cơ sở dữ liệu (transaction) khóa dòng của thiết bị, đánh dấu đã dùng mã, gắn thêm hồ sơ trẻ và ghi nhật ký audit, đảm bảo hai yêu cầu gửi song song không thể vượt quá giới hạn tối đa 3 trẻ trên một máy.

### 7.3 Mỗi trẻ có bộ luật riêng

> **Ở đâu:** máy Windows demo, lần lượt đăng nhập `kid`, `minh` và phụ huynh.

**Mục đích:** Đối chiếu trực tiếp để thấy bộ luật và bộ đếm của An, Minh và phụ huynh hoàn toàn tách biệt.

**Làm:** Chờ tối đa 1 phút sau khi thêm Minh để service đồng bộ policy của Minh. Với máy có hai trẻ, mỗi lần đổi luật cũng nên chờ tối đa 1 phút, vì máy hỏi luật của cả hai trẻ và có thể chạm giới hạn tần suất của máy chủ. Lần lượt đăng nhập vào từng tài khoản, mở cửa sổ `[parent]` ngay trong phiên đó ("Run as administrator") và so sánh theo bảng:

| Kiểm tra | `kid` (An) | `minh` (Minh) | phụ huynh |
|---|---|---|---|
| `agent status` → `quota_sec` | 18000, cộng thêm 60 cho mỗi phút An đã được cộng hôm nay ở mục 6.3 và 6.4 | 15000 | không giới hạn (một số rất lớn) |
| `Resolve-DnsName an-only.example -Type A` | `0.0.0.0` | không bị chặn (trả về NXDOMAIN vì tên miền không tồn tại) | không bị chặn |
| `Resolve-DnsName minh-only.example -Type A` | không bị chặn | `0.0.0.0` | không bị chặn |
| `used_sec` | số giây của An | số giây của Minh | 0 |

Đăng nhập lại vào `kid`: thấy thời gian đã dùng tiếp tục đếm nối tiếp từ chỗ An vừa dừng. Sau đó chạy `ogk console send PC Minh lock` trong lúc `kid` đang ngồi máy: kết quả trả về `done`, nhưng máy của An **không** bị khóa. Lệnh tiếp theo `ogk console send PC An add_minutes 15` cũng chỉ cộng phút cho riêng An. Mỗi lệnh đều ghi rõ mã của trẻ được tác động ngay bên trong phần dữ liệu được ký số.

**Bên trong:** Mỗi khi người dùng ở màn hình chính thay đổi, Windows báo cho service. Service đọc **SID** (`Security Identifier`, mã định danh duy nhất không đổi mà Windows cấp cho từng tài khoản), tra cứu trong tệp `profiles.json` và tạm đóng cửa kiểm soát cho tới khi xác định chắc chắn đó là ai.

**Vì sao thiết kế như vậy:** Chấp nhận vài giây không áp luật còn an toàn và công bằng hơn là áp nhầm luật của trẻ này sang trẻ khác. Ngoài ra, SID chỉ lưu cục bộ trên máy; máy chủ chỉ biết mã trẻ (`child_id`) do chính nó cấp, không biết tên tài khoản Windows.

### 7.4 Gỡ Minh khỏi máy

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, cửa sổ quản trị.

**Làm** (`[parent]`): chạy `ogk console unbind PC Minh`.

**Phải thấy:** Trong vòng 1 phút (thường là ngay lập tức), kiểm tra trong `C:\ProgramData\OGK` không còn bất kỳ tệp nào mang mã định danh của Minh trong các thư mục `policies`, `state` và `rule_changes`. Các tệp của An vẫn nguyên vẹn, và tài khoản `minh` không còn bị áp luật nào nữa. Lệnh `ogk console audit Minh` hiển thị rõ ai đã gỡ Minh và vào thời điểm nào. Bạn có thể tra mã của Minh trong tệp `C:\ogk-real\names.json`.

**Bên trong:** Trước khi xóa, máy ghi lại một danh sách *những gì sắp xóa*. Nếu mất điện giữa chừng, lần khởi động sau máy sẽ đọc lại ghi chú này để xóa nốt. Service chỉ gửi xác nhận `done` lên máy chủ sau khi mọi tệp đã bị xóa sạch.

**Lưu ý khi dùng `"Ghép nối lại máy này"` với máy có nhiều trẻ:** Ghép nối lại sẽ tạo ra một bản ghi thiết bị mới trên máy chủ, và máy chủ không tự động chuyển các trẻ còn lại sang thiết bị mới. Lúc đó trình cài đặt sẽ thông báo rõ có bao nhiêu trẻ khác cần được thêm lại bằng mục `"Thêm một trẻ vào máy này"`.

**Câu hỏi vấn đáp:**
- *Làm sao hệ thống biết chính xác trẻ nào đang ngồi máy?* Dựa vào SID của tài khoản Windows đang ở màn hình chính do chính service đọc từ hệ điều hành; trẻ không thể tự khai gian thành người khác.
- *Vì sao mỗi trẻ có số phiên bản policy riêng?* Máy chủ tăng số phiên bản độc lập cho từng trẻ, nên phiên bản 10 của An không thể làm phiên bản 2 của Minh bị coi là cũ và bị từ chối.
- *Câu hỏi bẫy: Dữ liệu của trẻ trên máy có biến mất ngay lúc phụ huynh bấm gỡ không?* Chỉ khi máy đang trực tuyến, nhận được lệnh gỡ có chữ ký và gửi xác nhận về; nếu máy đang tắt thì dữ liệu sẽ bị xóa ngay khi máy kết nối lại.

## 8. Những gì cần trình diễn trong Wireshark và cách giải thích

> **Ở đâu:** máy Windows demo, đang đăng nhập `kid`; mở Wireshark bằng "Run as administrator".

Cài Wireshark kèm Npcap theo hướng dẫn ở [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) §0. Khi chạy tất cả trên một máy tính, lưu lượng tới máy chủ đi qua **giao diện loopback** (`Adapter for loopback traffic capture`).

| Nội dung cần chỉ ra | Bộ lọc hiển thị (Display filter) | Điểm cần nhấn mạnh với hội đồng |
|---|---|---|
| Phản hồi DNS bị chặn | `dns.qry.name contains "blocked-1"` | bản ghi trả lời là `0.0.0.0`, `Time to live: 60`, gồm đúng 1 câu hỏi và 1 câu trả lời |
| Bắt tay TLS (TLS handshake) | `tcp.port == 8443 && tls.handshake` | gói ClientHello, ServerHello; với TLS 1.3 thì chứng chỉ cũng đã được mã hóa |
| Không đọc lén được dữ liệu | `tcp.port == 8443 && tls.app_data` | mở "Follow TCP stream" chỉ thấy dữ liệu nhiễu đã mã hóa: không lộ tên trẻ hay thời gian dùng máy |
| Tín hiệu heartbeat | dùng cùng bộ lọc trên, quan sát trong 3 phút | cứ mỗi 60 giây có một trao đổi ngắn |
| Đẩy lệnh khẩn cấp (Push) | dùng cùng bộ lọc trên, trong lúc gõ `send PC An lock` | chọn "Follow TCP stream" của **service** chứ không phải của console: thấy dữ liệu đi từ cổng 8443 về máy mà không có gói yêu cầu trước đó, chính là WebSocket |
| ARP và định tuyến | bài thực hành L8 | cần bắt trên card mạng thật, không phải loopback |

**Phân tích đóng gói (encapsulation) của gói phản hồi DNS bị chặn** đối với tên miền `blocked-1.example`, kiểu A, không có EDNS0, chạy trên IPv4 (`sub.blocked-1.example` nhiều hơn 4 byte; phần đầu IPv6 nhiều hơn 20 byte; bản bắt gói loopback của Npcap thêm 4 byte phần đầu riêng của nó):

| Tầng / phần | Số byte | Nội dung chi tiết |
|---|---|---|
| DNS header | 12 | mã định danh id, cờ `0x8180`, số lượng bản ghi 1/1/0/0 |
| DNS question | 23 | tên miền 19 byte, kiểu (type) 2 byte, lớp (class) 2 byte |
| DNS answer | 16 | con trỏ nén tên `c00c` 2 byte, type 2, class 2, TTL 4, độ dài 2, địa chỉ IPv4 4 byte |
| UDP header | 8 | từ cổng nguồn 53 về cổng đích của máy khách |
| IPv4 header | 20 | từ `127.0.0.1` tới `127.0.0.1` |
| **Tổng cộng** | **79** | trên Ethernet cộng thêm 14 byte phần đầu khung (frame header); loopback không có khung Ethernet |

**Phân tích tổng độ trễ của một lệnh khẩn cấp:** phụ huynh gửi lên máy chủ (yêu cầu trên kết nối có sẵn, tốn 1 vòng khứ hồi RTT) + máy chủ ký số và lưu cơ sở dữ liệu (vài mili giây) + máy chủ đẩy xuống máy trẻ (nửa vòng RTT) + máy trẻ xác minh và thực thi + gửi xác nhận về máy chủ (1 vòng RTT). Trên loopback, RTT gần như bằng 0 nên con số đo được chủ yếu là thời gian xử lý; qua Internet với RTT khoảng 50 ms mỗi vòng thì cộng thêm khoảng 125 ms. Cả hai trường hợp đều thấp hơn rất nhiều so với ngưỡng 5 giây.

**Các câu hỏi hội đồng thường thích hỏi:**

| Câu hỏi | Gợi ý trả lời ngắn gọn, đúng trọng tâm |
|---|---|
| Vì sao DNS dùng UDP còn các phần khác dùng TCP? | Truy vấn DNS chỉ là một câu hỏi và một câu trả lời rất nhỏ: nếu phải bắt tay TCP sẽ tốn chi phí lớn hơn cả dữ liệu, mà mất gói thì máy khách chỉ cần hỏi lại. Ngược lại, sự kiện và policy bắt buộc phải đến đầy đủ và đúng thứ tự. |
| TLS đã mã hóa đường truyền rồi, vì sao vẫn phải ký số policy? | TLS chỉ bảo vệ dữ liệu *trên đường truyền*; chữ ký số Ed25519 bảo vệ tính toàn vẹn của *nội dung*, kể cả khi tệp đã lưu trên ổ đĩa máy tính của trẻ. |
| Ghim khóa (pin) bổ sung gì so với việc chỉ kiểm tra CA? | Một CA có thể bị đánh lừa hoặc bị lộ khóa. Pin đảm bảo máy chỉ chấp nhận đúng khóa công khai (SPKI) của duy nhất máy chủ này. |
| Điều gì xảy ra nếu máy chủ tắt nhiều ngày? | Bản policy ký số gần nhất vẫn tiếp tục có hiệu lực. Nếu ngoại tuyến quá 7 ngày và policy đã hết hạn, máy chuyển sang chế độ *degraded-safe* (giảm tải an toàn): vẫn chặn web và ứng dụng bị cấm, hạn mức ngày chỉ cảnh báo chứ không khóa, còn lịch chỉ giữ lại khóa ban đêm. Rút dây mạng không giúp né luật, đồng thời sự cố máy chủ cũng không làm gián đoạn việc học bài. |
| *Câu hỏi bẫy:* Máy khách là bên mở WebSocket, làm sao máy chủ gửi dữ liệu trước được? | Sau bước nâng cấp giao thức (HTTP Upgrade), WebSocket là kênh song công hai chiều: cả hai bên đều có thể chủ động gửi dữ liệu bất cứ lúc nào. Chỉ bước khởi tạo kết nối ban đầu mới cần máy khách chủ động mở. |

## 9. Xử lý khi có sự cố

| Hiện tượng quan sát | Nguyên nhân | Cách khắc phục |
|---|---|---|
| `gate_open : no`, không áp dụng luật nào | không có biểu tượng tray trong phiên hiện tại | đăng nhập vào `kid`; tìm biểu tượng ở khay hệ thống; kiểm tra bằng `Get-Process ogk-tray` |
| `policy_version : 0` và `remaining_sec` là một số rất lớn | tài khoản phụ huynh đang ngồi màn hình chính, không phải trẻ | hành vi bình thường; chuyển sang phiên `kid` rồi kiểm tra lại |
| `kid` cứ đăng nhập vào lại bị khóa ngay | hết giờ trong ngày, đang trong giờ nghỉ theo lịch, hoặc phụ huynh đang bật khóa | dùng lối thoát khẩn cấp ở đầu mục 6 |
| `rejected gate_closed` | trẻ đang ngồi máy nhưng không có tray đang chạy (như dòng 1 và mục 6.4) | đăng nhập vào `kid`; kiểm tra biểu tượng tray và `Get-Process ogk-tray` |
| Mất Internet sau khi dừng service | các card mạng vẫn đang trỏ DNS về bộ lọc cục bộ của OGK (cơ chế fail-closed có chủ đích) | chạy `Start-Service OGKService`, hoặc chạy `agent dns-restore` |
| Máy luôn ngoại tuyến, `agent.log` lặp `sync_token_uncertain`, `server.log` lặp `401 Unauthorized` | câu trả lời của một lần đổi token bị mất (ví dụ máy ngủ hoặc quá tải đúng lúc đó); token chỉ dùng được một lần nên máy không dám gửi lại | tạo mã mới bằng `ogk code An`, chạy lại bộ cài, chọn `"Ghép nối lại máy này"`. Không để máy ngủ trong buổi demo |
| `certificate is not yet valid` | chứng chỉ được tạo khi đồng hồ máy đang chạy nhanh | chỉnh giờ cho đúng; chờ tới giờ chứng chỉ bắt đầu có hiệu lực, hoặc tạo lại thư mục làm việc (mục 3.1) rồi ghép nối lại |
| `flags : clock_tamper` | đồng hồ máy lệch hơn 2 phút so với máy chủ | chỉnh giờ cho đúng rồi chạy `Restart-Service OGKService` |
| `policy_version` không tăng | máy chủ đã tắt, hoặc luật mới giống hệt luật cũ | kiểm tra máy chủ bằng lệnh `curl.exe` ở mục 3.2; nếu trả về `"changed": false` nghĩa là bạn đang xuất bản lại đúng bộ luật cũ |
| Gặp `HTTP 429` trong console | quá 10 lần đăng nhập/phút, quá 60 yêu cầu/phút, hoặc gửi quá 5 lệnh khẩn cấp liên tiếp | chờ 1 phút; dùng chế độ dấu nhắc tương tác `ogk console` thay vì gọi từng lệnh rời |
| `"Mã đã được dùng. Hãy tạo mã mới."` / `"Mã đã hết hạn. Hãy tạo mã mới."` ("The code was already used / has expired") | mã ghép nối chỉ sống 10 phút và chỉ dùng một lần | tạo mã mới bằng `ogk code An` |
| `"Không rõ kết quả ghép nối. Hãy tạo mã mới rồi thử lại."` ("The result is unknown. Create a new code and try again.") | gói tin trả lời cho yêu cầu ghép nối bị mất trên đường truyền | tạo mã mới và ghép nối lại; máy chủ sẽ tự thay thế thiết bị chưa hoàn tất |
| `real_server.py` báo `"is already prepared"` | thư mục làm việc đã được khởi tạo trước đó | cứ dùng tiếp thư mục đó; chỉ xóa để tạo lại sau khi đã hủy ghép nối hoặc gỡ cài đặt |
| Trình cài đặt từ chối vì DNS đang là `127.0.0.1` | có bộ phân giải DNS cục bộ khác, hoặc sót cấu hình từ lần cài OGK trước | chạy `agent dns-restore`, hoặc chỉnh lại card mạng về tự động lấy DNS |
| Không cách nào hoạt động nữa | | làm theo mục "Manual recovery" trong [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §6 |

## 10. Khôi phục máy về trạng thái ban đầu

> **Ở đâu:** máy Windows demo, đăng nhập tài khoản **phụ huynh**, Settings và cửa sổ PowerShell quản trị.

**Mục đích:** Gỡ sạch OGK, chứng minh DNS và các thiết lập hệ thống đã trở về nguyên trạng, đồng thời dọn sạch máy chủ thử nghiệm và các tài khoản demo.

**Làm:**
1. `[parent]` Mở Settings → Apps → OGK → Uninstall. **Phải thấy** danh sách các thiết lập đã được khôi phục.
2. Kiểm tra đầy đủ các dòng từ U01 đến U06 trong [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §5; đối chiếu kết quả `Get-DnsClientServerAddress` với tệp `dns-before.txt` đã lưu ở mục 2.
3. Gỡ bỏ máy chủ thử nghiệm, toàn bộ khóa bí mật, chứng chỉ CA phòng lab và hai tài khoản thử nghiệm:

```powershell
Stop-ScheduledTask "OGK demo server"; Unregister-ScheduledTask "OGK demo server" -Confirm:$false
Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 'C:\ogk-real\ca\ca.pem'
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $ca.Thumbprint | Remove-Item
Remove-Item -Recurse -Force C:\ogk-real
net user kid /delete; net user minh /delete
```

Hai dòng chứa `$ca` dùng để gỡ chứng chỉ CA phòng lab khỏi danh sách tin cậy của tài khoản phụ huynh; Windows sẽ hiện hộp thoại hỏi xác nhận một lần.

**Nếu không được:** Nếu lệnh `Remove-Item` báo tệp `ogk.db` đang được sử dụng, nghĩa là tiến trình máy chủ vẫn còn đang chạy: chạy lại dòng có `Get-NetTCPConnection` rồi chạy lại `Remove-Item`.

## 11. Bảng kết quả đo thực tế (điền trong lúc chạy)

| Bước | Yêu cầu | Ngưỡng đạt | Số đo thực tế | Đạt? | Bằng chứng (tên tệp) |
|---|---|---|---|---|---|
| 5.2 | Ghép nối bằng mã; từ chối mã sai | hoạt động | | | |
| 5.3 | Tải policy đầu tiên | ≤ 60 s | | | |
| 6.1 | F1.1 hạn mức, F1.4 cảnh báo | 3:00 + 60 s, ± 5 s | | | |
| 6.2 | F1.2 khóa theo lịch | ≤ 5 s | | | |
| 6.3 | NT3 xin thêm giờ và phản hồi | hiện kết quả trả lời | | | |
| 6.4 | F4.2 lệnh khẩn cấp (20 lần, lấy giá trị lớn nhất) | ≤ 5 s | | | |
| 6.5 | F1.5 chỉnh lùi đồng hồ | hạn mức không tăng | | | |
| 6.5 | F2.1 ứng dụng bị đổi tên | nhận diện đúng, đóng ≤ 1 s | | | |
| 6.6 | F2.3 tỷ lệ chặn | ≥ 95 %, 0 trang giáo dục bị chặn | | | |
| 6.6 | F2.5 SafeSearch, F2.6 DoH | bật; vẫn bị lọc | | | |
| 6.7 | NT5 trẻ thấy thay đổi; xóa dữ liệu | hiển thị; rỗng sau khi xóa | | | |
| 6.8 | F4.6 ngoại tuyến, không đếm trùng | chỉ tính một lần | | | |
| 6.9 | NT1 tắt tray | tự bật lại ≤ 10 s | | | |
| 7 | F4.1 mỗi trẻ có bộ luật riêng | tách biệt | | | |
| 10 | Gỡ cài đặt | DNS trở về như trước | | | |

Ghi kèm bên cạnh bảng này: phiên bản và số build của Windows (`winver`), mã commit (`git log --oneline -1`), ngày chạy thử và tên người thực hiện kiểm thử.
