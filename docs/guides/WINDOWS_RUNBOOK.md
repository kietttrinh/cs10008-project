# Sổ tay test OGK trên Windows với máy chủ riêng

Dùng tài liệu này để cài OGK lên một máy Windows, nối với máy chủ đã chạy trên Internet, rồi test từng yêu cầu của đề. Làm lần lượt từ mục 1. Mỗi bài test có ba phần: **Làm**, **Phải thấy**, **Nếu sai**.

| Bạn cần | Đọc |
|---|---|
| Cài, test, demo theo thứ tự | tài liệu này |
| Danh sách nghiệm thu đầy đủ, khôi phục bằng tay | [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) |
| Bài bắt gói tin có đáp án | [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) |
| Kiểm thử từng module | [`WINDOWS_TESTING.md`](WINDOWS_TESTING.md) |

> **Đã kiểm chứng tới đâu.** Bộ cài, ghép nối và lọc DNS đã chạy trên một máy ảo Windows 11 với máy chủ cục bộ. Các bài test với máy chủ trên Internet **chưa được chạy trọn vẹn trên Windows**. Hãy ghi đúng những gì bạn thấy vào mục 10, không chép lại giá trị mong đợi.

> **Chỉ dùng máy của nhóm.** Không cài lên máy của trẻ thật hay của người khác. Không ghi địa chỉ máy chủ thật, tên máy hay mật khẩu vào tệp này: kho mã nguồn là công khai. Trong tài liệu, `MAY-CHU` là tên miền máy chủ của bạn.

## 1. Đọc trước khi làm

### 1.1 Làm gì ở đâu

| Thiết bị | Vai trò | Cài gì |
|---|---|---|
| Máy chủ (`https://MAY-CHU`) | lưu tài khoản, luật, báo cáo | đã chạy sẵn, không cần đụng tới |
| Điện thoại hoặc máy tính bất kỳ | **phụ huynh**: mở `https://MAY-CHU` bằng trình duyệt | không cài gì |
| Máy Windows, tài khoản quản trị | cài đặt OGK, xem log | OGK, cài một lần cho cả máy |
| Máy Windows, tài khoản `kid` (Standard) | **trẻ** ngồi dùng máy | không cài gì; biểu tượng OGK tự hiện |

Nên thao tác phụ huynh trên điện thoại. Khi máy của trẻ bị khóa, bạn vẫn mở khóa được từ điện thoại, và không phải sao chép gì vào `kid`.

### 1.2 OGK thay đổi gì trên máy Windows

**Máy cài OGK vẫn bị đổi DNS, dù máy chủ đặt ở đâu.** Bộ lọc web chạy ngay trên máy của trẻ, không chạy trên máy chủ.

| Bị thay đổi | Thành | Trả lại khi nào |
|---|---|---|
| DNS của mọi card mạng đang hoạt động | `127.0.0.1` và `::1` (bộ lọc của OGK) | gỡ cài đặt, hoặc lệnh cứu hộ ở 1.3 |
| Nút chuyển nhanh tài khoản (Switch user) | bị ẩn; dùng Sign out để đổi tài khoản | gỡ cài đặt |
| Dịch vụ `OGKService` | tự chạy khi mở máy | gỡ cài đặt |
| `C:\Program Files\OGK`, `C:\ProgramData\OGK`, và tùy chọn ngôn ngữ của khay trong hồ sơ người dùng | chương trình, dữ liệu | gỡ cài đặt |

**Không bị thay đổi:** địa chỉ IP, gateway, Wi-Fi, proxy, tệp `hosts`, chứng chỉ của Windows, tường lửa và cài đặt trình duyệt (trừ khi bạn tự chạy `doh-apply` ở bài T9). Máy Mac chạy máy ảo, điện thoại và router cũng không bị ảnh hưởng.

Ba điều hay bị hiểu nhầm:

- **DNS là cài đặt chung của cả máy**, nên tài khoản khác cũng thấy `127.0.0.1`. Với tài khoản không phải của trẻ, OGK chỉ chuyển tiếp câu hỏi, không chặn gì.
- **Tên miền không được hỏi qua máy chủ OGK.** OGK hỏi tiếp máy chủ DNS cũ của mạng. Máy chủ OGK có tắt thì web vẫn vào được.
- **Dừng `OGKService` bằng tay thì cả máy mất DNS.** Đây là chủ ý của thiết kế: bộ lọc hỏng thì không lặng lẽ cho qua. Muốn dừng, dùng lệnh cứu hộ ở 1.3.

### 1.3 Lối thoát khi mất mạng hoặc bị khóa

| Tình huống | Làm |
|---|---|
| `kid` bị khóa | điện thoại: **Hôm nay** → **Mở khóa** (mở được 15 phút, cả khi hết giờ hoặc đang giờ nghỉ). Sau đó vào **Hạn mức & Lịch** → tăng số phút, **Mở cả tuần**, **Lưu thay đổi** |
| Mất mạng | cửa sổ quản trị: `C:\ogk-test\o r` (tạo ở mục 2.3). Mạng trở lại như trước khi cài, OGK ngừng lọc |
| Muốn OGK chạy lại | cửa sổ quản trị: `C:\ogk-test\o g` |

**Cửa sổ quản trị** là PowerShell mở bằng **Run as administrator**; tiêu đề cửa sổ phải có chữ `Administrator`. Trong `kid`, Windows sẽ hỏi mật khẩu của tài khoản quản trị. Nếu lệnh báo `access denied`, `requires elevation` hay `Cannot open OGKService service` thì cửa sổ đó chưa có quyền quản trị.

## 2. Chuẩn bị

> **Ở đâu:** máy Windows, đăng nhập tài khoản **quản trị**, cửa sổ quản trị. Làm mục này trước khi vào `kid`, vì ở đây còn dán lệnh được.

### 2.1 Đồng hồ, bản sao lưu và tài khoản trẻ

Nếu dùng máy ảo, hãy chụp snapshot trước. Để máy chủ (máy Mac) không ngủ và không gập nắp trong lúc test: máy ảo bị treo sẽ chạy lệch giờ và mất kết nối.

```powershell
Set-TimeZone -Id "SE Asia Standard Time"; Get-Date
Get-DnsClientServerAddress | Out-File "$HOME\dns-before.txt"
net user kid * /add
```

**Phải thấy:** `Get-Date` đúng cả ngày lẫn giờ. Nếu `kid` đã có thì dòng cuối báo tài khoản tồn tại, cứ bỏ qua. Đăng nhập `kid` một lần rồi Sign out để Windows tạo hồ sơ.

Trên máy **đã cài** OGK, `dns-before.txt` sẽ ghi `127.0.0.1`; khi đó tệp này không dùng để đối chiếu lúc gỡ được.

### 2.2 Tải bộ cài và thư mục kết nối

Thay `MAY-CHU` rồi chạy:

```powershell
$SV = 'https://MAY-CHU'
New-Item -ItemType Directory -Force C:\ogk-test | Out-Null
icacls C:\ogk-test /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" | Out-Null
curl.exe -f -o C:\ogk-test\OGK.zip "$SV/download/OGK.zip"
$want = ((curl.exe -s "$SV/download/OGK.zip.sha256") -split '\s+')[0]
(Get-FileHash C:\ogk-test\OGK.zip).Hash -eq $want
```

**Phải thấy:** `True`. Nếu là `False` thì tải lại. Sau đó giải nén:

```powershell
Expand-Archive C:\ogk-test\OGK.zip C:\ogk-test -Force
Get-Content C:\ogk-test\connection\config.toml
```

**Phải thấy:** ba dòng `server_url`, `ca_file`, `spki_pins`, và `server_url` đúng là máy chủ của bạn. Thư mục này không chứa bí mật: chỉ có địa chỉ, chứng chỉ CA và *pin* (mã băm khóa công khai của máy chủ).

`True` chỉ cho biết tệp tải về nguyên vẹn, **không** cho biết bộ cài được build từ commit nào. Người build phải ghi lại commit (mục 2.4).

### 2.3 Tạo lệnh ngắn `o`

Trong `kid` thường không dán lệnh được, nên tạo sẵn một lệnh chỉ cần gõ một chữ cái:

```powershell
@'
@echo off
set "A=C:\Program Files\OGK\ogk-service\ogk-service.exe"
if "%1"=="s" "%A%" status
if "%1"=="l" powershell -NoProfile -Command "Get-Content C:\ProgramData\OGK\logs\agent.log -Tail 40"
if "%1"=="d" powershell -NoProfile -Command "Select-String -Path C:\ProgramData\OGK\logs\agent.log -Pattern 'dns_|module_|sync_|policy_|channel_' | Select-Object -Last 25 -ExpandProperty Line"
if "%1"=="g" net start OGKService
if not "%1"=="r" exit /b
net stop OGKService
sc query OGKService | find "STOPPED" >nul
if errorlevel 1 (
  echo OGK is still running. Open this window as administrator and try again.
  exit /b 1
)
"%A%" dns-restore
if errorlevel 1 (
  echo DNS was NOT restored. See WINDOWS_DEMO.md section 6.
  exit /b 1
)
ipconfig /flushdns
nslookup wikipedia.org.
'@ | Set-Content -Encoding ascii C:\ogk-test\o.cmd
```

| Gõ trong cửa sổ quản trị | Để |
|---|---|
| `C:\ogk-test\o s` | xem trạng thái (đã dùng, còn lại, phiên bản luật, cờ báo) |
| `C:\ogk-test\o l` | xem 40 dòng log cuối |
| `C:\ogk-test\o d` | chỉ xem các dòng về DNS, module, đồng bộ và luật |
| `C:\ogk-test\o r` | cứu hộ: dừng OGK, trả DNS về như cũ, rồi thử `wikipedia.org` (phải thấy địa chỉ IP) |
| `C:\ogk-test\o g` | chạy lại OGK |

### 2.4 Tự build bộ cài (chỉ khi cần bản mới hơn)

Bỏ qua mục này nếu bộ cài trên máy chủ đã đúng commit. Build được trên Windows, không build được trên Mac hay Linux. Cần Git, uv và Inno Setup 6.4 trở lên:

```powershell
winget install --id Git.Git; winget install --id astral-sh.uv; winget install --id JRSoftware.InnoSetup
```

Mở cửa sổ quản trị **mới**. Lần đầu:

```powershell
git clone https://github.com/kietttrinh/cs10008-project.git C:\ogk
icacls C:\ogk /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" | Out-Null
```

Mỗi lần build (thay `main` bằng nhánh cần test nếu nhánh đó chưa merge):

```powershell
Set-Location C:\ogk; git fetch; git switch main; git pull; git log -1 --oneline
uv sync --locked --all-packages --extra build --extra tray
uv run --no-sync python apps\agent\installer\build.py
Copy-Item dist\OGK-Setup.exe C:\ogk-test\ -Force
```

**Phải thấy:** đúng commit cần test (ghi vào mục 10) và tệp `dist\OGK-Setup.exe`. Nếu thiếu `ogk-tray.exe` trong log build thì dừng lại sửa: không có biểu tượng khay, OGK không áp dụng luật nào.

Nếu đưa bản mới lên máy chủ, hãy tạo lại cả `OGK.zip` lẫn `OGK.zip.sha256`.

## 3. Cài đặt và ghép nối

### 3.1 Tạo hồ sơ trẻ và lấy mã

> **Ở đâu:** điện thoại hoặc máy tính bất kỳ, `https://MAY-CHU`.

1. **Đăng nhập**, hoặc bấm **Chưa có tài khoản? Tạo tài khoản** và mở link nhận qua email.
2. Trang **Hồ sơ trẻ** → **Thêm con**: tên `An`, chọn năm sinh.
3. Ở thẻ của An: **Thêm máy** → đánh dấu ô xác nhận con đã đồng ý → **Đồng ý và tạo mã**. Khi thêm con từ 7 tuổi, trang cũng hỏi ô này.

**Phải thấy:** mã 8 ký tự và đồng hồ đếm ngược 10 phút. Mã chỉ dùng một lần.

### 3.2 Chạy bộ cài

> **Ở đâu:** máy Windows, đăng nhập tài khoản **quản trị**. Chạy `C:\ogk-test\OGK-Setup.exe`.

Windows SmartScreen cảnh báo vì bộ cài chưa có chữ ký thương mại: chọn **More info** → **Run anyway**.

| Trang | Máy **chưa** có OGK | Máy **đã** có OGK |
|---|---|---|
| Ngôn ngữ | Tiếng Việt | Tiếng Việt |
| Thỏa thuận | đọc, chọn đồng ý | đọc, chọn đồng ý |
| OGK đã được cài đặt | không hiện | **Ghép nối lại máy này** nếu đổi máy chủ; **Cập nhật OGK** nếu chỉ thay bản mới |
| Tài khoản của con | `kid` | `kid` |
| Thư mục kết nối | gõ `C:\ogk-test\connection` | như bên trái; không hỏi khi cập nhật |
| Mã ghép nối | nhập sai một lần (`AAAA-AAAA`), rồi nhập mã thật | như bên trái; không hỏi khi cập nhật |

**Phải thấy:**

- Sau khi chọn thư mục, trang đó hiện đúng địa chỉ `https://MAY-CHU`.
- Mã sai: `"Mã không đúng. Hãy kiểm tra lại."` và ô nhập lại.
- Mã đúng: trang kết thúc. Trên web, An có một máy. Trạng thái có thể là **Ngoại tuyến** lúc đầu; tải lại trang sau 1 phút phải thấy **Đang hoạt động**.

**Nếu sai:**

| Thông báo | Nghĩa là |
|---|---|
| `"Chứng chỉ của máy chủ không khớp. Chưa gửi thông tin nào."` | pin trong thư mục kết nối không còn khớp khóa của máy chủ. Lấy thư mục mới từ người quản lý máy chủ |
| `"Không kết nối được tới máy chủ."` | mở thử `https://MAY-CHU/healthz` bằng Edge. Nếu Edge cũng không vào được, xem mục 8 |
| `"Mã đã hết hạn…"`, `"Mã đã được dùng…"`, `"Không rõ kết quả ghép nối…"` | tạo mã mới trên web |
| `"Thư mục … đã có sẵn và không an toàn…"` | thư mục được nêu tên là của lần thử trước. Chỉ khi `Get-Service OGKService` báo không có **và** DNS của máy không còn là `127.0.0.1`: đổi tên đúng thư mục đó, ví dụ `Rename-Item C:\ProgramData\OGK OGK.old`, rồi chạy lại |

**Nếu máy này từng chạy máy chủ demo cục bộ**, hãy tắt nó để khỏi nhầm: `Stop-ScheduledTask "OGK demo server"; Disable-ScheduledTask "OGK demo server"`.

### 3.3 Kiểm tra ngay sau khi cài

> **Ở đâu:** Sign out, đăng nhập **`kid`**, chờ biểu tượng OGK hiện ở khay, rồi mở cửa sổ quản trị trong phiên đó.

| Gõ | Phải thấy |
|---|---|
| `C:\ogk-test\o s` | `gate_open : yes`, `policy_version` từ 1 trở lên trong vòng 1 phút, `last_policy_error : none`, `flags : none` |
| `nslookup wikipedia.org.` | server là `127.0.0.1` hoặc `::1`, và có địa chỉ IP |
| `icacls C:\ProgramData\OGK` | chỉ có `SYSTEM` và `Administrators` |

**Gõ `nslookup` phải có dấu chấm ở cuối tên.** Thiếu dấu chấm, Windows có thể tự ghép thêm đuôi của mạng (ví dụ `wikipedia.org.localdomain`) và bạn sẽ xem nhầm câu trả lời của tên khác. Cũng đừng dùng `example.com` để thử: có nhà mạng trả lời riêng tên này bằng địa chỉ của router.

**Luôn ngồi ở `kid` khi test.** OGK áp luật cho người đang ngồi trước màn hình. Ở tài khoản quản trị, `policy_version` là 0 và không gì bị chặn: đó là đúng thiết kế.

### 3.4 Chọn màn hình khóa (T-119)

Mặc định OGK dùng màn hình khóa riêng (`lock_mode = "overlay"`): có lý do khóa, người đặt luật, nút xin thêm giờ và các số khẩn cấp. Phiên Windows của `kid` vẫn đăng nhập, nên khi được mở khóa, màn hình này tự đóng và không hỏi mật khẩu Windows.

**Máy đã ghép nối từ bản cũ vẫn giữ `"windows"`**, kể cả sau khi cập nhật hoặc ghép nối lại. Kiểm tra trong cửa sổ quản trị:

```powershell
Select-String 'lock_mode' C:\ProgramData\OGK\config.toml
```

**Phải thấy:** `lock_mode = "overlay"`. Nếu là `"windows"`, chạy đoạn sau (dán lệnh được ở tài khoản quản trị):

```powershell
$line = 'lock_mode = "overlay"'
& {
  $ErrorActionPreference = 'Stop'          # stop at the first error, so a failed read never empties the file
  $file = 'C:\ProgramData\OGK\config.toml'
  $text = [IO.File]::ReadAllText($file)
  $rule = '(?m)^[ \t]*"?lock_mode"?[ \t]*=[^\r\n]*'
  if ($text -match $rule) { $text = $text -replace $rule, $line } else { $text = "$line`r`n$text" }
  [IO.File]::WriteAllText($file, $text)    # UTF-8 without BOM, which the service requires
  Select-String '^\s*"?lock_mode"?\s*=' $file  # must print exactly one line, with the new value
  Restart-Service OGKService
}
```

**Dự phòng:** nếu màn hình khóa của OGK gặp trục trặc trên một máy, đổi dòng đầu thành `$line = 'lock_mode = "windows"'` rồi chạy lại. Khi đó OGK dùng màn hình khóa của Windows: không có các thông tin trên, và sau khi mở khóa `kid` phải đăng nhập lại. Cả hai cách đều cần biểu tượng khay đang chạy.

## 4. Các bài test

> **Ở đâu:** `kid` ngồi máy Windows. **[Web]** là trang phụ huynh trên điện thoại. **[Kid]** là màn hình của trẻ. **[QT]** là cửa sổ quản trị mở trong phiên `kid`.

### Vào trang nào trên web?

Mở `https://MAY-CHU`, đăng nhập. Bốn mục nằm trên **thanh trên cùng**. Tên con đang xem nằm ngay dưới thanh đó: nếu có nhiều con, chọn đúng con trước. Nút **VI / EN** ở góc phải đổi ngôn ngữ.

| Cần làm | Bấm mục (VI / EN) | Tìm phần (VI / EN) | Bấm nút (VI / EN) |
|---|---|---|---|
| Đổi số phút mỗi ngày | **Hạn mức & Lịch** / Quota & Schedule | **Hạn mức thời gian mỗi ngày** / Daily time limit | **Lưu thay đổi** / Save changes, ở **cuối trang** |
| Đổi giờ được dùng | **Hạn mức & Lịch** / Quota & Schedule | **Lịch khung giờ dùng máy** / Allowed hours grid | chạm ô, rồi **Lưu thay đổi** / Save changes |
| Khóa, mở khóa, cộng 15 phút | **Hôm nay** / Today | dòng tên máy trong **Thiết bị của con** / Child's devices | **Khóa ngay** / Lock now, **Mở khóa** / Unlock, **Cộng 15 phút** / Add 15 minutes |
| Duyệt yêu cầu của con | **Hôm nay** / Today | **Yêu cầu từ con** / Requests from child | **Duyệt** / Approve, **Từ chối** / Decline |
| Chặn trang web | **Luật** / Rules | **Danh sách trang web** / Website rules | **Thêm luật** / Add rule |
| Chặn ứng dụng | **Luật** / Rules | **Danh sách ứng dụng** / App rules | **Thêm luật** / Add rule |
| Thêm máy, lấy mã | **Hồ sơ trẻ** / Child profiles | tên của con | **Thêm máy** / Add a device |

**Trước khi bắt đầu:** vào **Hạn mức & Lịch**, đặt cả hai ô phút thành `300`, bấm **Mở cả tuần** (Open all week), kéo xuống cuối trang bấm **Lưu thay đổi**.

**Số phút còn lại = hạn mức + phút được cộng hôm nay − phút đã dùng.** Mỗi lần **Cộng 15 phút** hoặc **Mở khóa** là thêm 15 phút, và phút cộng giữ tới hết ngày. Vì vậy đặt hạn mức `4` không có nghĩa là còn 4 phút. Qua 0 giờ, cả phút đã dùng và phút được cộng đều về 0.

**Sau mỗi lần đổi luật, chờ luật tới máy rồi mới thử.** Trang **Luật** ghi `Chính sách phiên bản v…`; [QT] `C:\ogk-test\o s` phải hiện đúng số đó ở `policy_version`. Thường mất vài giây, tối đa 1 phút. Máy chủ gộp các thay đổi cách nhau dưới 15 giây thành một lần báo. `o s` đọc số liệu được ghi 5 giây một lần, nên chờ 5 giây rồi hãy xem.

### T1. Hạn mức, cảnh báo và 60 giây lưu bài (F1.1, F1.4)

**Làm:**

1. [Kid] Bấm biểu tượng OGK, đọc số phút **còn lại**. (Hoặc [QT] `C:\ogk-test\o s`, lấy `remaining_sec` chia 60.)
2. [Web] **Hạn mức & Lịch** → **Hạn mức thời gian mỗi ngày**. Đọc số đang đặt ở ô của hôm nay: **Ngày thường** cho Thứ 2 – Thứ 6, **Cuối tuần** cho Thứ 7 – Chủ nhật.
3. Tính: số mới = số đang đặt − số phút còn lại + `3`. Ví dụ đang đặt 300, còn 290 phút thì số mới là `13`.
4. Điền số mới vào ô đó, kéo xuống cuối trang, bấm **Lưu thay đổi**. Phải thấy `"Đã lưu hạn mức và lịch dùng máy."`
5. [Kid] Chờ tối đa 1 phút: OGK phải báo còn khoảng 3 phút. Tiếp tục di chuyển chuột, vì OGK chỉ đếm khi có người dùng máy.

Nếu số mới ra **âm**, hôm nay trẻ đã được cộng quá nhiều phút. Hãy dùng máy tới khi hết số phút đó, hoặc làm bài này vào ngày khác.

**Phải thấy:** cảnh báo `"Còn … phút nữa là hết giờ hôm nay."`; khi hết giờ hiện thẻ `"Lưu bài nhé!"` đếm ngược 60 giây; rồi màn hình khóa của OGK che kín màn hình, sai số trong khoảng 5 giây. Trên đó có lý do, người đặt luật, nút **Xin thêm giờ** và các số `111`, `113`, `114`, `115`.

**Mở lại:** [Web] đặt hạn mức về `300`, lưu. Màn hình khóa tự đóng khi luật mới tới máy.

**Nếu sai:** hiện màn hình khóa của Windows là máy còn ở chế độ `"windows"` (mục 3.4).

Trong lúc bị khóa, cửa sổ [QT] cũng bị che. Hãy mở khóa từ điện thoại rồi mới xem `o s`.

### T2. Lệnh khẩn cấp dưới 5 giây (F4.2)

**Làm:** [Web] **Hôm nay** → **Cộng 15 phút**; sau đó **Khóa ngay**; đợi 10 giây rồi **Mở khóa**. Bấm giờ từ lúc xác nhận tới lúc máy khóa.

**Phải thấy:** web báo `"Máy của con đã nhận lệnh."`; máy khóa trong 5 giây; sau **Mở khóa**, màn hình khóa tự đóng, không hỏi mật khẩu Windows, và các cửa sổ còn nguyên. **Mở khóa** cũng cộng thêm 15 phút cho hôm nay, đó là đúng thiết kế.

**Nếu sai:** `"Máy chưa kết nối…"` là máy đang ngoại tuyến (mục 8). `"Máy của con đã từ chối lệnh."` thường là biểu tượng khay không chạy, hoặc đã cộng hết mức tối đa trong ngày.

### T3. Khóa theo lịch (F1.2)

**Làm:**

1. [Web] **Hạn mức & Lịch**, kéo xuống bảng **Lịch khung giờ dùng máy**.
2. Tìm **hàng** của hôm nay và **cột** của giờ hiện tại. Mỗi giờ có hai ô: ô trái là phút 00–29, ô phải là phút 30–59. Ví dụ 20:40 là ô phải của cột `20`.
3. Chạm ô đó và ô kế tiếp để cả hai chuyển sang màu **Giờ nghỉ** (Blocked).
4. Kéo xuống cuối trang, bấm **Lưu thay đổi**.

**Phải thấy:** màn hình khóa của OGK hiện trong 5 giây kể từ khi nhận luật mới, không có 60 giây lưu bài, và ở nguyên đó cho tới khi mở lại.

**Mở lại:** [Web] **Mở cả tuần** → **Lưu thay đổi**.

**Nếu sai:** ghi lại giờ, [QT] `C:\ogk-test\o s` xem `policy_version` có tăng không, rồi `C:\ogk-test\o l`. Phiên bản không tăng là luật chưa tới máy; đã tăng mà không khóa là lỗi cần báo kèm log.

### T4. Trẻ xin thêm giờ (NT3)

**Làm:** [Kid] biểu tượng OGK → **Xin thêm giờ**, chọn 30 phút và lý do, gửi. [Web] **Hôm nay** → **Yêu cầu từ con** → **Duyệt**. Làm lại lần nữa và bấm **Từ chối**.

**Phải thấy:** trẻ thấy đang chờ duyệt, rồi `"Bố mẹ đã đồng ý cộng thêm 30 phút!"`; lần sau thấy lời từ chối. Yêu cầu quá 30 phút không trả lời thì tự hết hạn.

Trẻ cũng xin được ngay trên màn hình khóa. Nếu máy khóa vì hết hạn mức, màn hình khóa tự đóng khi bố mẹ duyệt.

### T5. Chặn trang web và trang con (F2.3)

**Làm:** [Web] **Luật** → **Danh sách trang web**: thêm `test-a.example`, nhóm **Trò chơi**, **Chặn**. [Kid] mở PowerShell thường:

```powershell
nslookup test-a.example.
nslookup sub.test-a.example.
nslookup wikipedia.org.
```

**Phải thấy:** hai tên đầu trả về `0.0.0.0` (và `::`); `wikipedia.org` có địa chỉ thật. [Web] bấm **Xóa** luật đó: sau tối đa khoảng 1 phút, `test-a.example` báo `Non-existent domain` vì tên này vốn không tồn tại.

### T6. Tìm kiếm an toàn (F2.5)

**Làm:**

1. [Web] **Luật** → **Cấu hình nhanh & SafeSearch**: mức lọc là **Nghiêm ngặt**.
2. [Kid] `nslookup www.google.com.` (phải có `www.`).
3. [Kid] Đóng hẳn trình duyệt, mở lại, vào `https://www.google.com/safesearch`.

**Phải thấy:** ở bước 2 có tên `forcesafesearch.google.com`; ở bước 3 SafeSearch đang bật và không tắt được.

**Không phải lỗi:** `nslookup google.com.` vẫn ra địa chỉ thường. Tên đó chỉ chuyển hướng sang `www.google.com`, nơi trang tìm kiếm thật sự chạy. Trang kết quả cũng không nhất thiết có chữ SafeSearch, nên hãy xem ở trang của bước 3.

### T7. Chặn ứng dụng (F2.1, F2.2, NT4)

**Làm:**

1. [Web] **Luật** → **Danh sách ứng dụng**: nhập `msedge.exe`, nhóm **Trò chơi**, **Chặn**, bấm **Thêm luật**. Chờ `policy_version` tăng.
2. [Kid] Mở Microsoft Edge.

**Phải thấy:** Edge bị đóng ngay sau khi mở; cửa sổ của OGK cho biết ứng dụng nào, vì sao và **ai** đặt luật.

**Mở lại:** [Web] bấm **Xóa** ở luật đó.

**Thử với một chương trình khác:** thêm luật `game.exe`, rồi [Kid] mở PowerShell **thường** (tiêu đề không có chữ `Administrator`):

```powershell
Set-Location $HOME
copy C:\Windows\System32\PING.EXE game.exe
.\game.exe -n 60 127.0.0.1
```

Lệnh phải bị dừng trong khoảng 1 giây thay vì chạy 60 giây.

**Đừng làm trong cửa sổ quản trị.** Cửa sổ đó mở sẵn ở `C:\WINDOWS\system32`, nên bản sao nằm trong thư mục Windows và thuộc về quản trị viên. OGK cố ý không đóng tệp như vậy, kể cả khi có luật. Nếu lỡ làm, xóa bằng `Remove-Item C:\Windows\System32\game.exe`.

Luật thêm trên web khớp theo **tên tệp**, nên đổi tên tệp sẽ né được. Luật theo mã băm (vẫn chặn khi đổi tên) thêm bằng dòng lệnh, xem phụ lục A.

### T8. Mất mạng rồi có lại (F4.6)

**Làm:**

1. [Web] thêm lại luật chặn `test-a.example`, chờ luật tới máy. Ghi số phút ở **Đã dùng hôm nay**. [QT] `C:\ogk-test\o s`, ghi `used_sec`.
2. Ngắt mạng máy Windows: rút dây, tắt Wi-Fi, hoặc bỏ **Connect Network Adapter** trong VMware. Dùng máy 5 phút.
3. Trong lúc mất mạng: `nslookup test-a.example. 127.0.0.1`.
4. Nối mạng lại. Gõ `nslookup wikipedia.org. 127.0.0.1` vài giây một lần, bấm giờ tới khi có địa chỉ.
5. Sau 1 phút, [Web] đổi hạn mức thành `299` để máy chốt số ngay, rồi [QT] `C:\ogk-test\o s`, ghi `used_sec`. Khóa màn hình `kid` để số ngừng tăng. Chờ khoảng 7 phút, tải lại **Hôm nay**.

**Phải thấy:** lúc mất mạng, tên bị chặn vẫn trả về `0.0.0.0` và `used_sec` vẫn tăng. Nối lại **cùng một mạng** thì `wikipedia.org` có địa chỉ trong khoảng 10 giây kể từ khi Windows có IP. Trên web, thời gian ngoại tuyến được cộng **đúng một lần**: số trên web xấp xỉ `used_sec` vừa ghi, lệch không quá 1 phút.

Nếu chuyển sang **mạng khác**, OGK phải đọc lại toàn bộ card mạng, trên máy chậm có thể mất hơn nửa phút. Hãy ghi riêng trường hợp này.

**Nếu sai:** nếu có mạng mà tên miền không phân giải được, chụp kết quả `C:\ogk-test\o d` **trước khi** chạy cứu hộ.

**Web chậm hơn khay là đúng thiết kế.** Khay đọc số ngay trên máy. Web chỉ nhận phần đã chốt: máy chốt thời gian ứng dụng 5 phút một lần, gửi trong vòng 1 phút, rồi máy chủ tổng hợp 5 phút một lần. Vì vậy web chậm hơn tối đa khoảng 11 phút (lâu hơn khi mất mạng). Danh sách **trang web** chỉ gửi mỗi giờ một lần. Muốn thấy sớm thì đổi một luật: máy chốt ngay cả hai. Hạn mức và khóa máy luôn tính theo số trên máy, không theo số trên web.

### T9. Trình duyệt dùng DNS mã hóa (F2.6)

**Làm:** [QT] `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-apply`. [Kid] đóng hẳn rồi mở lại Firefox, vào Settings, tìm `DNS over HTTPS`.

Trên máy ảo chậm, lệnh có thể mất vài phút. Chờ tới khi in ra `rules=… policies=13`, **đừng bấm Ctrl+C** và đừng chạy lệnh kiểm tra trong lúc chờ. Nếu báo `doh_apply_failed`, chụp cả phần `reason=…` rồi chạy lại.

**Phải thấy:** DNS over HTTPS đang tắt và không bật lại được. `nslookup dns.google.` trả về `0.0.0.0`. Nếu có mã nguồn ở `C:\ogk`, chạy thêm ở [QT] và phải thấy mọi dòng `PASS`:

```powershell
powershell -ExecutionPolicy Bypass -File C:\ogk\apps\agent\devkit\doh_check.ps1
```

**Hoàn tác ngay sau khi thử:** [QT]

```powershell
& "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-restore
```

Phải in ra `restored=` kèm số luật đã xóa. Sau đó đóng hẳn rồi mở lại trình duyệt. Lệnh này không gỡ OGK và không đổi DNS của máy. Các luật tường lửa này có tác dụng cả khi không có biểu tượng khay, nên không được để lại.

### T10. Không có biểu tượng khay thì không kiểm soát (NT1)

**Làm:** [Kid] Task Manager → `ogk-tray.exe` → **End task**, bấm giờ.

**Phải thấy:** biểu tượng biến mất rồi tự hiện lại trong khoảng 10 giây; sau đó `C:\ogk-test\o s` có `gate_open : yes`. Muốn thấy `gate_open : no`, gõ `o s` vài lần trong lúc biểu tượng vắng mặt; số liệu ghi 5 giây một lần nên có thể lỡ nhịp.

### T11. Minh bạch với trẻ và hai ngôn ngữ (NT2, NT5, F6)

**Làm:** [Kid] mở lần lượt **Hôm nay con đã dùng gì**, **Luật của bố mẹ**, **Bố mẹ đã thay đổi gì**; đổi ngôn ngữ sang English rồi đổi lại. [Web] mở **Hôm nay** và **Theo tuần**.

**Phải thấy:** trẻ thấy các luật vừa đặt, kèm thời gian và người đặt; các lần khóa, mở khóa và cộng phút cũng có mặt. Trên web chỉ có tên ứng dụng và tên miền: không có URL đầy đủ, tiêu đề cửa sổ hay nội dung.

### T12. Chỉnh lùi đồng hồ (F1.5)

**Điều kiện:** chứng chỉ của máy chủ đã được cấp hơn 4 giờ. Nếu mới hơn, lùi đồng hồ sẽ làm chứng chỉ "chưa có hiệu lực". Trên máy ảo VMware, máy thật có thể tự sửa lại giờ sau chưa đầy một phút; tắt việc đó trong lúc thử (dòng đầu).

**Làm:** [QT] chạy từng dòng:

```powershell
& "C:\Program Files\VMware\VMware Tools\VMwareToolboxCmd.exe" timesync disable
C:\ogk-test\o s
Set-Date (Get-Date).AddHours(-3)
Start-Sleep 15
C:\ogk-test\o s
Get-Date
```

**Trả giờ lại:** nhìn kết quả `Get-Date` trước. Nếu giờ vẫn chậm 3 tiếng thì chạy hai dòng dưới; nếu giờ đã tự đúng thì bỏ dòng đầu, vì cộng thêm sẽ làm đồng hồ nhanh 3 tiếng.

```powershell
Set-Date (Get-Date).AddHours(3)
& "C:\Program Files\VMware\VMware Tools\VMwareToolboxCmd.exe" timesync enable
```

**Phải thấy:** `remaining_sec` không tăng; `flags` có `clock_tamper` ở lần xem thứ hai. Chỉnh giờ đúng lại thì cờ tự hết sau lần đồng bộ thành công.

### T13. Khởi động lại máy

**Làm:** Restart, đăng nhập `kid`, mở ngay một trang web.

**Phải thấy:** web vào được trong vài giây sau khi có mạng; `C:\ogk-test\o d` có `dns_quick_upstreams` hoặc `dns_upstreams` với `count` lớn hơn 0 của lần khởi động này; thời gian đã dùng tiếp tục từ số cũ.

### T14. Hai trẻ trên một máy (F4.1)

**Làm:** [QT] `net user minh * /add`; đăng nhập `minh` một lần rồi Sign out. [Web] **Hồ sơ trẻ** → **Thêm con** (`Minh`) → **Thêm máy** → tạo mã. Ở tài khoản quản trị, chạy lại bộ cài → **Thêm một trẻ vào máy này** → `minh` → nhập mã. [Web] đặt cho Minh hạn mức `250` và chặn `test-m.example`; An giữ `300` và chặn `test-a.example`.

**Phải thấy,** sau tối đa 1 phút:

| Kiểm tra | ngồi ở `kid` | ngồi ở `minh` | ngồi ở tài khoản quản trị |
|---|---|---|---|
| `quota_sec` trong `o s` | 18000, cộng 60 cho mỗi phút An được cộng hôm nay | 15000 | một số rất lớn |
| `nslookup test-a.example.` | `0.0.0.0` | không bị chặn | không bị chặn |
| `nslookup test-m.example.` | không bị chặn | `0.0.0.0` | không bị chặn |

Ngồi ở `kid` mà bấm **Khóa ngay** cho Minh thì máy của An **không** bị khóa. Cuối bài, [Web] **Hồ sơ trẻ** → Minh → **Gỡ máy**: An không bị ảnh hưởng.

### T15. Xóa dữ liệu của trẻ (NT2). Làm sau cùng

**Làm:** [Web] **Hồ sơ trẻ** → An → **Xóa toàn bộ dữ liệu của con**. Không khôi phục được.

**Phải thấy:** lịch sử cũ trong báo cáo của An biến mất (hoạt động mới vẫn được ghi tiếp). `used_sec` trong ngày trên máy không quay về 0; nếu không, xóa dữ liệu sẽ thành cách xin lại hạn mức mới.

**Vẫn còn, đúng thiết kế:** hồ sơ, luật, máy đã ghép và mục **Bố mẹ đã thay đổi gì** trên khay. Mục đó ghi việc bố mẹ đổi luật (NT5), không phải hoạt động của trẻ. Nó chỉ bị xóa khi gỡ trẻ khỏi máy, xóa hồ sơ trẻ hoặc gỡ OGK.

## 5. Thứ tự demo gợi ý

| Phần | Bài | Điểm cần nói |
|---|---|---|
| D1. Thời gian | T1, T4, T12 | cảnh báo, 60 giây lưu bài, duyệt từ điện thoại, lùi đồng hồ vô ích |
| D2. Ứng dụng | T7 | lý do chặn và người đặt luật |
| D3. Web | T5, T6, T9 | chặn cả tên miền con, SafeSearch, DoH |
| D4. Minh bạch | T10, T11, T15 | không biểu tượng thì không kiểm soát |
| D5. Mạng | T2, T8, mục 6 | WebSocket, ngoại tuyến, không đếm trùng |

Chạy thử trọn vẹn một lần trước buổi bảo vệ và quay video dự phòng.

## 6. Xem gói tin bằng Wireshark

> **Ở đâu:** phiên `kid`, mở Wireshark bằng **Run as administrator**. Cài theo [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) §0.

Có hai chỗ bắt gói khác nhau: DNS đi trong máy (`Adapter for loopback traffic capture`), còn lưu lượng tới máy chủ đi qua **card mạng thật**. Lấy IP máy chủ bằng `nslookup MAY-CHU`, thay vào `IP` bên dưới; nếu là địa chỉ IPv6 thì dùng `ipv6.addr`.

| Cần chỉ ra | Bắt ở | Bộ lọc hiển thị | Điểm cần nói |
|---|---|---|---|
| Phản hồi DNS bị chặn | loopback | `dns.qry.name contains "test-a"` | trả lời `0.0.0.0`, `Time to live: 60` |
| Bắt tay TLS | card mạng thật | `ip.addr == IP && tls.handshake` | ClientHello lộ tên miền máy chủ (SNI); với TLS 1.3, chứng chỉ đã được mã hóa |
| Không đọc lén được | card mạng thật | `ip.addr == IP && tls.app_data` | **Follow TCP stream** chỉ thấy dữ liệu đã mã hóa |
| Đẩy lệnh khẩn cấp | card mạng thật | như trên, trong lúc bấm **Khóa ngay** | trong kết nối đã mở sẵn, dữ liệu đi từ cổng 443 về máy đúng lúc bấm nút mà máy không hỏi trước: đó là WebSocket |
| Heartbeat | card mạng thật | như trên, chờ 3 phút | mỗi 50 đến 60 giây có một trao đổi ngắn (dày hơn khi WebSocket bị ngắt) |
| ARP, định tuyến | card mạng thật | bài L8 | địa chỉ MAC đích là của gateway, không phải của máy chủ |

Dịch vụ OGK mở kết nối từ lúc khởi động. Muốn thấy bước bắt tay, hãy bắt gói trước rồi chạy `C:\ogk-test\o r` và `C:\ogk-test\o g`.

**Đóng gói của một phản hồi DNS bị chặn** cho `blocked-1.example`, kiểu A, không có EDNS0, trên IPv4 (tên khác thì số byte thay đổi theo độ dài tên):

| Tầng / phần | Số byte | Nội dung chi tiết |
|---|---|---|
| DNS header | 12 | mã định danh id, cờ `0x8180`, số lượng bản ghi 1/1/0/0 |
| DNS question | 23 | tên miền 19 byte, kiểu (type) 2 byte, lớp (class) 2 byte |
| DNS answer | 16 | con trỏ nén tên `c00c` 2 byte, type 2, class 2, TTL 4, độ dài 2, địa chỉ IPv4 4 byte |
| UDP header | 8 | từ cổng nguồn 53 về cổng đích của máy khách |
| IPv4 header | 20 | từ `127.0.0.1` tới `127.0.0.1` |
| **Tổng cộng** | **79** | trên Ethernet cộng thêm 14 byte phần đầu khung (frame header); loopback không có khung Ethernet |

**Độ trễ của một lệnh khẩn cấp:** điện thoại gửi lên máy chủ (1 vòng khứ hồi RTT nếu đã có kết nối) + máy chủ ký và lưu (vài mili giây) + đẩy xuống máy trẻ (nửa RTT) + máy trẻ xác minh, thực thi + gửi xác nhận (1 RTT). Với RTT 50 ms, phần đường truyền khoảng 125 ms, còn rất xa ngưỡng 5 giây.

## 7. Câu hỏi vấn đáp

| Câu hỏi | Trả lời ngắn |
|---|---|
| Vì sao lọc ngay trên máy trẻ, không lọc ở máy chủ? | Máy chủ có tắt thì luật vẫn chạy; tên miền trẻ hỏi không phải đi qua máy chủ OGK; và không thêm độ trễ cho mỗi lần tra tên. |
| Vì sao dừng dịch vụ thì mất DNS? | Bộ lọc hỏng mà tự quay về DNS cũ thì chỉ cần làm hỏng bộ lọc là né được luật. Trẻ dùng tài khoản Standard nên không dừng được dịch vụ. |
| Vì sao DNS dùng UDP, còn policy dùng TCP? | Truy vấn DNS chỉ là một câu hỏi và một câu trả lời nhỏ, mất thì hỏi lại. Policy và sự kiện phải đến đủ, đúng thứ tự. |
| Đã có TLS, sao còn ký policy? | TLS bảo vệ dữ liệu trên đường truyền. Chữ ký Ed25519 bảo vệ nội dung, kể cả khi đã nằm trên ổ đĩa. |
| Ghim khóa (pin) thêm được gì so với chỉ kiểm tra CA? | CA có thể bị lừa cấp chứng chỉ giả. Pin chỉ chấp nhận đúng khóa công khai của máy chủ này. Cái giá: khi máy chủ đổi khóa phải phát thư mục kết nối mới. |
| Vì sao không chờ heartbeat để khóa máy? | Heartbeat 60 giây một lần, trung bình trễ 30 giây. WebSocket giữ sẵn kết nối nên máy chủ đẩy ngay, kể cả khi máy trẻ ở sau NAT. |
| Làm sao không đếm trùng khi có mạng lại? | Mỗi sự kiện có mã `eid`. Máy gửi lại nếu chưa chắc; máy chủ bỏ qua `eid` đã có. |
| Máy chủ tắt nhiều ngày thì sao? | Policy đã ký gần nhất vẫn có hiệu lực. Khi ngoại tuyến quá 7 ngày và policy đã hết hạn: vẫn chặn web và ứng dụng, hạn mức chỉ cảnh báo, lịch chỉ giữ khóa ban đêm. |
| *Câu bẫy:* OGK có chặn được một video cụ thể không? | Không. DNS chỉ thấy tên miền, và OGK không giải mã HTTPS. VPN hoặc máy chủ DoH ngoài danh sách cũng có thể đi vòng. |

## 8. Khi có sự cố

**Trước khi chạy cứu hộ, hãy lưu log:** cửa sổ quản trị, `C:\ogk-test\o d`, chụp màn hình. Chạy cứu hộ xong thì khó tìm nguyên nhân. Trong bảng, `o d` là viết tắt của `C:\ogk-test\o d`; khi gõ phải gõ đủ.

| Hiện tượng | Kiểm tra | Cách xử lý |
|---|---|---|
| Không vào được web nào; Edge báo `DNS_PROBE_FINISHED_BAD_CONFIG` | `ping 8.8.8.8`, `nslookup wikipedia.org. 127.0.0.1` | ping được mà nslookup lỗi: lỗi DNS, xem hai dòng dưới. Cả hai đều lỗi: kiểm tra `ipconfig`, card mạng và VMware trước |
| `nslookup` báo `Server failed` | `o d`: có `dns_quick_upstreams` hoặc `dns_upstreams` với `count` lớn hơn 0 không? | chưa có thì chờ 1 phút; vẫn không có thì lưu log rồi `o r` |
| `nslookup` báo hết thời gian chờ hoặc `No response` | `Get-Service OGKService` | dịch vụ đã dừng: `o g`, hoặc `o r` nếu muốn bỏ lọc |
| Web khác vào được, riêng máy trong web báo **Ngoại tuyến** | `o d`: tìm `sync_failed`, `sync_token_uncertain` | `sync_token_uncertain` lặp lại: tạo mã mới, chạy bộ cài, **Ghép nối lại máy này** |
| `flags` có `clock_tamper` | `Get-Date` | chỉnh giờ đúng; cờ tự hết sau lần đồng bộ thành công |
| `o d` có `tls_pin_mismatch` | máy chủ có vừa đổi khóa không? | lấy thư mục kết nối mới, **Ghép nối lại máy này** |
| `certificate is not yet valid` | `Get-Date` | đồng hồ máy đang chậm so với thực tế, hãy chỉnh lại |
| `gate_open : no` | biểu tượng OGK có ở khay không? | Sign out rồi đăng nhập lại `kid` |
| `policy_version : 0`, `remaining_sec` rất lớn | ai đang ngồi máy? | đang ở tài khoản quản trị; chuyển sang `kid` |
| Bộ cài báo `service_start_timeout` | `C:\ogk-test\o l` | chạy lại bộ cài, **Cập nhật OGK**; nếu lặp lại thì gửi log |
| Web báo thao tác quá nhanh | | chờ số giây được ghi rồi thử lại |
| Không cách nào có tác dụng | | "Manual recovery" trong [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §6 |

**Người quản lý máy chủ cần nhớ:** pin gắn với khóa của chứng chỉ. Nếu máy chủ web tự gia hạn chứng chỉ bằng khóa **mới**, mọi máy đã ghép nối sẽ từ chối kết nối. Hãy cấu hình dùng lại khóa cũ khi gia hạn (với Caddy là `reuse_private_keys`).

## 9. Gỡ cài đặt

> **Ở đâu:** tài khoản **quản trị**, khi máy đang có mạng.

1. Settings → Apps → OGK → **Uninstall**.
2. Kiểm tra: `Get-DnsClientServerAddress` không còn `127.0.0.1` hay `::1`; `nslookup wikipedia.org.` có địa chỉ; `sc.exe query OGKService` báo 1060.
3. [Web] **Hồ sơ trẻ** → **Gỡ máy**, hoặc **Xóa hồ sơ trẻ** nếu không dùng nữa. Gỡ OGK trên máy không xóa dữ liệu trên máy chủ.
4. Xóa thư mục tạm: `Remove-Item -Recurse C:\ogk-test`. Chỉ xóa những tài khoản bạn đã tạo cho lần test này, ví dụ `net user minh /delete`.

## 10. Bảng kết quả (điền trong lúc test)

Ngày: ……  Người test: ……  Windows (`winver`): ……  Commit của bộ cài: ……  Máy ảo hay máy thật: ……

| Bài | Yêu cầu | Ngưỡng đạt | Đo được | Đạt? | Ảnh hoặc log |
|---|---|---|---|---|---|
| 3.2 | Ghép nối; từ chối mã sai | hoạt động | | | |
| 3.3 | Luật đầu tiên tới máy | ≤ 60 s | | | |
| T1 | F1.1, F1.4 hạn mức, cảnh báo | hết giờ + 60 s, ± 5 s | | | |
| T2 | F4.2 lệnh khẩn cấp | ≤ 5 s | | | |
| T3 | F1.2 khóa theo lịch | ≤ 5 s | | | |
| T4 | NT3 xin thêm giờ | trẻ thấy trả lời | | | |
| T5 | F2.3 chặn web và trang con | `0.0.0.0` | | | |
| T6 | F2.5 SafeSearch | bật | | | |
| T7 | F2.1, F2.2, NT4 chặn ứng dụng | đóng ≤ 1 s, có lý do | | | |
| T8 | F4.6 ngoại tuyến | luật còn; cộng một lần | | | |
| T8 | DNS sau khi có mạng lại | khoảng 10 s | | | |
| T9 | F2.6 DoH | vẫn bị chặn | | | |
| T10 | NT1 tắt biểu tượng | hiện lại khoảng 10 s | | | |
| T11 | NT2, NT5, F6 minh bạch, hai ngôn ngữ | đủ các trang | | | |
| T12 | F1.5 lùi đồng hồ | không thêm giờ | | | |
| T13 | Khởi động lại | web vào được ngay | | | |
| T14 | F4.1 mỗi trẻ một bộ luật | tách biệt | | | |
| T15 | NT2 xóa dữ liệu | trống | | | |
| 9 | Gỡ cài đặt | DNS như trước | | | |

## Phụ lục A. Những phép đo cần dòng lệnh

Cần mã nguồn ở `C:\ogk` (mục 2.4). Công cụ này đăng nhập như trình duyệt và gọi đúng các đường dẫn của trang web, trên chính máy chủ của bạn. Nó không dùng được khi tài khoản bật xác minh hai bước.

Mã của An nằm trong địa chỉ trang **Hôm nay** của An: `/children/<mã>/today`. Mã của máy là `id` trong phần `devices` mà `web report An` in ra; lần đầu cứ để trống `$pc`.

```powershell
Set-Location C:\ogk
$mail = 'email-dang-nhap'
$an = 'ma-cua-An'
$pc = ''
function web { & .venv\Scripts\python.exe apps\agent\devkit\parent_console.py --url https://MAY-CHU --ca C:\ogk-test\connection\ca.pem --email $mail --name "An=$an" --name "PC=$pc" @args }
web report An
```

**Độ trễ lệnh khẩn cấp:** gõ `web` để mở dấu nhắc, rồi `send PC An add_minutes 1` nhiều lần. Mỗi lần in `done after … s`. Gửi quá nhanh sẽ gặp `HTTP 429`: chờ rồi gửi tiếp.

**Chặn ứng dụng bị đổi tên (F2.1):** thêm luật theo mã băm của `PING.EXE`, rồi cho trẻ chạy bản sao mang tên khác.

```powershell
web app An PING.EXE (Get-FileHash C:\Windows\System32\PING.EXE).Hash games block
```

[Kid], trong PowerShell thường: `copy C:\Windows\System32\PING.EXE hoctap.exe; .\hoctap.exe -n 60 127.0.0.1`. **Phải thấy** nó bị dừng trong khoảng 1 giây. Chỉ cần tệp đổi 1 byte là mã băm khác, nên khi trò chơi cập nhật phải thêm luật mới.

**Tỷ lệ chặn (F2.3, ít nhất 95%):** in danh sách lệnh, dán vào dấu nhắc của `web`, chờ luật tới máy, rồi chạy bộ đo khi `kid` đang ngồi máy.

```powershell
Get-Content data\test_domains.csv | Where-Object { $_ -match ',(simulated|social|games),block' -and $_ -notmatch '^sub\.' } | ForEach-Object { "domain An $(($_ -split ',')[0]) games block" }
.venv\Scripts\python.exe apps\agent\devkit\dns_suite.py --server 127.0.0.1
```

**Phải thấy:** `RESULT: PASS`.

## Phụ lục B. Máy chủ dự phòng ngay trên máy Windows

Chỉ dùng khi buổi demo không có Internet hoặc máy chủ hỏng. Cần mã nguồn ở `C:\ogk`. Cửa sổ quản trị, tài khoản quản trị:

```powershell
Set-Location C:\ogk; New-Item -ItemType Directory C:\ogk-real | Out-Null
icacls C:\ogk-real /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"
uv run --no-sync python apps\agent\devkit\real_server.py prepare --work C:\ogk-real
$run = '/c ""C:\ogk\.venv\Scripts\python.exe" apps\agent\devkit\real_server.py run --work C:\ogk-real >> C:\ogk-real\server.log 2>&1"'
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $run -WorkingDirectory "C:\ogk"
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask "OGK demo server" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $set -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask "OGK demo server"; Start-Sleep 8
curl.exe --ssl-no-revoke --cacert C:\ogk-real\ca\ca.pem https://localhost:8443/healthz
```

**Phải thấy:** `{"status":"ok"}`. Nếu không, xem `Get-Content C:\ogk-real\server.log -Tail 20`.

- **Đồng hồ phải đúng trước khi chạy `prepare`**: chứng chỉ chỉ có hiệu lực từ lúc được tạo.
- **Mã ghép nối:** `uv run --no-sync python apps\agent\devkit\real_server.py code An --work C:\ogk-real`. **Thư mục kết nối:** `C:\ogk-real\connection`. Chạy bộ cài như mục 3.2; máy đã có OGK thì chọn **Ghép nối lại máy này**.
- **Trang web** chỉ mở được trên chính máy đó, trong tài khoản quản trị, tại `https://127.0.0.1:8443` (không dùng `localhost`):

```powershell
Import-Certificate -FilePath C:\ogk-real\ca\ca.pem -CertStoreLocation Cert:\CurrentUser\Root
(Get-Content C:\ogk-real\env.json | ConvertFrom-Json).OGK_DEMO_PASSWORD | Set-Clipboard
Start-Process msedge https://127.0.0.1:8443/login
```

Đăng nhập bằng `demo-parent@ogk.example`, dán mật khẩu. Vì điện thoại không kết nối tới được, trước mỗi bài làm khóa máy hãy hẹn sẵn lệnh mở lại trong cửa sổ quản trị của `kid`:

```powershell
Set-Location C:\ogk
function ogk { & .venv\Scripts\python.exe apps\agent\devkit\real_server.py console --work C:\ogk-real @args }
Start-Sleep 300; ogk quota An 300 300                               # cho bài hạn mức và lịch
ogk send PC An lock; Start-Sleep 20; ogk send PC An unlock          # cho bài khóa khẩn cấp
```

**Dọn sau khi dùng** (ghép nối lại với máy chủ chính, hoặc gỡ OGK, trước khi làm bước này):

```powershell
Stop-ScheduledTask "OGK demo server"; Unregister-ScheduledTask "OGK demo server" -Confirm:$false
Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 'C:\ogk-real\ca\ca.pem'
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $ca.Thumbprint | Remove-Item
Remove-Item -Recurse -Force C:\ogk-real
```
