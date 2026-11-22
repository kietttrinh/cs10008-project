# SPEC — <ID> <Tên tính năng>

> Agent coding **phải** tạo file này (copy mẫu) trước khi viết code cho một story. Người review duyệt spec trước, code sau.

- **ID yêu cầu:** F?.? (từ `docs/01_PDD.md`)
- **Người phụ trách:** SV?
- **Trạng thái:** Draft | Approved | Implemented | Verified

## 1. Mục tiêu
Một đoạn: người dùng nào được gì.

## 2. Tiêu chí nghiệm thu (copy từ PDD + chi tiết hóa)
- [ ] Given … When … Then …
- [ ] …

## 3. Thiết kế
- Module/lớp mới hoặc sửa: …
- Port/Adapter liên quan: …
- Thay đổi giao thức (message, endpoint, trường policy)? Có/Không → nếu có: tăng `schema_version`, cập nhật `docs/02_ARCHITECTURE.md §6`.
- Thay đổi dữ liệu thu thập? Có/Không → nếu có: cập nhật `PRIVACY.md` (bắt buộc).

## 3b. Chuỗi giao diện (VI/EN)
| Khóa | Tiếng Việt | English | Tham số |
|------|-----------|---------|---------|

## 4. Phân tích mạng (nếu có lưu lượng mạng)
| Tầng | Giao thức | Kích thước/tần suất | Ảnh hưởng độ trễ/băng thông |
|------|-----------|--------------------|-----------------------------|

## 5. Bảo mật (CIA)
| Mối đe dọa | C/I/A | Biện pháp | Test |
|-----------|-------|-----------|------|

## 6. Kế hoạch test
- Unit: `test_<id>_...`
- Tích hợp: …
- E2E / thủ công: …

## 7. Kế hoạch triển khai (các bước nhỏ, mỗi bước 1 commit)
1. Viết test thất bại …
2. …

## 8. Rủi ro / câu hỏi mở
