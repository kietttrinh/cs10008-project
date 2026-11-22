# ADR-0002: Ký chính sách và lệnh bằng Ed25519 thay vì HMAC

- **Trạng thái:** Accepted · **Liên quan:** F4.3, 04_SECURITY_CIA §4.2

## Bối cảnh
Đề bài cho phép "HMAC hoặc chữ ký". Policy cache nằm trên máy trẻ; lệnh khẩn đi qua mạng.

## Các phương án
| Phương án | Ưu | Nhược |
|-----------|----|-------|
| HMAC-SHA256 với khóa chung | Đơn giản, nhanh | Khóa bí mật **phải nằm trên máy trẻ** để kiểm → trích được khóa là giả được policy cho mọi máy dùng chung khóa |
| HMAC khóa riêng mỗi thiết bị | Lộ 1 máy chỉ ảnh hưởng máy đó | Vẫn giả được policy cho chính máy đó (đúng máy trẻ muốn lách) |
| **Ed25519** | Máy trẻ chỉ có public key → không thể giả; chữ ký 64 B; ký ~50 µs, kiểm ~120 µs | Cần quản lý khóa riêng ở server, xoay khóa bằng `kid` |

## Quyết định
Ed25519 (`cryptography`), dữ liệu ký là JCS (RFC 8785) của `body`. Agent ghim tối đa 2 public key (`kid` hiện tại + kế tiếp).

## Hệ quả
- (+) Đạt Integrity kể cả khi máy trẻ bị phân tích ngược.
- (−) Lộ khóa riêng server = sự cố nghiêm trọng → lưu file 0600 ngoài repo, có quy trình xoay khóa.
- Kiểm chứng: test sửa 1 byte body → `InvalidSignature`; test version cũ hơn → `rollback`.
