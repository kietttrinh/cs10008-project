# ADR-0003: Caddy làm reverse proxy kết thúc TLS, Uvicorn chỉ nghe loopback

- **Trạng thái:** Accepted · **Liên quan:** F5 (kênh truyền), 03 §6

## Bối cảnh
Cần TLS 1.2+ (ưu tiên 1.3), HTTP/2, header bảo mật, CA nội bộ cho lab, có thể public ra Internet ở VPS.

## Các phương án
| Phương án | Ưu | Nhược |
|-----------|----|-------|
| Uvicorn `--ssl-keyfile` | Ít thành phần | Không HTTP/2, cấu hình TLS thủ công, không HTTP/3 |
| nginx | Phổ biến | Cấu hình dài, tự quản lý chứng chỉ |
| **Caddy 2** | TLS 1.3 mặc định, `tls internal` tạo CA lab, HTTP/2+3, ACME tự động trên VPS | Thêm 1 tiến trình |

## Quyết định
Caddy trên :443 → `reverse_proxy 127.0.0.1:8000`. Uvicorn chạy `--proxy-headers --forwarded-allow-ips 127.0.0.1`.

## Hệ quả
- (+) Agent ghim SPKI của chứng chỉ lá Caddy (dùng khóa cố định `key_type ed25519`/`p256` và tự quản lý cert trong lab để khóa không đổi).
- (−) Cần hiểu header `X-Forwarded-For` để rate limit đúng IP.
