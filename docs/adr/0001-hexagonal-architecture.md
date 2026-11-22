# ADR-0001: Kiến trúc Hexagonal (Ports & Adapters) với lõi `ogk_core` thuần Python

- **Trạng thái:** Accepted · **Ngày:** tuần 1 · **Liên quan:** toàn hệ thống

## Bối cảnh
Agent chạy trên Windows (pywin32, WMI, DPAPI) nhưng CI và 2/3 thành viên dùng Linux/macOS. Cần test logic (đếm giờ, lịch 7×48, lọc DNS, ký policy) nhanh, không cần máy Windows. Cần thay module (DB, UI, cơ chế chặn) mà không sửa nghiệp vụ.

## Các phương án
| Phương án | Ưu | Nhược |
|-----------|----|-------|
| Script nguyên khối (mọi thứ trong `service.py`) | Nhanh lúc đầu | Không test được ngoài Windows; sửa 1 chỗ vỡ chỗ khác |
| MVC đơn giản | Quen thuộc | Không giải quyết phụ thuộc vào Windows API |
| **Hexagonal + package lõi dùng chung** | Test 80% logic trên Linux; thay adapter dễ | Nhiều file/interface hơn |

## Quyết định
Hexagonal. `packages/ogk_core` không import framework/OS. Adapter Windows nằm ở `apps/agent/ogk_agent/platform/windows`, adapter giả ở `platform/fake`. Luật phụ thuộc kiểm tra bằng `import-linter`.

## Hệ quả
- (+) `pytest` chạy trên ubuntu-latest trong < 30 s; agent coding sửa logic an toàn.
- (−) Thêm boilerplate Protocol/Adapter; cần tài liệu §4 kiến trúc.
- Kiểm chứng: CI job `contracts` (import-linter) xanh.
