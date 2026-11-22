# ADR-0004: Chính sách khi mất kết nối lâu — "Degraded-safe" sau 7 ngày

- **Trạng thái:** Accepted · **Liên quan:** F4.7, PDD §7

## Bối cảnh
Đề bài yêu cầu nhóm tự chọn fail-open/fail-closed sau N ngày mất kết nối và bảo vệ khi vấn đáp.

## Các phương án
| Phương án | Ưu | Nhược |
|-----------|----|-------|
| Fail-open | Không bao giờ chặn oan | Rút dây mạng = lách luật |
| Fail-closed | Luật luôn được giữ | Server hỏng → trẻ không học được |
| **Lai: nội dung fail-closed, thời gian fail-soft, lịch đêm giữ** | Cân bằng I (luật nội dung) và A (máy cho việc học) | Phức tạp hơn một chút |

## Quyết định
N = 7 ngày (trường `expires_at`). Sau hạn: lọc web/app giữ nguyên; quota chuyển sang cảnh báo; lịch khóa 22:00–06:00 vẫn khóa; thông báo cho trẻ; cờ `policy_expired` ở heartbeat khi có mạng lại.

## Hệ quả
- Cài đặt bằng Strategy `OfflinePolicyStrategy` → đổi cấu hình được nếu giảng viên yêu cầu khác.
- Kiểm chứng: test giả lập đồng hồ server + 8 ngày offline.
