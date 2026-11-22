# ADR-0005: Đa ngôn ngữ bằng catalog JSON dùng chung + Babel (CLDR)

- **Trạng thái:** Accepted · **Liên quan:** F6.1–F6.8, docs/08_I18N.md

## Bối cảnh
Ứng dụng tương tác (tray PySide6, dashboard Jinja2/HTMX, thông báo chặn) cần tiếng Việt và tiếng Anh, đổi lúc chạy. Trẻ và phụ huynh có thể dùng ngôn ngữ khác nhau.

## Các phương án
| Phương án | Ưu | Nhược |
|-----------|----|-------|
| gettext `.po/.mo` (Babel + `jinja2.ext.i18n`) cho web, Qt Linguist `.ts/.qm` cho tray | Chuẩn công nghiệp, công cụ dịch tốt | Hai hệ catalog cho một sản phẩm; đổi ngôn ngữ lúc chạy trong Qt cần `QTranslator` + `changeEvent`, trùng lặp công sức |
| **Catalog JSON dùng chung trong `ogk_core` + Babel cho số nhiều/ngày/số** | Một nguồn cho tray, web, service; dễ kiểm tự động (guard); đổi ngôn ngữ = Observer đơn giản | Tự viết `Translator` (~100 dòng); không có công cụ dịch GUI sẵn |
| Gửi câu đã dịch từ server | Client đơn giản | Sai khi người xem khác ngôn ngữ; policy ký chứa văn bản tự do; tốn byte |

## Quyết định
JSON catalog (`vi.json` là nguồn chuẩn) + `Translator` có fallback và Observer + Babel cho CLDR. Trên đường truyền chỉ gửi **mã + tham số** (`reason_code`, `category`, `minutes`); dịch ở đầu hiển thị.

## Hệ quả
- (+) Một chỗ sửa chuỗi; `check_i18n.py` bắt thiếu khóa, lệch placeholder, thiếu dạng số nhiều, chuỗi viết cứng.
- (+) Lựa chọn ngôn ngữ của trẻ là sở thích cục bộ, không đi vào policy đã ký.
- (−) Thêm phụ thuộc `babel` vào `ogk_core` (thuần Python, chấp nhận được).
- Kiểm chứng: 7 test trong `reference/test_i18n.py`; E2E đổi ngôn ngữ trên VM và dashboard 360 px.
