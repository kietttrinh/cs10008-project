"""The three mails of T-085 in VI and EN (spec T-085 §3b, §3.16).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from ogk_server.application.mail_messages import MailTexts

LINK = "https://ogk.example/reset-password#t=" + "A" * 43
WHEN = datetime(2026, 12, 12, 7, 5, tzinfo=UTC)


@pytest.fixture(scope="module")
def texts() -> MailTexts:
    return MailTexts(timezone="Asia/Ho_Chi_Minh", operator_contact="0900 000 000")


def test_f5_signup_mail_vi(texts: MailTexts) -> None:
    mail = texts.signup("lan@example.test", "vi", "https://ogk.example/complete-signup#t=x", minutes=15)
    assert (mail.to, mail.purpose) == ("lan@example.test", "signup")
    assert mail.subject == "[OGK] Hoàn tất đăng ký tài khoản"
    assert "https://ogk.example/complete-signup#t=x" in mail.body
    assert "15 phút" in mail.body and "Chưa có tài khoản nào được tạo" in mail.body


def test_f5_reset_mail_en(texts: MailTexts) -> None:
    mail = texts.reset("lan@example.test", "en", LINK, minutes=5)
    assert mail.purpose == "reset"
    assert mail.subject == "[OGK] Password reset request"
    assert LINK in mail.body and "valid for 5 minutes" in mail.body
    assert "do not share your password" in mail.body


def test_f5_password_changed_mail_has_time_zone_and_contact_but_no_link(texts: MailTexts) -> None:
    mail = texts.password_changed("lan@example.test", "vi", WHEN)
    assert mail.purpose == "password_changed"
    assert "14:05 12/12/2026 (UTC+07:00)" in mail.body
    assert "0900 000 000" in mail.body
    assert "http" not in mail.body  # no link: it cannot be copied into a lookalike phishing mail


def test_f5_totp_disabled_mail_has_time_and_contact_but_no_link(texts: MailTexts) -> None:
    mail = texts.totp_disabled("lan@example.test", "vi", WHEN)
    assert (mail.purpose, mail.subject) == ("totp_disabled", "[OGK] Xác minh hai bước đã được tắt")
    assert "14:05 12/12/2026 (UTC+07:00)" in mail.body and "0900 000 000" in mail.body
    assert "http" not in mail.body


def test_f5_unknown_locale_falls_back_to_vietnamese(texts: MailTexts) -> None:
    assert texts.reset("lan@example.test", "fr", LINK, minutes=5).subject == "[OGK] Yêu cầu đặt lại mật khẩu"


def test_f5_mail_repr_hides_address_and_link(texts: MailTexts) -> None:
    mail = texts.reset("lan@example.test", "vi", LINK, minutes=5)
    assert "lan@example.test" not in repr(mail) and LINK not in repr(mail)
