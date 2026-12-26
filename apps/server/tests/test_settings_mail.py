"""Mail and registration settings, and the SMTP password file (spec T-085 §3.4, §3.16, §0 D4).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_server.settings import KeyFileError, Settings, load_smtp_password
from pydantic import ValidationError

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes; Windows uses ACLs")

MAIL_VARS = (
    "OGK_REGISTRATION",
    "OGK_SMTP_HOST",
    "OGK_SMTP_PORT",
    "OGK_SMTP_SECURITY",
    "OGK_SMTP_USERNAME",
    "OGK_SMTP_FROM",
    "OGK_SMTP_PASSWORD_FILE",
    "OGK_OPERATOR_CONTACT",
    "OGK_MAIL_TIMEZONE",
    "OGK_MAIL_QUOTA_SIGNUP_DAY",
    "OGK_MAIL_QUOTA_RESET_DAY",
    "OGK_SIGNUP_PER_IP_HOUR",
)


def _write(path: Path, raw: bytes, mode: int = 0o600) -> Path:
    path.write_bytes(raw)
    path.chmod(mode)
    return path


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A valid environment without mail; returns the folder for extra files."""
    values = {
        "OGK_TOKEN_KEY_FILE": _write(tmp_path / "token.key", Ed25519PrivateKey.generate().private_bytes_raw()),
        "OGK_TOKEN_KID": "tok-2026-11",
        "OGK_POLICY_KEY_FILE": _write(tmp_path / "policy.key", Ed25519PrivateKey.generate().private_bytes_raw()),
        "OGK_POLICY_KID": "srv-2026-11",
        "OGK_LOOKUP_KEY_FILE": _write(tmp_path / "lookup.key", os.urandom(32)),
        "OGK_DATA_KEY_FILE": _write(tmp_path / "data.key", os.urandom(32)),
        "OGK_PUBLIC_ORIGIN": "https://ogk.example",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, str(value))
    for name in MAIL_VARS:
        monkeypatch.delenv(name, raising=False)
    return tmp_path


@pytest.fixture
def smtp(env: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Gmail-like settings of the demo (§3.16)."""
    password = _write(env / "smtp.pass", b"abcd efgh ijkl mnop\n")
    monkeypatch.setenv("OGK_SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("OGK_SMTP_USERNAME", "ogk.demo@example.test")
    monkeypatch.setenv("OGK_SMTP_FROM", "ogk.demo@example.test")
    monkeypatch.setenv("OGK_SMTP_PASSWORD_FILE", str(password))
    monkeypatch.setenv("OGK_OPERATOR_CONTACT", "help@org.example")
    return password


def test_f5_mail_defaults_without_smtp(env: Path) -> None:
    s = Settings()
    assert s.registration == "open"
    assert s.smtp_host is None
    assert (s.smtp_port, s.smtp_security) == (587, "starttls")
    assert s.mail_timezone == "Asia/Ho_Chi_Minh"
    assert (s.mail_quota_signup_day, s.mail_quota_reset_day, s.signup_per_ip_hour) == (50, 100, 10)
    assert s.mail_enabled is False


def test_f5_registration_closed_without_smtp(env: Path) -> None:
    """``open`` without SMTP behaves as ``closed``: the email cannot be proven (§3.4)."""
    assert Settings().registration_open is False


def test_f5_registration_switch(smtp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert Settings().registration_open is True
    monkeypatch.setenv("OGK_REGISTRATION", "closed")
    s = Settings()
    assert s.registration_open is False
    assert s.mail_enabled is True  # password reset still works


def test_f5_registration_refuses_other_values(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OGK_REGISTRATION", "first-user")
    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize("missing", ["OGK_SMTP_FROM", "OGK_OPERATOR_CONTACT"])
def test_f5_reset_settings_validated_required_with_smtp(
    smtp: Path, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    monkeypatch.delenv(missing)
    with pytest.raises(ValidationError):
        Settings()


def test_f5_reset_settings_validated_username_needs_password(smtp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OGK_SMTP_PASSWORD_FILE")
    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
def test_f5_reset_settings_validated_plain_smtp_only_to_a_loopback_ip(
    env: Path, monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    monkeypatch.setenv("OGK_SMTP_HOST", host)
    monkeypatch.setenv("OGK_SMTP_SECURITY", "none")
    monkeypatch.setenv("OGK_SMTP_PORT", "1025")
    monkeypatch.setenv("OGK_SMTP_FROM", "ogk@lab.test")
    monkeypatch.setenv("OGK_OPERATOR_CONTACT", "0900 000 000")
    assert Settings().mail_enabled is True


@pytest.mark.parametrize("host", ["localhost", "smtp.gmail.com", "10.0.0.5"])
def test_f5_reset_settings_validated_plain_smtp_refused_elsewhere(
    smtp: Path, monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    monkeypatch.setenv("OGK_SMTP_HOST", host)
    monkeypatch.setenv("OGK_SMTP_SECURITY", "none")
    with pytest.raises(ValidationError, match="loopback"):
        Settings()


@pytest.mark.parametrize(
    ("name", "bad"),
    [
        ("OGK_SMTP_FROM", "ogk@example.test\r\nBcc: x@example.test"),
        ("OGK_SMTP_FROM", "not-an-address"),
        ("OGK_OPERATOR_CONTACT", "x" * 201),
        ("OGK_OPERATOR_CONTACT", "call\nme"),
        ("OGK_MAIL_TIMEZONE", "Mars/Olympus"),
        ("OGK_SMTP_PORT", "0"),
        ("OGK_SMTP_SECURITY", "ssl"),
        ("OGK_MAIL_QUOTA_SIGNUP_DAY", "0"),
        ("OGK_MAIL_QUOTA_RESET_DAY", "-1"),
        ("OGK_SIGNUP_PER_IP_HOUR", "0"),
    ],
)
def test_f5_reset_settings_validated_malformed(
    smtp: Path, monkeypatch: pytest.MonkeyPatch, name: str, bad: str
) -> None:
    monkeypatch.setenv(name, bad)
    with pytest.raises(ValidationError):
        Settings()


def test_f5_reset_settings_validated_public_origin_keeps_the_t050_rule(
    smtp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D4: plain http only for a loopback origin, also with SMTP."""
    monkeypatch.setenv("OGK_PUBLIC_ORIGIN", "http://127.0.0.1:8000")
    assert Settings().public_origin == "http://127.0.0.1:8000"
    monkeypatch.setenv("OGK_PUBLIC_ORIGIN", "http://ogk.example")
    with pytest.raises(ValidationError):
        Settings()


def test_f5_smtp_password_is_read_without_the_trailing_newline(smtp: Path) -> None:
    assert load_smtp_password(Settings()) == "abcd efgh ijkl mnop"  # pragma: allowlist secret


def test_f5_smtp_password_absent_without_a_file(env: Path) -> None:
    assert load_smtp_password(Settings()) is None


@posix_only
def test_f5_smtp_password_file_must_be_owner_only(smtp: Path) -> None:
    smtp.chmod(0o644)
    with pytest.raises(KeyFileError, match="chmod 600") as caught:
        load_smtp_password(Settings())
    assert "abcd" not in str(caught.value)


def test_f5_smtp_password_file_must_not_be_empty_or_huge(smtp: Path) -> None:
    _write(smtp, b"\n")
    with pytest.raises(KeyFileError):
        load_smtp_password(Settings())
    _write(smtp, b"x" * 1025)
    with pytest.raises(KeyFileError):
        load_smtp_password(Settings())


def test_f5_settings_repr_hides_nothing_secret(smtp: Path) -> None:
    """The settings hold the password file path, never the password itself."""
    assert "abcd" not in repr(Settings())


@pytest.mark.parametrize(
    "sender", ["Name<ogk@org.example>", "OGK <ogk@org.example>", "ogk@org.example.", "ogk@ORG.example"]
)
def test_smtp_from_must_be_a_plain_address(smtp: Path, monkeypatch: pytest.MonkeyPatch, sender: str) -> None:
    """Review #145 nit: ``Name<x@y>`` passed and broke the Message-ID domain."""
    monkeypatch.setenv("OGK_SMTP_FROM", sender)
    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize(("port", "security"), [("465", "starttls"), ("587", "tls")])
def test_smtp_port_and_security_must_match(
    smtp: Path, monkeypatch: pytest.MonkeyPatch, port: str, security: str
) -> None:
    """Review #145 nit: the mismatch would only show up as a timeout or a TLS error on the first mail."""
    monkeypatch.setenv("OGK_SMTP_PORT", port)
    monkeypatch.setenv("OGK_SMTP_SECURITY", security)
    with pytest.raises(ValidationError, match="OGK_SMTP_SECURITY"):
        Settings()


@pytest.mark.parametrize(("port", "security"), [("465", "tls"), ("587", "starttls"), ("2525", "starttls")])
def test_smtp_port_and_security_that_match(
    smtp: Path, monkeypatch: pytest.MonkeyPatch, port: str, security: str
) -> None:
    monkeypatch.setenv("OGK_SMTP_PORT", port)
    monkeypatch.setenv("OGK_SMTP_SECURITY", security)
    assert Settings().smtp_port == int(port)


@posix_only
def test_smtp_password_must_be_ascii(smtp: Path) -> None:
    """Review #145 nit: ``smtplib`` encodes AUTH as ASCII and raised outside the caught errors."""
    _write(smtp, "mật khẩu\n".encode())
    with pytest.raises(KeyFileError, match="ASCII"):
        load_smtp_password(Settings())


def test_smtp_username_must_be_ascii(smtp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review #145 round 2, nit: ``smtplib`` encodes the AUTH user as ASCII too, outside the caught errors."""
    monkeypatch.setenv("OGK_SMTP_USERNAME", "lân@example.test")
    with pytest.raises(ValidationError, match="OGK_SMTP_USERNAME must be ASCII"):
        Settings()
