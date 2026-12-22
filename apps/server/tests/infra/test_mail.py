"""SMTP mail sender: message building, TLS, timeouts, concurrency, bounded retries (spec T-085 §3.16).

No test opens a network connection: the transport is replaced, and ``smtplib`` is faked.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import smtplib
import ssl
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from typing import Any, ClassVar

import anyio
import pytest
from ogk_server.application.ports import OutgoingMail
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.mail import (
    MAX_SESSIONS,
    RETRY_DELAYS_SEC,
    SMTP_TIMEOUT_SEC,
    FakeMailSender,
    SmtpConfig,
    SmtpMailSender,
    build_message,
    smtp_deliver,
)
from structlog.testing import capture_logs

START = datetime(2026, 12, 22, 9, 0, tzinfo=UTC)
MAIL = OutgoingMail(to="lan@example.test", subject="OGK: x", body="link https://ogk.example/r#t=abc", purpose="reset")
FAKE_PW = "pw-test"  # test value, not a secret
CONFIG = SmtpConfig("smtp.example.test", 587, "starttls", "ogk@example.test", FAKE_PW, "ogk@example.test")


class FlakyTransport:
    """Fails the first ``failures`` deliveries, then accepts; records every attempt."""

    def __init__(self, failures: int = 0) -> None:
        self.failures = failures
        self.attempts: list[EmailMessage] = []

    def __call__(self, config: SmtpConfig, message: EmailMessage) -> None:
        self.attempts.append(message)
        if len(self.attempts) <= self.failures:
            raise smtplib.SMTPServerDisconnected("gone")


class Sleeper:
    """Records the delays and moves the fake clock instead of waiting."""

    def __init__(self, clock: FixedClock) -> None:
        self.clock = clock
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)
        self.clock.advance(timedelta(seconds=seconds))


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(START)


def _sender(clock: FixedClock, transport: Any) -> tuple[SmtpMailSender, Sleeper]:
    sleeper = Sleeper(clock)
    return SmtpMailSender(CONFIG, clock, transport=transport, sleep=sleeper), sleeper


def test_f5_mail_message_headers_safe() -> None:
    message = build_message("ogk@example.test", MAIL)
    assert message["To"] == "lan@example.test"
    assert message["From"] == "ogk@example.test"
    assert message["Subject"] == "OGK: x"
    assert message["Auto-Submitted"] == "auto-generated"
    assert message.get_content_type() == "text/plain"
    assert "https://ogk.example/r#t=abc" in message.get_content()
    with pytest.raises(ValueError):
        build_message("ogk@example.test", OutgoingMail("a@example.test\r\nBcc: x@evil.example", "s", "b", "reset"))
    with pytest.raises(ValueError):
        build_message("ogk@example.test", OutgoingMail("a@example.test", "s\nBcc: x@evil.example", "b", "reset"))


async def test_f5_mail_sent_once_when_the_server_accepts(clock: FixedClock) -> None:
    transport = FlakyTransport()
    sender, sleeper = _sender(clock, transport)
    assert await sender.send(MAIL, not_after=START + timedelta(minutes=5)) is True
    assert len(transport.attempts) == 1 and sleeper.delays == []


async def test_f5_mail_retries_after_1_5_25_seconds(clock: FixedClock) -> None:
    transport = FlakyTransport(failures=3)
    sender, sleeper = _sender(clock, transport)
    assert await sender.send(MAIL, not_after=START + timedelta(minutes=5)) is True
    assert sleeper.delays == list(RETRY_DELAYS_SEC) == [1, 5, 25]
    assert len(transport.attempts) == 4


async def test_f5_reset_mail_retries_stop_at_expiry(clock: FixedClock) -> None:
    """A late link is useless: no attempt after the token's ``expires_at``."""
    transport = FlakyTransport(failures=10)
    sender, sleeper = _sender(clock, transport)
    with capture_logs() as events:
        assert await sender.send(MAIL, not_after=START + timedelta(seconds=10)) is False
    assert sleeper.delays == [1, 5]  # 1 + 5 = 6 s; a third wait of 25 s would end past the expiry
    assert len(transport.attempts) == 3
    failed = [e for e in events if e["event"] == "link_mail_failed"]
    assert failed == [
        {
            "event": "link_mail_failed",
            "log_level": "warning",
            "purpose": "reset",
            "error_class": "SMTPServerDisconnected",
        }
    ]
    assert "lan@example.test" not in repr(events) and "t=abc" not in repr(events)


async def test_f5_mail_without_deadline_uses_every_retry(clock: FixedClock) -> None:
    transport = FlakyTransport(failures=10)
    sender, _ = _sender(clock, transport)
    assert await sender.send(MAIL, not_after=None) is False
    assert len(transport.attempts) == 4


async def test_f5_mail_at_most_two_sessions_at_once(clock: FixedClock) -> None:
    active = peak = 0

    def slow(config: SmtpConfig, message: EmailMessage) -> None:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        time.sleep(0.05)
        active -= 1

    sender, _ = _sender(clock, slow)
    async with anyio.create_task_group() as tg:
        for _ in range(6):
            tg.start_soon(sender.send, MAIL, None)
    assert MAX_SESSIONS == 2 and peak == 2


class FakeSmtp:
    """Stands in for ``smtplib.SMTP`` / ``SMTP_SSL``: records the calls of one session."""

    instances: ClassVar[list[FakeSmtp]] = []

    def __init__(self, host: str, port: int, *, timeout: float, context: ssl.SSLContext | None = None) -> None:
        self.args = (host, port, timeout, context)
        self.calls: list[str] = []
        self.tls_context: ssl.SSLContext | None = None
        FakeSmtp.instances.append(self)

    def __enter__(self) -> FakeSmtp:
        return self

    def __exit__(self, *exc: object) -> None:
        self.calls.append("quit")

    def starttls(self, *, context: ssl.SSLContext) -> None:
        self.calls.append("starttls")
        self.tls_context = context

    def login(self, user: str, password: str) -> None:
        self.calls.append(f"login:{user}")

    def send_message(self, message: EmailMessage, *, to_addrs: list[str] | None = None) -> None:
        self.calls.append("send")
        self.to_addrs = to_addrs


@pytest.fixture
def fake_smtp(monkeypatch: pytest.MonkeyPatch) -> type[FakeSmtp]:
    FakeSmtp.instances = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSmtp)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSmtp)
    return FakeSmtp


def test_f5_smtp_starttls_verifies_the_certificate(fake_smtp: type[FakeSmtp]) -> None:
    smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL))
    (session,) = fake_smtp.instances
    assert session.args[:3] == ("smtp.example.test", 587, SMTP_TIMEOUT_SEC) and SMTP_TIMEOUT_SEC == 10
    assert session.calls == ["starttls", "login:ogk@example.test", "send", "quit"]
    assert session.tls_context is not None
    assert session.tls_context.verify_mode == ssl.CERT_REQUIRED and session.tls_context.check_hostname


def test_f5_smtp_implicit_tls(fake_smtp: type[FakeSmtp]) -> None:
    config = SmtpConfig("smtp.example.test", 465, "tls", None, None, "ogk@example.test")
    smtp_deliver(config, build_message(config.sender, MAIL))
    (session,) = fake_smtp.instances
    context = session.args[3]
    assert context is not None and context.verify_mode == ssl.CERT_REQUIRED
    assert session.calls == ["send", "quit"]  # no login without a user name


def test_f5_smtp_plain_to_the_loopback_sink(fake_smtp: type[FakeSmtp]) -> None:
    config = SmtpConfig("127.0.0.1", 1025, "none", None, None, "ogk@lab.test")
    smtp_deliver(config, build_message(config.sender, MAIL))
    assert fake_smtp.instances[0].calls == ["send", "quit"]


def test_f5_smtp_config_repr_hides_the_password() -> None:
    assert FAKE_PW not in repr(CONFIG)


async def test_f5_fake_mail_sender_records_and_fails_on_demand() -> None:
    fake = FakeMailSender()
    assert await fake.send(MAIL, None) is True
    fake.fail = True
    assert await fake.send(MAIL, None) is False
    assert fake.sent == [MAIL]


def test_smtp_envelope_is_exactly_mail_to(fake_smtp: type[FakeSmtp]) -> None:
    """Sec-review M1: the RCPT TO list is the one checked address, never parsed again from ``To``."""
    smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL))
    assert fake_smtp.instances[-1].to_addrs == [MAIL.to]


@pytest.mark.parametrize("to", ["x<attacker@evil.example>", "a@b.example,root"])
def test_build_message_refuses_more_than_one_plain_address(to: str) -> None:
    with pytest.raises(ValueError, match="plain address"):
        build_message(CONFIG.sender, replace(MAIL, to=to))
