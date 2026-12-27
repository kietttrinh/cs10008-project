"""SMTP mail sender: message building, TLS, timeouts, concurrency, bounded retries (spec T-085 §3.16).

No test opens a network connection: the transport is replaced, and ``smtplib`` is faked.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import re
import smtplib
import ssl
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from typing import Any, ClassVar

import anyio
import pytest
from ogk_server.application.ports import OutgoingMail
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.mail import (
    AUTH_PAUSE_SEC,
    MAX_SESSIONS,
    RETRY_DELAYS_SEC,
    SMTP_TIMEOUT_SEC,
    FakeMailSender,
    SmtpConfig,
    SmtpMailSender,
    build_message,
    ehlo_name,
    is_gmail,
    retry_jitter,
    smtp_deliver,
    tls_context,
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

    def __call__(self, config: SmtpConfig, message: EmailMessage, recipient: str) -> None:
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
    return SmtpMailSender(CONFIG, clock, transport=transport, sleep=sleeper, jitter=lambda d: d), sleeper


def test_f5_mail_message_headers_safe() -> None:
    message = build_message("ogk@example.test", MAIL, START)
    assert message["To"] == "lan@example.test"
    assert message["From"] == "ogk@example.test"
    assert message["Subject"] == "OGK: x"
    assert message["Auto-Submitted"] == "auto-generated"
    assert message.get_content_type() == "text/plain"
    assert "https://ogk.example/r#t=abc" in message.get_content()
    with pytest.raises(ValueError):
        build_message(
            "ogk@example.test", OutgoingMail("a@example.test\r\nBcc: x@evil.example", "s", "b", "reset"), START
        )
    with pytest.raises(ValueError):
        build_message("ogk@example.test", OutgoingMail("a@example.test", "s\nBcc: x@evil.example", "b", "reset"), START)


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

    def slow(config: SmtpConfig, message: EmailMessage, recipient: str) -> None:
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
    """Stands in for ``smtplib.SMTP`` / ``SMTP_SSL``: records the calls of one session.

    Class attributes set by a test: ``auth_reply`` (the AUTH result code), ``quit_error`` (raised by
    ``quit``), ``advertised_auth`` (the EHLO ``AUTH`` line)."""

    instances: ClassVar[list[FakeSmtp]] = []
    auth_reply: ClassVar[int] = 235
    quit_error: ClassVar[Exception | None] = None
    advertised_auth: ClassVar[str] = "PLAIN LOGIN XOAUTH2"

    def __init__(
        self,
        host: str,
        port: int,
        *,
        timeout: float,
        local_hostname: str | None = None,
        context: ssl.SSLContext | None = None,
    ) -> None:
        self.args = (host, port, timeout, context)
        self.local_hostname = local_hostname
        self.calls: list[str] = []
        self.tls_context: ssl.SSLContext | None = None
        FakeSmtp.instances.append(self)

        self.esmtp_features = {"auth": FakeSmtp.advertised_auth}
        self.user = self.password = ""

    def starttls(self, *, context: ssl.SSLContext) -> None:
        self.calls.append("starttls")
        self.tls_context = context

    def ehlo_or_helo_if_needed(self) -> None:
        pass

    def has_extn(self, name: str) -> bool:
        return name in self.esmtp_features

    def auth_plain(self, challenge: bytes | None = None) -> str:
        return "plain"

    def auth_login(self, challenge: bytes | None = None) -> str:
        return "login"

    def auth(self, mechanism: str, answer: Any) -> tuple[int, bytes]:
        self.calls.append(f"auth:{mechanism}:{self.user}")
        if FakeSmtp.auth_reply != 235:
            raise smtplib.SMTPAuthenticationError(FakeSmtp.auth_reply, b"bad credentials")
        return 235, b"ok"

    def send_message(
        self, message: EmailMessage, *, from_addr: str | None = None, to_addrs: list[str] | None = None
    ) -> None:
        self.calls.append("send")
        self.from_addr, self.to_addrs = from_addr, to_addrs

    def quit(self) -> None:
        self.calls.append("quit")
        if FakeSmtp.quit_error is not None:
            raise FakeSmtp.quit_error

    def close(self) -> None:
        self.calls.append("close")


@pytest.fixture
def fake_smtp(monkeypatch: pytest.MonkeyPatch) -> type[FakeSmtp]:
    FakeSmtp.instances = []
    monkeypatch.setattr(FakeSmtp, "auth_reply", 235)
    monkeypatch.setattr(FakeSmtp, "quit_error", None)
    monkeypatch.setattr(FakeSmtp, "advertised_auth", "PLAIN LOGIN XOAUTH2")
    monkeypatch.setattr(smtplib, "SMTP", FakeSmtp)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSmtp)
    return FakeSmtp


def test_f5_smtp_starttls_verifies_the_certificate(fake_smtp: type[FakeSmtp]) -> None:
    smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL, START), MAIL.to)
    (session,) = fake_smtp.instances
    assert session.args[:3] == ("smtp.example.test", 587, SMTP_TIMEOUT_SEC) and SMTP_TIMEOUT_SEC == 10
    assert session.calls == ["starttls", "auth:PLAIN:ogk@example.test", "send", "quit", "close"]
    assert session.tls_context is not None
    assert session.tls_context.verify_mode == ssl.CERT_REQUIRED and session.tls_context.check_hostname


def test_f5_smtp_implicit_tls(fake_smtp: type[FakeSmtp]) -> None:
    config = SmtpConfig("smtp.example.test", 465, "tls", None, None, "ogk@example.test")
    smtp_deliver(config, build_message(config.sender, MAIL, START), MAIL.to)
    (session,) = fake_smtp.instances
    context = session.args[3]
    assert context is not None and context.verify_mode == ssl.CERT_REQUIRED
    assert session.calls == ["send", "quit", "close"]  # no login without a user name


def test_f5_smtp_plain_to_the_loopback_sink(fake_smtp: type[FakeSmtp]) -> None:
    config = SmtpConfig("127.0.0.1", 1025, "none", None, None, "ogk@lab.test")
    smtp_deliver(config, build_message(config.sender, MAIL, START), MAIL.to)
    assert fake_smtp.instances[0].calls == ["send", "quit", "close"]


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
    smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL, START), MAIL.to)
    assert fake_smtp.instances[-1].to_addrs == [MAIL.to]
    assert fake_smtp.instances[-1].from_addr == CONFIG.sender  # never parsed from ``From`` either


@pytest.mark.parametrize("to", ["x<attacker@evil.example>", "a@b.example,root"])
def test_build_message_refuses_more_than_one_plain_address(to: str) -> None:
    with pytest.raises(ValueError, match="plain address"):
        build_message(CONFIG.sender, replace(MAIL, to=to), START)


# --- net-review fixes (T-085) -----------------------------------------------------------------


class RaisingTransport:
    def __init__(self, error: Exception) -> None:
        self.error = error
        self.attempts = 0

    def __call__(self, config: SmtpConfig, message: EmailMessage, recipient: str) -> None:
        self.attempts += 1
        raise self.error


@pytest.mark.parametrize(
    "error",
    [
        smtplib.SMTPAuthenticationError(535, b"bad credentials"),
        smtplib.SMTPSenderRefused(553, b"no", "ogk@example.test"),
        smtplib.SMTPRecipientsRefused({"lan@example.test": (550, b"no such user")}),
        smtplib.SMTPNotSupportedError("STARTTLS extension not supported by server."),
    ],
    ids=["535_auth", "553_sender", "550_rcpt", "no_starttls"],
)
async def test_f5_mail_permanent_errors_are_not_retried(clock: FixedClock, error: Exception) -> None:
    """Net-review M1: a revoked App Password must not cost 4 AUTH attempts per mail (Google then locks it)."""
    transport = RaisingTransport(error)
    sender, sleeper = _sender(clock, transport)
    with capture_logs() as events:
        assert await sender.send(MAIL, not_after=None) is False
    assert (transport.attempts, sleeper.delays) == (1, [])
    assert [e["error_class"] for e in events if "error_class" in e] == [type(error).__name__]


@pytest.mark.parametrize(
    "error",
    [smtplib.SMTPResponseException(421, b"try later"), smtplib.SMTPRecipientsRefused({"a@b": (451, b"greylisted")})],
    ids=["421", "451_rcpt"],
)
async def test_f5_mail_temporary_errors_are_retried(clock: FixedClock, error: Exception) -> None:
    transport = RaisingTransport(error)
    sender, _ = _sender(clock, transport)
    assert await sender.send(MAIL, not_after=None) is False
    assert transport.attempts == 4


def test_f5_mail_has_date_and_message_id() -> None:
    """Net-review M2: RFC 5322 requires ``Date``; a relay may not add it or ``Message-ID``."""
    message = build_message("ogk@example.test", MAIL, START)
    assert parsedate_to_datetime(message["Date"]) == START
    assert re.fullmatch(r"<[^@<>\s]+@example\.test>", message["Message-ID"])
    assert build_message("ogk@example.test", MAIL, START)["Message-ID"] != message["Message-ID"]


def test_f5_retry_delays_have_jitter() -> None:
    """Net-review L1: mails refused together by a 421 must not retry together."""
    delays = {retry_jitter(5) for _ in range(50)}
    assert all(4 <= d <= 6 for d in delays) and len(delays) > 1


async def test_f5_mail_not_sent_once_the_link_expired_while_waiting_for_a_session(clock: FixedClock) -> None:
    """Net-review L2: in a burst a reset mail may wait for a session past its link's expiry."""
    gate = threading.Event()
    calls: list[str] = []

    def transport(config: SmtpConfig, message: EmailMessage, recipient: str) -> None:
        calls.append(recipient)
        if len(calls) <= MAX_SESSIONS:
            gate.wait(5)

    sender, _ = _sender(clock, transport)
    late = replace(MAIL, to="late@example.test")
    with capture_logs() as events:
        async with anyio.create_task_group() as tg:
            for _ in range(MAX_SESSIONS):
                tg.start_soon(sender.send, MAIL, None)
            await anyio.sleep(0.05)
            tg.start_soon(sender.send, late, START + timedelta(minutes=5))
            await anyio.sleep(0.05)
            clock.advance(timedelta(minutes=6))  # the link expires while the mail waits
            gate.set()
    assert "late@example.test" not in calls
    assert [e["error_class"] for e in events if e["event"] == "link_mail_failed"] == ["LinkExpired"]


@pytest.mark.parametrize(
    ("origin", "name"),
    [
        ("https://ogk.example", "ogk.example"),
        ("https://ogk.example:8443", "ogk.example"),
        ("http://127.0.0.1:8000", "[127.0.0.1]"),
        ("http://[::1]:8000", "[IPv6:::1]"),
    ],
)
def test_f5_ehlo_name_comes_from_the_public_origin(origin: str, name: str) -> None:
    """Net-review L4: never ``getfqdn()`` (a reverse lookup with no timeout that leaks the host name)."""
    assert ehlo_name(origin) == name


def test_f5_smtp_session_sends_the_configured_ehlo_name(fake_smtp: type[FakeSmtp]) -> None:
    smtp_deliver(replace(CONFIG, ehlo_name="ogk.example"), build_message(CONFIG.sender, MAIL, START), MAIL.to)
    assert fake_smtp.instances[-1].local_hostname == "ogk.example"


# --- review #145 ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "to",
    [
        "=?utf-8?q?victim?=@example.test",
        "victim@=?utf-8?q?example.test?=",
        "a@=?utf-8?q?x.test=2c_b=40evil.example?=",
        "a@example.test.",
    ],
)
def test_build_message_refuses_an_address_the_header_registry_changes(to: str) -> None:
    """B1: an encoded word decodes to another address (or a trailing dot to ``<>``)."""
    with pytest.raises(ValueError, match="plain address"):
        build_message(CONFIG.sender, replace(MAIL, to=to), START)


async def test_transport_gets_the_checked_address_as_envelope(clock: FixedClock) -> None:
    """B1 fix 3: the RCPT TO comes from ``OutgoingMail.to``, not from ``str(message["To"])``."""
    recipients: list[str] = []
    sender, _ = _sender(clock, lambda config, message, recipient: recipients.append(recipient))
    assert await sender.send(MAIL, None) is True
    assert recipients == [MAIL.to]


async def test_failed_quit_after_an_accepted_mail_does_not_resend(clock: FixedClock, fake_smtp: type[FakeSmtp]) -> None:
    """Should-fix 1, case 1: ``with server:`` raised on a bad ``QUIT`` and the mail went out again."""
    fake_smtp.quit_error = smtplib.SMTPServerDisconnected("gone")
    sender, sleeper = _sender(clock, smtp_deliver)
    assert await sender.send(MAIL, None) is True
    assert len(fake_smtp.instances) == 1 and sleeper.delays == []
    assert fake_smtp.instances[0].calls[-3:] == ["send", "quit", "close"]


async def test_failed_quit_does_not_hide_a_permanent_error(clock: FixedClock, fake_smtp: type[FakeSmtp]) -> None:
    """Should-fix 1, case 2: a 535 must stay a 535 (not retried), even when ``QUIT`` then times out."""
    fake_smtp.auth_reply = 535
    fake_smtp.quit_error = TimeoutError()
    sender, sleeper = _sender(clock, smtp_deliver)
    with capture_logs() as events:
        assert await sender.send(MAIL, None) is False
    assert len(fake_smtp.instances) == 1 and sleeper.delays == []
    assert [e["error_class"] for e in events if e["event"] == "link_mail_failed"] == ["SMTPAuthenticationError"]
    assert "quit" not in fake_smtp.instances[0].calls


def test_login_tries_one_mechanism_only(fake_smtp: type[FakeSmtp]) -> None:
    """Should-fix 2: ``SMTP.login`` tries PLAIN then LOGIN after a 535: two failed AUTHs per mail."""
    fake_smtp.auth_reply = 535
    with pytest.raises(smtplib.SMTPAuthenticationError):
        smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL, START), MAIL.to)
    assert [c for c in fake_smtp.instances[0].calls if c.startswith("auth")] == ["auth:PLAIN:ogk@example.test"]


@pytest.mark.parametrize(("advertised", "mechanism"), [("LOGIN", "LOGIN"), ("LOGIN PLAIN", "PLAIN")])
def test_login_prefers_plain_then_login(fake_smtp: type[FakeSmtp], advertised: str, mechanism: str) -> None:
    fake_smtp.advertised_auth = advertised
    smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL, START), MAIL.to)
    assert f"auth:{mechanism}:ogk@example.test" in fake_smtp.instances[0].calls


def test_login_without_plain_or_login_is_not_supported(fake_smtp: type[FakeSmtp]) -> None:
    fake_smtp.advertised_auth = "XOAUTH2"
    with pytest.raises(smtplib.SMTPNotSupportedError):
        smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL, START), MAIL.to)


async def test_refused_login_pauses_sending_with_one_error_log(clock: FixedClock) -> None:
    """Should-fix 2: after a 535 no session is opened for 15 minutes, and only one ERROR is logged."""
    transport = RaisingTransport(smtplib.SMTPAuthenticationError(535, b"bad credentials"))
    sender, _ = _sender(clock, transport)
    with capture_logs() as events:
        for _ in range(3):
            assert await sender.send(MAIL, None) is False
    assert transport.attempts == 1
    assert [e for e in events if e["log_level"] == "error"] == [
        {"event": "smtp_auth_refused", "log_level": "error", "smtp_code": 535, "pause_sec": AUTH_PAUSE_SEC}
    ]
    assert [e["error_class"] for e in events if e["event"] == "link_mail_failed"][1:] == ["AuthPaused"] * 2
    clock.advance(timedelta(seconds=AUTH_PAUSE_SEC))
    assert await sender.send(MAIL, None) is False
    assert transport.attempts == 2 and AUTH_PAUSE_SEC == 900


async def test_temporary_auth_reply_is_retried_without_a_pause(clock: FixedClock) -> None:
    """Review #145 round 2, should-fix 1: ``SMTP.auth`` raises ``SMTPAuthenticationError`` for a 454 too
    (RFC 4954 §6: temporary). It must follow the normal retries and must not pause sending."""
    transport = FlakyAuthTransport(smtplib.SMTPAuthenticationError(454, b"4.7.0 try again later"), failures=1)
    sender, sleeper = _sender(clock, transport)
    with capture_logs() as events:
        assert await sender.send(MAIL, None) is True
    assert (transport.attempts, sleeper.delays) == (2, [RETRY_DELAYS_SEC[0]])
    assert [e for e in events if e["log_level"] == "error"] == []
    assert await sender.send(MAIL, None) is True  # no pause left behind


def test_failed_session_is_closed_without_quit(fake_smtp: type[FakeSmtp]) -> None:
    """Review #145 round 2, nit: on a failed (perhaps hung) session ``QUIT`` would wait another 10 s.
    ``QUIT`` follows a successful send only; the socket is always closed."""
    fake_smtp.auth_reply = 535
    with pytest.raises(smtplib.SMTPAuthenticationError):
        smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL, START), MAIL.to)
    assert fake_smtp.instances[0].calls == ["starttls", "auth:PLAIN:ogk@example.test", "close"]


class FlakyAuthTransport:
    """Raises ``error`` for the first ``failures`` deliveries, then accepts."""

    def __init__(self, error: Exception, failures: int) -> None:
        self.error, self.failures, self.attempts = error, failures, 0

    def __call__(self, config: SmtpConfig, message: EmailMessage, recipient: str) -> None:
        self.attempts += 1
        if self.attempts <= self.failures:
            raise self.error


def test_tls_context_ignores_sslkeylogfile(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    """Should-fix 3: labs L5/L15 export ``SSLKEYLOGFILE``; the Gmail session keys must not land there."""
    monkeypatch.setenv("SSLKEYLOGFILE", str(tmp_path / "keys.log"))
    context = tls_context()
    assert context.keylog_filename is None
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_smtp_session_uses_the_keylog_free_context(
    fake_smtp: type[FakeSmtp], monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv("SSLKEYLOGFILE", str(tmp_path / "keys.log"))
    smtp_deliver(CONFIG, build_message(CONFIG.sender, MAIL, START), MAIL.to)
    tls = fake_smtp.instances[0].tls_context
    assert tls is not None and tls.keylog_filename is None


@pytest.mark.parametrize(
    ("error", "attempts"),
    [
        (ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number"), 1),
        (ssl.SSLCertVerificationError(1, "certificate verify failed"), 1),
        (ssl.SSLEOFError(8, "EOF occurred in violation of protocol"), 4),
    ],
    ids=["wrong_version", "bad_certificate", "eof"],
)
async def test_tls_errors_are_permanent_except_a_closed_connection(
    clock: FixedClock, error: Exception, attempts: int
) -> None:
    """Nit: TLS on a STARTTLS port (``WRONG_VERSION_NUMBER``) cannot heal within a minute."""
    transport = RaisingTransport(error)
    sender, _ = _sender(clock, transport)
    assert await sender.send(MAIL, None) is False
    assert transport.attempts == attempts


def test_message_id_has_no_pid_or_time() -> None:
    """Nit: ``make_msgid`` puts the PID and a timestamp in ``Message-ID``."""
    local = build_message("ogk@example.test", MAIL, START)["Message-ID"][1:].split("@")[0]
    assert re.fullmatch(r"[0-9a-f]{32}", local)


@pytest.mark.parametrize(
    ("host", "gmail"),
    [
        ("smtp.gmail.com", True),
        ("SMTP.Gmail.com.", True),
        ("smtp-relay.gmail.com", True),
        ("mail.ogk.test", False),
        ("notgmail.com", False),
        (None, False),
    ],
)
def test_f5_is_gmail(host: str | None, gmail: bool) -> None:
    assert is_gmail(host) is gmail
