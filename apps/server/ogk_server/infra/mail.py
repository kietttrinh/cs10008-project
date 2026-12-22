"""Mail delivery over SMTP submission (spec T-085 §3.16), and a fake for tests.

Standard-library ``smtplib`` in a worker thread (no new dependency). TLS uses
``ssl.create_default_context()``: certificate and host name are always verified. Every SMTP
connection and command has a 10 s timeout, and at most two SMTP sessions run at once, so a slow
or hung server cannot tie up the worker threads. Messages are built with ``EmailMessage`` and
``email.policy.SMTP``: headers are set through the API, so a value with CR/LF cannot add a header.

A failed attempt is retried after 1 s, 5 s and 25 s, but never past ``not_after`` (the token's
expiry: a late link is useless). A final failure logs the purpose and the error class only, never
the address or the body (which holds the link).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import smtplib
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import getaddresses
from typing import Literal

import anyio
import anyio.to_thread
import structlog
from ogk_core.domain.clock import Clock

from ogk_server.application.ports import OutgoingMail

SMTP_TIMEOUT_SEC = 10
MAX_SESSIONS = 2
RETRY_DELAYS_SEC = (1, 5, 25)

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class SmtpConfig:
    """Where and how to submit mail; built from ``Settings`` + ``load_smtp_password``."""

    host: str
    port: int
    security: Literal["starttls", "tls", "none"]
    username: str | None
    password: str | None = field(repr=False)
    sender: str


Transport = Callable[[SmtpConfig, EmailMessage], None]
Sleep = Callable[[float], Awaitable[None]]


def build_message(sender: str, mail: OutgoingMail) -> EmailMessage:
    """A plain-text message; raises ``ValueError`` if a header value holds CR or LF, or if ``to`` is not
    exactly one plain address (sec-review M1)."""
    if getaddresses([mail.to]) != [("", mail.to)]:
        raise ValueError("recipient must be one plain address")
    message = EmailMessage(policy=SMTP_POLICY)
    message["From"] = sender
    message["To"] = mail.to
    message["Subject"] = mail.subject
    message["Auto-Submitted"] = "auto-generated"  # RFC 3834: no auto-replies to this mail
    message.set_content(mail.body)
    return message


def smtp_deliver(config: SmtpConfig, message: EmailMessage) -> None:
    """One SMTP session (blocking): connect, TLS, login when configured, send, quit."""
    context = ssl.create_default_context()
    server: smtplib.SMTP
    if config.security == "tls":
        server = smtplib.SMTP_SSL(config.host, config.port, timeout=SMTP_TIMEOUT_SEC, context=context)
    else:
        server = smtplib.SMTP(config.host, config.port, timeout=SMTP_TIMEOUT_SEC)
    with server:
        if config.security == "starttls":
            server.starttls(context=context)
        if config.username is not None and config.password is not None:
            server.login(config.username, config.password)
        server.send_message(message, to_addrs=[str(message["To"])])  # the envelope is never re-parsed


class SmtpMailSender:
    """Implements ``application.ports.MailSender``. Never raises."""

    def __init__(
        self, config: SmtpConfig, clock: Clock, transport: Transport = smtp_deliver, sleep: Sleep = anyio.sleep
    ) -> None:
        self._config = config
        self._clock = clock
        self._transport = transport
        self._sleep = sleep
        self._sessions = anyio.Semaphore(MAX_SESSIONS)

    async def send(self, mail: OutgoingMail, not_after: datetime | None) -> bool:
        try:
            message = build_message(self._config.sender, mail)
        except ValueError as exc:
            return _failed(mail, exc)
        error: Exception | None = await self._attempt(message)
        for delay in RETRY_DELAYS_SEC:
            if error is None:
                return True
            if not_after is not None and self._clock.wall() + timedelta(seconds=delay) >= not_after:
                break
            await self._sleep(delay)
            error = await self._attempt(message)
        return True if error is None else _failed(mail, error)

    async def _attempt(self, message: EmailMessage) -> Exception | None:
        async with self._sessions:
            try:
                await anyio.to_thread.run_sync(self._transport, self._config, message)
            except (smtplib.SMTPException, OSError) as exc:  # OSError covers timeouts and TLS errors
                return exc
        return None


def _failed(mail: OutgoingMail, error: Exception) -> bool:
    event = "link_mail_failed" if mail.purpose in ("signup", "reset") else "mail_failed"
    log.warning(event, purpose=mail.purpose, error_class=type(error).__name__)
    return False


class FakeMailSender:
    """Test double of ``MailSender``: records accepted mails; ``fail = True`` refuses every mail."""

    def __init__(self) -> None:
        self.sent: list[OutgoingMail] = []
        self.deadlines: list[datetime | None] = []
        self.fail = False

    async def send(self, mail: OutgoingMail, not_after: datetime | None) -> bool:
        if self.fail:
            return False
        self.sent.append(mail)
        self.deadlines.append(not_after)
        return True
