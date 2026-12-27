"""Mail delivery over SMTP submission (spec T-085 §3.16), and a fake for tests.

Standard-library ``smtplib`` in a worker thread (no new dependency). TLS uses
``ssl.create_default_context()``: certificate and host name are always verified. Every SMTP
connection and command has a 10 s timeout, and at most two SMTP sessions run at once, so a slow
or hung server cannot tie up the worker threads. Messages are built with ``EmailMessage`` and
``email.policy.SMTP``: headers are set through the API, so a value with CR/LF cannot add a header.

A temporary failure (a 4xx reply, a disconnect, a timeout) is retried after about 1 s, 5 s and 25 s
(±20 % jitter, so mails refused together do not retry together), but never past ``not_after`` (the
token's expiry: a late link is useless), also checked once a session is free. A permanent failure
(a 5xx reply such as a revoked App Password, no STARTTLS, a TLS error) is not retried. A final
failure logs the purpose and the error class only, never the address or the body (which holds the
link). Each message carries ``Date`` and ``Message-ID``, and EHLO sends the host of
``OGK_PUBLIC_ORIGIN``, never the machine's own name (net-review of T-085).

Review #145: the envelope is the checked ``OutgoingMail.to``, never a header parsed back; ``QUIT`` is
best effort and follows an accepted mail only (a failed session is just closed), so a failed ``QUIT``
neither resends an accepted mail nor hides the real error; AUTH uses one mechanism (PLAIN, else
LOGIN), and a login refused with a 5xx pauses all sending for ``AUTH_PAUSE_SEC`` with one ERROR log
(a 454 is temporary and follows the normal retries), so a revoked App Password does not cost failed
logins all day; the TLS context never writes ``SSLKEYLOGFILE`` (a lab capture would otherwise show
the App Password).

Delivery is **at least once**: a ``250`` lost after the final dot (a disconnect, or a reply later than
``SMTP_TIMEOUT_SEC`` where RFC 5321 §4.5.3.2.6 allows 10 minutes) looks like a temporary failure, so
the same message (same ``Message-ID`` and link) can arrive up to four times. That is harmless: the
link is single-use, and a mail client groups the copies by ``Message-ID``.

Owner: SV-Server · Task: T-085, T-113
"""

from __future__ import annotations

import ipaddress
import secrets
import smtplib
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import format_datetime, getaddresses
from typing import Literal
from urllib.parse import urlsplit

import anyio
import anyio.to_thread
import structlog
from ogk_core.domain.clock import Clock

from ogk_server.application.ports import OutgoingMail
from ogk_server.settings import Settings, load_smtp_password

SMTP_TIMEOUT_SEC = 10
MAX_SESSIONS = 2
RETRY_DELAYS_SEC = (1, 5, 25)
JITTER = 0.2  # each delay is scaled by a random factor in [0.8, 1.2]
AUTH_PAUSE_SEC = 15 * 60  # after a refused login: no session at all for 15 minutes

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
    ehlo_name: str | None = None  # ``ehlo_name(OGK_PUBLIC_ORIGIN)``; None only in tests


class LinkExpired(Exception):
    """The link of a waiting mail expired before a session was free: the mail is not sent."""


class AuthPaused(Exception):
    """The SMTP server refused our login less than ``AUTH_PAUSE_SEC`` ago: no session is opened."""


def ehlo_name(public_origin: str) -> str:
    """The EHLO argument: the origin's host name, or an address literal (RFC 5321 §4.1.3)."""
    host = urlsplit(public_origin).hostname or "localhost"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    return f"[{address}]" if address.version == 4 else f"[IPv6:{address}]"


def retry_jitter(delay: float) -> float:
    return delay * (1 - JITTER + 2 * JITTER * secrets.SystemRandom().random())


Transport = Callable[[SmtpConfig, EmailMessage, str], None]  # (config, message, envelope recipient)
Sleep = Callable[[float], Awaitable[None]]


def build_message(sender: str, mail: OutgoingMail, now: datetime) -> EmailMessage:
    """A plain-text message; raises ``ValueError`` if a header value holds CR or LF, or if ``to`` is not
    exactly one plain address, also once the header registry has parsed it (sec-review M1, review
    #145 B1: an encoded word would decode to another address)."""
    if getaddresses([mail.to]) != [("", mail.to)]:
        raise ValueError("recipient must be one plain address")
    message = EmailMessage(policy=SMTP_POLICY)
    message["From"] = sender
    message["To"] = mail.to
    if [address.addr_spec for address in message["To"].addresses] != [mail.to]:
        raise ValueError("recipient must be one plain address")
    message["Subject"] = mail.subject
    message["Date"] = format_datetime(now)  # server clock (RFC 5322 requires Date)
    message["Message-ID"] = message_id(sender)
    message["Auto-Submitted"] = "auto-generated"  # RFC 3834: no auto-replies to this mail
    message.set_content(mail.body)
    return message


def message_id(sender: str) -> str:
    """``<random@sender domain>``: 128 random bits, no time, PID or host name (``make_msgid`` has both)."""
    return f"<{secrets.token_hex(16)}@{sender.rsplit('@', 1)[-1]}>"


def tls_context() -> ssl.SSLContext:
    """Verified TLS (certificate and host name) that never writes session keys to ``SSLKEYLOGFILE``."""
    context = ssl.create_default_context()
    context.keylog_filename = None  # type: ignore[assignment]  # set from SSLKEYLOGFILE by default
    return context


def smtp_deliver(config: SmtpConfig, message: EmailMessage, recipient: str) -> None:
    """One SMTP session (blocking): connect, TLS, login when configured, send, then a best-effort quit."""
    context = tls_context()
    server: smtplib.SMTP
    if config.security == "tls":
        server = smtplib.SMTP_SSL(
            config.host, config.port, timeout=SMTP_TIMEOUT_SEC, local_hostname=config.ehlo_name, context=context
        )
    else:
        server = smtplib.SMTP(config.host, config.port, timeout=SMTP_TIMEOUT_SEC, local_hostname=config.ehlo_name)
    try:
        if config.security == "starttls":
            server.starttls(context=context)
        if config.username is not None and config.password is not None:
            authenticate(server, config.username, config.password)
        server.send_message(message, from_addr=config.sender, to_addrs=[recipient])
    except BaseException:
        server.close()  # no QUIT: on a hung server it would wait another SMTP_TIMEOUT_SEC
        raise
    _quit(server)


def authenticate(server: smtplib.SMTP, username: str, password: str) -> None:
    """One AUTH attempt with one mechanism: ``SMTP.login`` would try PLAIN then LOGIN after a 535."""
    server.ehlo_or_helo_if_needed()
    if not server.has_extn("auth"):
        raise smtplib.SMTPNotSupportedError("SMTP AUTH extension not supported by server.")
    advertised = server.esmtp_features["auth"].upper().split()
    if "PLAIN" in advertised:
        mechanism, answer = "PLAIN", server.auth_plain
    elif "LOGIN" in advertised:
        mechanism, answer = "LOGIN", server.auth_login
    else:
        raise smtplib.SMTPNotSupportedError("server offers neither AUTH PLAIN nor AUTH LOGIN")
    server.user, server.password = username, password
    server.auth(mechanism, answer)  # raises SMTPAuthenticationError unless 235 (or 503)


def _quit(server: smtplib.SMTP) -> None:
    """``QUIT`` after an accepted mail, without letting its failure count (the mail is accepted)."""
    try:
        server.quit()
    except (smtplib.SMTPException, OSError):
        pass
    finally:
        server.close()


class SmtpMailSender:
    """Implements ``application.ports.MailSender``. Never raises."""

    def __init__(
        self,
        config: SmtpConfig,
        clock: Clock,
        transport: Transport = smtp_deliver,
        sleep: Sleep = anyio.sleep,
        jitter: Callable[[float], float] = retry_jitter,
    ) -> None:
        self._config = config
        self._clock = clock
        self._transport = transport
        self._sleep = sleep
        self._jitter = jitter
        self._sessions = anyio.Semaphore(MAX_SESSIONS)
        self._auth_paused_until: float | None = None  # monotonic time

    async def send(self, mail: OutgoingMail, not_after: datetime | None) -> bool:
        if self._auth_paused():
            return _failed(mail, AuthPaused())
        try:
            message = build_message(self._config.sender, mail, self._clock.wall())
        except ValueError as exc:
            return _failed(mail, exc)
        error: Exception | None = await self._attempt(message, mail.to, not_after)
        for base in RETRY_DELAYS_SEC:
            if error is None:
                return True
            delay = self._jitter(base)
            if _permanent(error) or (
                not_after is not None and self._clock.wall() + timedelta(seconds=delay) >= not_after
            ):
                break
            await self._sleep(delay)
            error = await self._attempt(message, mail.to, not_after)
        return True if error is None else _failed(mail, error)

    async def _attempt(self, message: EmailMessage, recipient: str, not_after: datetime | None) -> Exception | None:
        async with self._sessions:
            if self._auth_paused():
                return AuthPaused()  # another session's login was refused while this one waited
            if not_after is not None and self._clock.wall() >= not_after:
                return LinkExpired()  # waited for a session past the link's expiry
            try:
                await anyio.to_thread.run_sync(self._transport, self._config, message, recipient)
            except smtplib.SMTPAuthenticationError as exc:
                if exc.smtp_code >= 500:  # a 454 (RFC 4954 §6) is temporary: normal retries, no pause
                    self._pause_after_refused_login(exc)
                return exc
            except (smtplib.SMTPException, OSError) as exc:  # OSError covers timeouts and TLS errors
                return exc
        return None

    def _auth_paused(self) -> bool:
        until = self._auth_paused_until
        return until is not None and self._clock.monotonic() < until

    def _pause_after_refused_login(self, error: smtplib.SMTPAuthenticationError) -> None:
        """One ERROR per pause; every mail until then fails at once with ``AuthPaused``."""
        if self._auth_paused():
            return
        self._auth_paused_until = self._clock.monotonic() + AUTH_PAUSE_SEC
        log.error("smtp_auth_refused", smtp_code=error.smtp_code, pause_sec=AUTH_PAUSE_SEC)


def smtp_sender(settings: Settings, clock: Clock) -> SmtpMailSender | None:
    """The sender ``OGK_SMTP_*`` describes, for the server and the operator CLI; None without SMTP."""
    if settings.smtp_host is None or settings.smtp_from is None:
        return None
    config = SmtpConfig(
        host=settings.smtp_host,
        port=settings.smtp_port,
        security=settings.smtp_security,
        username=settings.smtp_username,
        password=load_smtp_password(settings),  # mode-600 file, like the key files
        sender=settings.smtp_from,
        ehlo_name=ehlo_name(settings.public_origin),
    )
    return SmtpMailSender(config, clock)


def is_gmail(host: str | None) -> bool:
    """Google's SMTP servers: ``smtp.gmail.com``, ``smtp-relay.gmail.com`` and their other names.

    The team's only third-party exception covers signup and password-reset mail: no other mail may
    go through these (CLAUDE.md, PRIVACY section 2)."""
    name = (host or "").lower().rstrip(".")
    return name.endswith((".gmail.com", ".googlemail.com", ".google.com"))


def _permanent(error: Exception) -> bool:
    """A failure that a retry within a minute cannot fix: 5xx replies, no STARTTLS, a TLS error other
    than the connection closing mid-handshake (a bad certificate, TLS on a STARTTLS port)."""
    if isinstance(error, LinkExpired | AuthPaused | smtplib.SMTPNotSupportedError):
        return True
    if isinstance(error, ssl.SSLError):
        return not isinstance(error, ssl.SSLEOFError | ssl.SSLZeroReturnError)
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return all(code >= 500 for code, _ in error.recipients.values())
    return isinstance(error, smtplib.SMTPResponseException) and error.smtp_code >= 500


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
