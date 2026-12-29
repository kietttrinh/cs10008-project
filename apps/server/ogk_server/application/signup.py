"""Parent signup that proves the email first (F5, spec T-085 §3.2–§3.4, §3.18).

``RequestSignup`` is the background job of ``POST /auth/register``: the handler only queued it and
already answered 202. It first looks everything up **read-only** (an account with this email, a
live link, 3 mails to this address in 24 hours, the server-wide quota), so requests that cannot get
a mail never take the SQLite write lock. Then one write transaction repeats the checks, stores the
row (``SHA-256(token)`` and the encrypted email) and commits; only then is the mail posted to the
outbox (the job does not wait for SMTP, sec-review L1).
No "you already have an account" mail is ever sent.

``ConfirmSignup`` (``POST /auth/register/confirm``): token shape → read-only lookup → display name
and password rules → Argon2id (worker thread, shared limiter) → one write transaction that claims
the token, inserts the parent (the UNIQUE ``email_hash`` is the last guard), appends the audit row
(no IP) and opens a fresh session. A bad token costs no Argon2 and takes no write lock; bad input is
refused before hashing and leaves the token unused, so the parent can correct it. After the commit
the email's entry in the unknown-account throttle is dropped: wrong logins sent before the account
existed must not leave it answering 423 (review #145).

Owner: SV-Server · Task: T-085, T-123
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from ogk_core.domain.clock import Clock
from ogk_core.protocol.display_name import validate_display_name

from ogk_server.application.email_links import build_link, new_token, token_hash, well_formed_token
from ogk_server.application.emails import normalise_email
from ogk_server.application.login import SESSION_TTL, LoggedIn
from ogk_server.application.mail_jobs import MailOutbox, MailQuota, report_exhausted
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.password_rules import check_new_password
from ogk_server.application.ports import (
    Actor,
    EmailLookup,
    EmailTaken,
    EncryptedColumn,
    FieldCipher,
    NewParent,
    PasswordHasher,
    SessionIds,
    SignupLinkRecord,
    UnitOfWork,
)
from ogk_server.application.throttle import UnknownAccountThrottle

SIGNUP_TTL = timedelta(minutes=15)
SIGNUP_PATH = "/complete-signup"
MAILS_PER_ADDRESS_DAY = 3
WINDOW = timedelta(hours=24)


class RequestSignup:
    """Background job: maybe store a signup link for ``email`` and mail it (never raises on a refusal)."""

    def __init__(
        self,
        uow: UnitOfWork,
        reader: UnitOfWork,
        emails: EmailLookup,
        cipher: FieldCipher,
        outbox: MailOutbox,
        texts: MailTexts,
        quota: MailQuota,
        clock: Clock,
        public_origin: str,
    ) -> None:
        self._uow, self._reader = uow, reader
        self._emails, self._cipher = emails, cipher
        self._outbox, self._texts, self._quota = outbox, texts, quota
        self._clock = clock
        self._origin = public_origin

    async def __call__(self, email: str, locale: str) -> None:
        email = normalise_email(email)
        email_hash = self._emails.hash(email)
        if not await self._may_send(email_hash):
            return
        token, digest = new_token()
        expires_at = await self._store(email, email_hash, locale, digest)
        if expires_at is None:
            return
        link = build_link(self._origin, SIGNUP_PATH, token)
        minutes = int(SIGNUP_TTL.total_seconds() // 60)
        self._outbox.post(self._texts.signup(email, locale, link, minutes=minutes), expires_at)  # no SMTP wait (L1)

    async def _may_send(self, email_hash: str) -> bool:
        """Read-only: no account, no live link, under both limits. Reports an exhausted quota once."""
        now = self._clock.wall()
        async with self._reader as r:
            if not await _address_free(r, email_hash, now):
                return False
            sent = await r.signup_requests.count_since(now - WINDOW)
        allowed, report = self._quota.check(sent)
        if report:
            await report_exhausted(self._quota, self._uow, "mail:signup")
        return allowed

    async def _store(self, email: str, email_hash: str, locale: str, digest: str) -> datetime | None:
        """One write transaction: the same checks again, then the row. None if a check now fails.

        The quota can fill between the read-only check and this one: then this job reports it."""
        row_id = uuid.uuid4()
        async with self._uow as u:
            now = self._clock.wall()
            if not await _address_free(u, email_hash, now):
                return None
            allowed, report = self._quota.check(await u.signup_requests.count_since(now - WINDOW))
            if allowed:
                email_enc = self._cipher.encrypt(EncryptedColumn.SIGNUP_REQUEST_EMAIL, row_id, email)
                expires_at = now + SIGNUP_TTL
                await u.signup_requests.add(row_id, email_hash, email_enc, locale, digest, now, expires_at)
                await u.commit()
        if not allowed:
            if report:  # after the block: the audit row needs the write lock this one held
                await report_exhausted(self._quota, self._uow, "mail:signup")
            return None
        return expires_at


async def _address_free(u: UnitOfWork, email_hash: str, now: datetime) -> bool:
    """No account with this email, no live link, fewer than 3 signup mails in 24 hours."""
    if await u.parents.get_by_email_hash(email_hash) is not None:
        return False
    if await u.signup_requests.has_live(email_hash, now):
        return False
    return await u.signup_requests.count_for_email_since(email_hash, now - WINDOW) < MAILS_PER_ADDRESS_DAY


def tidy_display_name(value: str) -> str:
    """What a phone keyboard adds, undone before the strict rule (review #145): whitespace at both
    ends, and the curly apostrophe of iOS smart punctuation (``’`` → ``'``). The stored name, which
    the agent checks again (T-097), is always in the strict form."""
    return value.strip().replace("\u2019", "'")


class SignupLinkInvalid(Exception):
    """400 ``signup_link_invalid``: unknown, used, expired or malformed token, or the email got an account."""


class ConfirmSignup:
    """Create the account of a proven email and log the parent in; returns the new session."""

    def __init__(
        self,
        uow: UnitOfWork,
        reader: UnitOfWork,
        cipher: FieldCipher,
        passwords: PasswordHasher,
        ids: SessionIds,
        unknown: UnknownAccountThrottle,
        clock: Clock,
    ) -> None:
        self._uow, self._reader = uow, reader
        self._cipher, self._passwords, self._ids = cipher, passwords, ids
        self._unknown = unknown
        self._clock = clock

    async def __call__(self, token: str, password: str, account_name: str) -> LoggedIn:
        if not well_formed_token(token):
            raise SignupLinkInvalid
        digest = token_hash(token)
        async with self._reader as r:
            link = await r.signup_requests.find_live(digest, self._clock.wall())
        if link is None or link.email_enc is None:
            raise SignupLinkInvalid
        email = self._cipher.decrypt(EncryptedColumn.SIGNUP_REQUEST_EMAIL, link.id, link.email_enc)
        name = validate_display_name(tidy_display_name(account_name))  # DisplayNameError → 422
        check_new_password(password, email=email, display_name=name)  # PasswordRuleError → 422
        pw_hash = await self._passwords.hash(password)  # before the write lock (§3.3 step 8)
        return await self._create(digest, link, email, name, pw_hash)

    async def _create(self, digest: str, link: SignupLinkRecord, email: str, name: str, pw_hash: str) -> LoggedIn:
        parent_id = uuid.uuid4()
        sid, id_hash = self._ids.new()  # always fresh: no session fixation
        csrf_secret = self._ids.new_csrf_secret()
        async with self._uow as u:
            await u.begin()  # wait for the write lock first: a link must not be claimed after it expired
            now = self._clock.wall()
            if not await u.signup_requests.claim(digest, now):
                raise SignupLinkInvalid  # another confirm won, or the link expired meanwhile
            try:
                await u.parents.add(self._new_parent(parent_id, link, email, name, pw_hash))
            except EmailTaken:
                raise SignupLinkInvalid from None  # leaving the block rolls the claim back too
            # A link exists only because ``POST /auth/register`` was sent with the consent (T-123).
            consent = {"consent_accepted": True}
            await u.audit.append(
                Actor.parent(parent_id), None, "parent.registered", f"parent:{parent_id}", None, consent
            )
            expires_at = now + SESSION_TTL
            await u.sessions.add_if_hash_matches(parent_id, pw_hash, id_hash, expires_at, csrf_secret, now=now)
            await u.commit()
        self._unknown.forget(link.email_hash)  # the account has its own lock counter from now on
        return LoggedIn(sid, csrf_secret)

    def _new_parent(
        self, parent_id: uuid.UUID, link: SignupLinkRecord, email: str, name: str, pw_hash: str
    ) -> NewParent:
        """Encrypt for the new row: the AAD binds each value to ``parent:<column>:<id>`` (T-051 D1)."""
        return NewParent(
            id=parent_id,
            email_enc=self._cipher.encrypt(EncryptedColumn.PARENT_EMAIL, parent_id, email),
            email_hash=link.email_hash,
            account_name_enc=self._cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, parent_id, name),
            pw_hash=pw_hash,
            locale=link.locale,
        )
