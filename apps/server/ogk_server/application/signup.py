"""Parent signup that proves the email first (F5, spec T-085 §3.2–§3.4, §3.18).

``RequestSignup`` is the background job of ``POST /auth/register``: the handler only queued it and
already answered 202. It first looks everything up **read-only** (an account with this email, a
live link, 3 mails to this address in 24 hours, the server-wide quota), so requests that cannot get
a mail never take the SQLite write lock. Then one write transaction repeats the checks, stores the
row (``SHA-256(token)`` and the encrypted email) and commits; only then is the mail handed over.
No "you already have an account" mail is ever sent.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from ogk_core.domain.clock import Clock

from ogk_server.application.email_links import build_link, new_token
from ogk_server.application.emails import normalise_email
from ogk_server.application.mail_jobs import MailQuota
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.ports import (
    Actor,
    EmailLookup,
    EncryptedColumn,
    FieldCipher,
    MailSender,
    UnitOfWork,
)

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
        mailer: MailSender,
        texts: MailTexts,
        quota: MailQuota,
        clock: Clock,
        public_origin: str,
    ) -> None:
        self._uow, self._reader = uow, reader
        self._emails, self._cipher = emails, cipher
        self._mailer, self._texts, self._quota = mailer, texts, quota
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
        await self._mailer.send(self._texts.signup(email, locale, link, minutes=minutes), not_after=expires_at)

    async def _may_send(self, email_hash: str) -> bool:
        """Read-only: no account, no live link, under both limits. Reports an exhausted quota once."""
        now = self._clock.wall()
        async with self._reader as r:
            if not await _address_free(r, email_hash, now):
                return False
            sent = await r.signup_requests.count_since(now - WINDOW)
        allowed, report = self._quota.check(sent)
        if report:
            await self._report_quota()
        return allowed

    async def _store(self, email: str, email_hash: str, locale: str, digest: str) -> datetime | None:
        """One write transaction: the same checks again, then the row. None if a check now fails."""
        row_id = uuid.uuid4()
        async with self._uow as u:
            now = self._clock.wall()
            if not await _address_free(u, email_hash, now):
                return None
            if not self._quota.check(await u.signup_requests.count_since(now - WINDOW))[0]:
                return None
            email_enc = self._cipher.encrypt(EncryptedColumn.SIGNUP_REQUEST_EMAIL, row_id, email)
            expires_at = now + SIGNUP_TTL
            await u.signup_requests.add(row_id, email_hash, email_enc, locale, digest, now, expires_at)
            await u.commit()
        return expires_at

    async def _report_quota(self) -> None:
        async with self._uow as u:
            await u.audit.append(Actor.system(), None, "mail.quota_exhausted", "mail:signup")
            await u.commit()


async def _address_free(u: UnitOfWork, email_hash: str, now: datetime) -> bool:
    """No account with this email, no live link, fewer than 3 signup mails in 24 hours."""
    if await u.parents.get_by_email_hash(email_hash) is not None:
        return False
    if await u.signup_requests.has_live(email_hash, now):
        return False
    return await u.signup_requests.count_for_email_since(email_hash, now - WINDOW) < MAILS_PER_ADDRESS_DAY
