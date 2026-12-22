"""Password reset by email (F5, spec T-085 §3.11–§3.14, §3.18).

``RequestPasswordReset`` is the background job of ``POST /auth/password-reset/request``: the
handler only queued it and already answered 202. It looks everything up **read-only** first (an
account with this email that login accepts, a live link, 20 links for this account in 24 hours, the
server-wide quota), so an unknown email never takes the SQLite write lock. Then one write
transaction repeats the checks and stores ``SHA-256(token)``; only then is the mail handed over, to
the normalised address that was typed (same HMAC as the stored one, so ``email_enc`` is not
decrypted), in the parent's locale. A live link is never replaced: anyone may know the email.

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
from ogk_server.application.ports import Actor, EmailLookup, MailSender, ParentRecord, UnitOfWork

RESET_TTL = timedelta(minutes=5)
RESET_PATH = "/reset-password"
MAILS_PER_ACCOUNT_DAY = 20
WINDOW = timedelta(hours=24)


class RequestPasswordReset:
    """Background job: maybe store a reset link for the account of ``email`` and mail it (never raises)."""

    def __init__(
        self,
        uow: UnitOfWork,
        reader: UnitOfWork,
        emails: EmailLookup,
        mailer: MailSender,
        texts: MailTexts,
        quota: MailQuota,
        clock: Clock,
        public_origin: str,
    ) -> None:
        self._uow, self._reader = uow, reader
        self._emails = emails
        self._mailer, self._texts, self._quota = mailer, texts, quota
        self._clock = clock
        self._origin = public_origin

    async def __call__(self, email: str) -> None:
        email = normalise_email(email)
        parent = await self._may_send(self._emails.hash(email))
        if parent is None:
            return
        token, digest = new_token()
        expires_at = await self._store(parent.id, digest)
        if expires_at is None:
            return
        link = build_link(self._origin, RESET_PATH, token)
        minutes = int(RESET_TTL.total_seconds() // 60)
        await self._mailer.send(self._texts.reset(email, parent.locale, link, minutes=minutes), not_after=expires_at)

    async def _may_send(self, email_hash: str) -> ParentRecord | None:
        """Read-only: the account, if it may get a link now. Reports an exhausted quota once."""
        now = self._clock.wall()
        async with self._reader as r:
            parent = await r.parents.get_by_email_hash(email_hash)
            if parent is None or parent.role != "parent" or not await _account_free(r, parent.id, now):
                return None
            sent = await r.password_resets.count_since(now - WINDOW)
        allowed, report = self._quota.check(sent)
        if report:
            await self._report_quota()
        return parent if allowed else None

    async def _store(self, parent_id: uuid.UUID, digest: str) -> datetime | None:
        """One write transaction: the same checks again, then the row. None if a check now fails."""
        async with self._uow as u:
            now = self._clock.wall()
            if not await _account_free(u, parent_id, now):
                return None
            if not self._quota.check(await u.password_resets.count_since(now - WINDOW))[0]:
                return None
            expires_at = now + RESET_TTL
            await u.password_resets.add(parent_id, digest, now, expires_at)
            await u.commit()
        return expires_at

    async def _report_quota(self) -> None:
        async with self._uow as u:
            await u.audit.append(Actor.system(), None, "mail.quota_exhausted", "mail:reset")
            await u.commit()


async def _account_free(u: UnitOfWork, parent_id: uuid.UUID, now: datetime) -> bool:
    """No live link, fewer than 20 reset links in 24 hours."""
    if await u.password_resets.has_live(parent_id, now):
        return False
    return await u.password_resets.count_for_parent_since(parent_id, now - WINDOW) < MAILS_PER_ACCOUNT_DAY
