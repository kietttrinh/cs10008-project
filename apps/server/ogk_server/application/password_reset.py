"""Password reset by email (F5, spec T-085 §3.11–§3.14, §3.18).

``RequestPasswordReset`` is the background job of ``POST /auth/password-reset/request``: the
handler only queued it and already answered 202. It looks everything up **read-only** first (an
account with this email that login accepts, a live link, 20 links for this account in 24 hours, the
server-wide quota), so an unknown email never takes the SQLite write lock. Then one write
transaction repeats the checks and stores ``SHA-256(token)``; only then is the mail handed over, to
the account's stored address (``email_enc`` decrypted, never the typed spelling: the address mailed
is the address of the account found, review #145 round 2), in the parent's locale, through the
outbox (no SMTP wait in the job, sec-review L1).
A live link is never replaced: anyone may know the email.

An account marked for deletion (``deletion_requested_at``, T-046 D8) gets no link and its links are
refused, both before and inside the write transaction: phase 1 may commit in between.

``ConfirmPasswordReset`` (``POST /auth/password-reset/confirm``): token shape → read-only lookup of
the link and its account → password rules against that account's email and display name →
Argon2id (worker thread, shared limiter) → one write transaction that claims the token, replaces
``pw_hash``, clears the password lockout, deletes every session of the parent (a login in flight
then fails its compare-and-set) and the unused pairing codes of its children, and appends the audit
row with the IP. TOTP and device tokens are left alone (§3.14). The "password changed" notice (no
link) goes to the outbox, so a slow SMTP server never holds the response. The parent is not logged in.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from ogk_core.domain.clock import Clock

from ogk_server.application.email_links import build_link, new_token, token_hash, well_formed_token
from ogk_server.application.mail_jobs import MailOutbox, MailQuota, report_exhausted
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.password_rules import check_new_password
from ogk_server.application.ports import (
    Actor,
    EmailLookup,
    EncryptedColumn,
    FieldCipher,
    NotFound,
    ParentRecord,
    PasswordHasher,
    UnitOfWork,
    parent_display_name,
)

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

    async def __call__(self, email: str) -> None:
        found = await self._may_send(self._emails.hash(email))
        if found is None:
            return
        parent, email_enc = found
        token, digest = new_token()
        expires_at = await self._store(parent.id, digest)
        if expires_at is None:
            return
        link = build_link(self._origin, RESET_PATH, token)
        minutes = int(RESET_TTL.total_seconds() // 60)
        stored = self._cipher.decrypt(EncryptedColumn.PARENT_EMAIL, parent.id, email_enc)
        self._outbox.post(
            self._texts.reset(stored, parent.locale, link, minutes=minutes), expires_at
        )  # no SMTP wait (L1)

    async def _may_send(self, email_hash: str) -> tuple[ParentRecord, str] | None:
        """Read-only: the account and its ``email_enc``, if it may get a link now. Reports an exhausted
        quota once."""
        now = self._clock.wall()
        async with self._reader as r:
            parent = await r.parents.get_by_email_hash(email_hash)
            if parent is None or parent.role != "parent" or parent.deletion_requested_at is not None:
                return None
            if not await _account_free(r, parent.id, now):
                return None
            email_enc = await r.parents.get_email_enc(parent.id)
            sent = await r.password_resets.count_since(now - WINDOW)
        allowed, report = self._quota.check(sent)
        if report:
            await report_exhausted(self._quota, self._uow, "mail:reset")
        return (parent, email_enc) if allowed and email_enc is not None else None

    async def _store(self, parent_id: uuid.UUID, digest: str) -> datetime | None:
        """One write transaction: the same checks again, then the row. None if a check now fails.

        The quota can fill between the read-only check and this one: then this job reports it."""
        async with self._uow as u:
            now = self._clock.wall()
            if await _open_account(u, parent_id) is None or not await _account_free(u, parent_id, now):
                return None
            allowed, report = self._quota.check(await u.password_resets.count_since(now - WINDOW))
            if allowed:
                expires_at = now + RESET_TTL
                await u.password_resets.add(parent_id, digest, now, expires_at)
                await u.commit()
        if not allowed:
            if report:  # after the block: the audit row needs the write lock this one held
                await report_exhausted(self._quota, self._uow, "mail:reset")
            return None
        return expires_at


async def _open_account(u: UnitOfWork, parent_id: uuid.UUID) -> ParentRecord | None:
    """The account, or None if it is gone or marked for deletion (T-046 D8)."""
    try:
        parent = await u.parents.get(Actor.parent(parent_id))  # the link stands for the parent
    except NotFound:
        return None
    return parent if parent.deletion_requested_at is None else None


async def _account_free(u: UnitOfWork, parent_id: uuid.UUID, now: datetime) -> bool:
    """No live link, fewer than 20 reset links in 24 hours."""
    if await u.password_resets.has_live(parent_id, now):
        return False
    return await u.password_resets.count_for_parent_since(parent_id, now - WINDOW) < MAILS_PER_ACCOUNT_DAY


class ResetLinkInvalid(Exception):
    """400 ``reset_link_invalid``: unknown, used, expired or malformed token, or the account is gone
    or marked for deletion."""


class ConfirmPasswordReset:
    """Replace the password of the account a live reset link belongs to (returns nothing: no login)."""

    def __init__(
        self,
        uow: UnitOfWork,
        reader: UnitOfWork,
        cipher: FieldCipher,
        passwords: PasswordHasher,
        outbox: MailOutbox,
        texts: MailTexts,
        clock: Clock,
    ) -> None:
        self._uow, self._reader = uow, reader
        self._cipher, self._passwords = cipher, passwords
        self._outbox, self._texts = outbox, texts
        self._clock = clock

    async def __call__(self, token: str, new_password: str, ip: str | None) -> None:
        if not well_formed_token(token):
            raise ResetLinkInvalid
        digest = token_hash(token)
        parent, email = await self._lookup(digest)
        name = parent_display_name(self._cipher, parent)
        check_new_password(new_password, email=email, display_name=name)  # PasswordRuleError → 422
        pw_hash = await self._passwords.hash(new_password)  # before the write lock (§3.14 step 8)
        changed_at = await self._replace(digest, parent.id, pw_hash, ip)
        mail = self._texts.password_changed(email, parent.locale, changed_at)
        self._outbox.post(mail, None)

    async def _lookup(self, digest: str) -> tuple[ParentRecord, str]:
        """Read-only: the live link's account and its email, or ``ResetLinkInvalid``."""
        async with self._reader as r:
            link = await r.password_resets.find_live(digest, self._clock.wall())
            if link is None:
                raise ResetLinkInvalid
            parent = await _open_account(r, link.parent_id)
            if parent is None:
                raise ResetLinkInvalid
            email_enc = await r.parents.get_email_enc(parent.id)
        if email_enc is None:
            raise ResetLinkInvalid
        return parent, self._cipher.decrypt(EncryptedColumn.PARENT_EMAIL, parent.id, email_enc)

    async def _replace(self, digest: str, parent_id: uuid.UUID, pw_hash: str, ip: str | None) -> datetime:
        async with self._uow as u:
            await u.begin()  # wait for the write lock first: a link must not be claimed after it expired
            now = self._clock.wall()
            if await _open_account(u, parent_id) is None:
                raise ResetLinkInvalid  # phase 1 of an account deletion committed meanwhile
            if not await u.password_resets.claim(digest, now):
                raise ResetLinkInvalid  # another confirm won, or the link expired meanwhile
            await u.parents.set_pw_hash(parent_id, pw_hash)
            await u.parents.reset_failures(parent_id)  # the password lockout only; TOTP's stays (T-099)
            await u.sessions.delete_all_of(parent_id)
            await u.enroll_codes.delete_unused_of_parent(parent_id, Actor.system())
            await u.audit.append(Actor.parent(parent_id), ip, "parent.password_reset", f"parent:{parent_id}")
            await u.commit()
        return now
