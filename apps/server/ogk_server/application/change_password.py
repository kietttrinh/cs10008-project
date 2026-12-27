"""A logged-in parent replaces the password (F5, spec T-113).

Order: length of the new password → the current password (``ConfirmPassword``: the login's counter
and lock) → the other rules, only then, so a stolen session cannot test guesses of the email with
``password_same`` → Argon2id → one write transaction → the notice mail, never waited for.

The transaction checks again that the session still exists (a reset, or a change from another
session, deletes it) and that the stored hash is the one just verified (a second change from the same
session). It ends every other session, pending second steps included, and deletes the unused pairing
codes; a TOTP setup not confirmed yet is dropped. Enabled TOTP, recovery codes and device tokens stay.

Owner: SV-Server · Task: T-113
"""

from __future__ import annotations

import hmac
from datetime import datetime

from ogk_core.domain.clock import Clock

from ogk_server.application.login import NotAuthenticated, SessionContext
from ogk_server.application.mail_jobs import MailOutbox
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.password_rules import check_new_password, check_password_length
from ogk_server.application.ports import (
    Actor,
    EncryptedColumn,
    FieldCipher,
    ParentRecord,
    PasswordHasher,
    UnitOfWork,
    parent_display_name,
)
from ogk_server.application.totp_settings import ConfirmPassword, WrongPassword, live_parent
from ogk_server.application.totp_setups import TotpSetups

AUDIT_ACTION = "account.password_changed"


class ChangePassword:
    """``notices`` is ``None`` without SMTP and when the SMTP server is Gmail (spec D1): no mail then."""

    def __init__(
        self,
        uow: UnitOfWork,
        reader: UnitOfWork,
        confirm: ConfirmPassword,
        cipher: FieldCipher,
        passwords: PasswordHasher,
        notices: MailOutbox | None,
        texts: MailTexts,
        setups: TotpSetups,
        clock: Clock,
    ) -> None:
        self._uow, self._reader = uow, reader
        self._confirm = confirm
        self._cipher, self._passwords = cipher, passwords
        self._notices, self._texts = notices, texts
        self._setups = setups
        self._clock = clock

    async def __call__(self, context: SessionContext, current: str, new: str, ip: str | None) -> None:
        check_password_length(new)
        parent = context.parent
        await self._confirm(parent, current)
        email = await self._email(parent)
        check_new_password(new, email=email, display_name=parent_display_name(self._cipher, parent))
        pw_hash = await self._passwords.hash(new)  # before the write lock
        changed_at = await self._replace(context, pw_hash, ip)
        self._setups.drop(context.session.id_hash)  # a TOTP setup proven with the old password only
        if self._notices is not None:
            self._notices.post(self._texts.password_changed(email, parent.locale, changed_at), None)

    async def _email(self, parent: ParentRecord) -> str:
        async with self._reader as r:
            email_enc = await r.parents.get_email_enc(parent.id)
        if email_enc is None:  # the account was deleted meanwhile, its sessions with it
            raise NotAuthenticated
        return self._cipher.decrypt(EncryptedColumn.PARENT_EMAIL, parent.id, email_enc)

    async def _replace(self, context: SessionContext, pw_hash: str, ip: str | None) -> datetime:
        async with self._uow as u:
            parent = await live_parent(u, context)
            if not hmac.compare_digest(parent.pw_hash, context.parent.pw_hash):
                raise WrongPassword  # changed meanwhile: the password just verified is the old one
            now = self._clock.wall()
            await u.parents.set_pw_hash(parent.id, pw_hash)
            await u.sessions.delete_others_of(parent.id, context.session.id_hash)
            await u.enroll_codes.delete_unused_of_parent(parent.id, Actor.system())
            await u.audit.append(Actor.parent(parent.id), ip, AUDIT_ACTION, f"parent:{parent.id}")
            await u.commit()
        return now
