"""Deleting an account: the parent's own request and what it shares with the operator CLI (F3.4, spec T-125).

1. ``close_account``, one transaction: mark the account (no login from now on), end its sessions, pairing
   codes and live mail links, and unbind every child from every PC with a signed ``deprovision``.
2. ``EraseAccount``, many short transactions: the children with everything about them, then the parent's
   email, name, password and TOTP. It runs right after step 1; if it stops midway, the hourly job goes on.
3. The hourly job deletes the ``parent`` and ``device`` rows, ids only by then, once no PC is active
   (``retention``): a PC that was off must still get its ``deprovision``, never a bare ``401`` (T-084 D10.2).

It cannot be undone and has no waiting period (Q2).

Owner: SV-Server · Task: T-046, T-125
"""

from __future__ import annotations

import asyncio
import hmac
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.account_erasure import erase_step
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.login import SessionContext
from ogk_server.application.mail_jobs import MailOutbox
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.ports import (
    Actor,
    EncryptedColumn,
    FieldCipher,
    FieldDecryptError,
    ParentRecord,
    UnitOfWork,
)
from ogk_server.application.removals import DEPROVISIONED, finished, remove_binding, retire_device
from ogk_server.application.retention import PAUSE_SEC, RETENTION_BATCH
from ogk_server.application.second_factor import MfaCodeInvalid, SecondFactor
from ogk_server.application.totp_settings import ConfirmPassword, WrongPassword, live_parent
from ogk_server.application.totp_setups import TotpSetups

log = structlog.get_logger(__name__)

DELETION_REQUESTED = "account.deletion_requested"


@dataclass(frozen=True)
class Detached:
    """A child removed from a PC, with the first ``deprovision`` to push after the commit."""

    device_id: uuid.UUID
    child_id: uuid.UUID
    envelope: SignedEnvelope


@dataclass(frozen=True)
class ClosedAccount:
    marked_now: bool  # False: closed by an earlier call
    detached: tuple[Detached, ...]


async def close_account(
    u: UnitOfWork,
    signer: CommandSigner,
    parent_id: uuid.UUID,
    now: datetime,
    actor: Actor,
    ip: str | None,
    note: dict[str, Any] | None = None,
) -> ClosedAccount:
    """Step 1 in ``u``'s transaction. Again on a closed account it changes nothing and writes no audit row.

    A PC already idle with nothing left to do is revoked at once; the others by their ``done`` acks.
    """
    system = Actor.system()
    marked = await u.parents.mark_for_deletion(parent_id, now, system)
    await u.sessions.delete_all_of(parent_id)
    await u.enroll_codes.delete_unused_of_parent(parent_id, system)
    await u.password_resets.delete_live_for_parent(parent_id, now)
    email_hash = await u.parents.get_email_hash(parent_id, system)
    if email_hash is not None:
        await u.signup_requests.delete_live_for_email(email_hash, now)
        await u.signup_requests.forget_email(email_hash)  # an expired link still holds the address
    detached = []
    for device_id, child_id in await u.profiles.bindings_of_parent(parent_id, system):
        await u.profiles.unbind(device_id, child_id, system)
        envelope = await remove_binding(u, signer, device_id, child_id, now)
        detached.append(Detached(device_id, child_id, envelope))
    await u.history.start_clear_of_marked(parent_id, now, system)  # uploads are refused from now on
    waiting = 0
    for device in await u.devices.of_parent(parent_id, system):
        if device.status != "active":
            continue
        if await finished(u, device.id):
            await retire_device(u, device.id, DEPROVISIONED)
        else:
            waiting += 1
    if marked:
        new = {"devices": waiting, **(note or {})}
        await u.audit.append(actor, ip, DELETION_REQUESTED, f"parent:{parent_id}", new=new)
    return ClosedAccount(marked, tuple(detached))


class EraseAccount:
    """Step 2: every ``erase_step`` of one closed account, a short transaction each."""

    def __init__(self, uow: UnitOfWork, clock: Clock, batch: int = RETENTION_BATCH) -> None:
        self._uow = uow
        self._clock = clock
        self._batch = batch

    async def __call__(self, parent_id: uuid.UUID) -> bool:
        """True when done. A failure is logged and left to the hourly job: the account is closed anyway."""
        try:
            while True:
                if not await self._step(parent_id):
                    break
                await asyncio.sleep(PAUSE_SEC)  # heartbeats and uploads take the write lock in between
        except Exception as exc:  # not CancelledError
            log.error("account_erasure_deferred", parent_id=str(parent_id), error_class=type(exc).__name__)
            return False
        return True

    async def _step(self, parent_id: uuid.UUID) -> bool:
        async with self._uow as u:
            more = await erase_step(u, parent_id, self._clock.wall(), self._batch)
            await u.commit()
        return more


class DeleteAccount:
    """The logged-in parent closes the account: password, and a code when TOTP is on (step 1).

    The caller then pushes the returned commands and runs ``EraseAccount``. ``notices`` is ``None``
    without SMTP and with Gmail: no mail then (T-114 D1).
    """

    def __init__(
        self,
        uow: UnitOfWork,
        confirm: ConfirmPassword,
        second_factor: SecondFactor,
        signer: CommandSigner,
        cipher: FieldCipher,
        notices: MailOutbox | None,
        texts: MailTexts,
        setups: TotpSetups,
        clock: Clock,
    ) -> None:
        self._uow = uow
        self._confirm, self._second_factor = confirm, second_factor
        self._signer, self._cipher = signer, cipher
        self._notices, self._texts = notices, texts
        self._setups = setups
        self._clock = clock

    async def __call__(
        self, context: SessionContext, password: str, code: str | None, ip: str | None
    ) -> tuple[Detached, ...]:
        """``WrongPassword``, ``MfaCodeInvalid``, ``AccountLocked`` or ``NotAuthenticated``: nothing is deleted."""
        await self._confirm(context.parent, password)
        async with self._uow as u:
            parent = await live_parent(u, context)
            if not hmac.compare_digest(parent.pw_hash, context.parent.pw_hash):
                raise WrongPassword  # changed meanwhile: the password just verified is the old one
            if parent.totp_enabled:
                if code is None:
                    raise MfaCodeInvalid
                await self._second_factor.check(u, parent, code)
            email_enc = await u.parents.get_email_enc(parent.id)
            now = self._clock.wall()
            closed = await close_account(u, self._signer, parent.id, now, Actor.parent(parent.id), ip)
            await u.commit()
        self._setups.drop(context.session.id_hash)
        self._tell(parent, email_enc, now)
        return closed.detached

    def _tell(self, parent: ParentRecord, email_enc: str | None, now: datetime) -> None:
        """One mail, never waited for; the address is read before the erasure and kept in RAM only."""
        if self._notices is None or email_enc is None:
            return
        try:
            email = self._cipher.decrypt(EncryptedColumn.PARENT_EMAIL, parent.id, email_enc)
        except FieldDecryptError:  # the data key was lost: the account is closed all the same
            return
        self._notices.post(self._texts.account_deleted(email, parent.locale, now), None)
