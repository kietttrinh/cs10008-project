"""Use cases of the organization's operator, run from ``tools/ogk_admin.py`` as actor ``system``.

There is no admin account (spec T-085 §3.10 item 2): the operator runs the CLI on the server as
the ``ogk`` system user (``sudo -u ogk``). Each change is audited with ``via = "cli"`` and the
Linux user who ran ``sudo`` (``operator``); the sudo log is the authoritative record. The parent
sees ``device.revoked`` on the child's audit page (NT5), without the ``operator`` name: the family
learns that the organization acted, not which employee (T-047, option C). ``account.unlocked`` and
``account.mail_limits_reset`` (target ``parent:<id>`` or ``mail:signup``) are on no page yet: the audit
page lists ``child:`` and ``device:`` rows only (review #138). No command shows children's data, emails or secrets.

``delete-account`` (T-046, T-085 §3.10 item 2) runs the steps of ``account_deletion``, like the parent's
own request (T-125): close the account, erase the family's data, and leave a record of ids only until
every PC has cleaned up, so none has to guess from an ambiguous ``401`` (T-084 Rule 2).

Owner: SV-Server · Task: T-046, T-047, T-050, T-085, T-125
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import date, timedelta

from ogk_core.domain.clock import Clock

from ogk_server.application.account_deletion import EraseAccount, close_account
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.ports import (
    Actor,
    ChainReport,
    DeviceSummary,
    EmailLookup,
    EncryptedColumn,
    FieldCipher,
    FieldDecryptError,
    MailSender,
    UnitOfWork,
)
from ogk_server.application.totp_settings import TOTP_DISABLED, clear_second_factor

_LINUX_USER = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def operator_note(sudo_user: str | None) -> dict[str, str | None]:
    """The audit ``new`` value of an operator action; an odd ``SUDO_USER`` is recorded as None."""
    operator = sudo_user if sudo_user is not None and _LINUX_USER.fullmatch(sudo_user) else None
    return {"via": "cli", "operator": operator}


class ListDevices:
    """id, status and ``last_seen`` of every device, nothing else."""

    def __init__(self, reader: UnitOfWork) -> None:
        self._reader = reader

    async def __call__(self) -> list[DeviceSummary]:
        async with self._reader as r:
            return await r.devices.list_all(Actor.system())


class RevokeDevice:
    """Revoke one device and delete its refresh tokens: it must pair again (04 §5.3).

    The CLI is another process: it cannot evict the device from the server's in-memory
    ``DeviceStatusCache``. Refresh fails at once (tokens deleted); a current access token still
    passes until that cache entry expires, at most its 30 s TTL (04 §5.3 "30 s cache").
    """

    def __init__(self, uow: UnitOfWork, sudo_user: str | None) -> None:
        self._uow = uow
        self._note = operator_note(sudo_user)

    async def __call__(self, device_id: uuid.UUID) -> bool:
        """True if the device was active and is now revoked; False if unknown or already revoked."""
        async with self._uow as u:
            if not await u.devices.revoke(device_id, Actor.system()):
                return False
            await u.refresh_tokens.delete_of_device(device_id)
            await u.audit.append(Actor.system(), None, "device.revoked", f"device:{device_id}", new=self._note)
            await u.commit()
        return True


class UnlockParent:
    """Clear the failed-login lock of one account and nothing else.

    No TOTP state, no session, no device; it never unlocks a child's PC. An unknown email writes
    nothing, and the caller prints the same line, so the CLI does not confirm who has an account.
    """

    def __init__(self, uow: UnitOfWork, emails: EmailLookup, sudo_user: str | None) -> None:
        self._uow = uow
        self._emails = emails
        self._note = operator_note(sudo_user)

    async def __call__(self, email: str) -> None:
        async with self._uow as u:
            parent = await u.parents.get_by_email_hash(self._emails.hash(email))
            if parent is None:
                return
            await u.parents.unlock(parent.id, Actor.system())
            await u.audit.append(Actor.system(), None, "account.unlocked", f"parent:{parent.id}", new=self._note)
            await u.commit()


@dataclass(frozen=True)
class TotpDisabled:
    disabled: bool  # False: unknown email or TOTP already off, and nothing was written
    mailed: bool = False


class OperatorDisableTotp:
    """For a parent who lost both the phone and the recovery codes (spec T-085 §3.10 item 2, T-099).

    Clears the second factor and ends every session and pending step; the password stays. The parent
    gets a mail, so someone who did not ask for it learns at once. The mail comes after the commit and
    its failure changes nothing: the operator is told. The operator checks who is asking first, never
    by email alone.
    """

    def __init__(
        self,
        uow: UnitOfWork,
        emails: EmailLookup,
        cipher: FieldCipher,
        mailer: MailSender | None,
        texts: MailTexts,
        clock: Clock,
        sudo_user: str | None,
    ) -> None:
        self._uow = uow
        self._emails = emails
        self._cipher = cipher
        self._mailer = mailer
        self._texts = texts
        self._clock = clock
        self._note = operator_note(sudo_user)

    async def __call__(self, email: str) -> TotpDisabled:
        async with self._uow as u:
            parent = await u.parents.get_by_email_hash(self._emails.hash(email))
            if parent is None or not parent.totp_enabled:
                return TotpDisabled(False)
            await clear_second_factor(u, parent)
            await u.sessions.delete_all_of(parent.id)
            await u.audit.append(Actor.system(), None, TOTP_DISABLED, f"parent:{parent.id}", new=self._note)
            email_enc = await u.parents.get_email_enc(parent.id)
            now = self._clock.wall()
            await u.commit()
        if self._mailer is None or email_enc is None:
            return TotpDisabled(True)
        try:
            stored = self._cipher.decrypt(EncryptedColumn.PARENT_EMAIL, parent.id, email_enc)
        except FieldDecryptError:  # the data key was lost: the command must still work (spec T-099 §8)
            return TotpDisabled(True)
        return TotpDisabled(True, await self._mailer.send(self._texts.totp_disabled(stored, parent.locale, now), None))


@dataclass(frozen=True)
class DeletionStatus:
    """What ``delete-account`` may print: counts and device ids, never a name, a host name or an email."""

    found: bool  # an account with this email exists
    children: int = 0
    devices: int = 0  # every device of the family, revoked ones included
    waiting: tuple[uuid.UUID, ...] = ()  # devices still active: phase 2 waits for them
    requested: bool = False  # the account is marked for deletion (by this call or an earlier one)
    marked_now: bool = False  # this call closed the account
    erased: bool = False  # the family's data is gone; False after ``confirm``: the hourly job finishes it

    @property
    def nothing_to_do(self) -> bool:
        """Unknown, or marked earlier with no device left: the same line either way (spec T-046 §2)."""
        return not self.found or (self.requested and not self.marked_now and not self.waiting)


class RequestAccountDeletion:
    """``delete-account``; with ``confirm=False`` a dry run that only counts (spec T-046 §2, T-125 §3 A).

    The same steps as the parent's own request: ``close_account`` in one transaction, audited once, then
    ``EraseAccount``. After the erasure the email finds no account any more, so the first run is the one that
    names the devices still active (``list-devices`` shows their state later). Run again after an erasure that
    stopped midway it goes on; the server's hourly job does so too. The CLI process cannot push over the
    server's WebSockets: each PC gets its ``deprovision`` at its next heartbeat (about a minute).
    """

    def __init__(
        self,
        uow: UnitOfWork,
        signer: CommandSigner,
        emails: EmailLookup,
        clock: Clock,
        sudo_user: str | None,
        erase: EraseAccount | None = None,
    ) -> None:
        self._uow = uow
        self._signer = signer
        self._emails = emails
        self._clock = clock
        self._note = operator_note(sudo_user)
        self._erase = erase or EraseAccount(uow, clock)

    async def __call__(self, email: str, confirm: bool) -> DeletionStatus:
        system = Actor.system()
        async with self._uow as u:
            parent = await u.parents.get_by_email_hash(self._emails.hash(email))
            if parent is None:
                return DeletionStatus(found=False)
            requested, marked = parent.deletion_requested_at is not None, False
            children = await u.parents.count_children(parent.id, system)
            if confirm:
                now = self._clock.wall()
                marked = (await close_account(u, self._signer, parent.id, now, system, None, self._note)).marked_now
                requested = True
            devices = await u.devices.of_parent(parent.id, system)
            if confirm:
                await u.commit()
        waiting = tuple(d.id for d in devices if d.status == "active")
        erased = await self._erase(parent.id) if confirm else False
        return DeletionStatus(True, children, len(devices), waiting, requested, marked, erased)


# The trigger lets a row be deleted only once it is older than 364 days (T-046 D3): an anchor noted more
# recently than that cannot have lost its row to retention, whatever the database itself claims.
ANCHOR_PRUNABLE_AFTER = timedelta(days=364)


@dataclass(frozen=True)
class AuditAnchor:
    """``SEQ:HASH[:DATE]`` kept outside the server; ``noted_on`` is the server's UTC date when it was noted."""

    seq: int
    hash: bytes
    noted_on: date | None = None


@dataclass(frozen=True)
class AuditVerification:
    """What ``verify-audit`` found: the chain report and, if an anchor was given, whether it still holds."""

    report: ChainReport
    anchor_seq: int | None = None
    anchor_ok: bool | None = None  # None when no anchor was given, or when retention deleted its row
    missing_triggers: tuple[str, ...] = ()  # append-only triggers no longer installed (review #138)
    anchor_pruned: bool = False  # the anchor's row is older than the 1-year retention and was deleted (T-046)
    today: date | None = None  # the server's UTC date: the operator notes ``seq:hash:today``

    @property
    def ok(self) -> bool:
        return self.report.ok and self.anchor_ok is not False and not self.missing_triggers


class VerifyAudit:
    """Walk the whole audit chain and optionally check an anchor noted earlier (T-047, D8).

    An anchor is ``(seq, hash)`` printed by an earlier run and kept *outside* the server. It catches
    what a chain cannot see by itself: a suffix rewritten with recomputed hashes, or a cut tail.
    It also reports append-only triggers that were dropped (a writer could then edit rows again). An
    anchor whose row the 1-year retention deleted is reported as pruned, not as a mismatch (T-046 D3):
    the chain's start is then checked against the ``audit.retention_pruned`` row instead. "Pruned" rests
    on the date noted with the anchor, outside the server, never on that row alone: someone who can drop
    the triggers could forge it (security review M2). Without a date, or with one younger than 364 days,
    a missing anchor row is a mismatch.
    Read-only, writes no audit row, and the result holds no row content: the operator gets counts,
    sequence numbers and hashes (T-085 §3.10 item 2).
    """

    def __init__(self, reader: UnitOfWork, clock: Clock) -> None:
        self._reader = reader
        self._clock = clock

    async def __call__(self, anchor: AuditAnchor | None = None) -> AuditVerification:
        today = self._clock.wall().date()
        async with self._reader as r:
            report = await r.audit.verify_chain()
            missing = await r.audit.missing_triggers()
            if anchor is None:
                return AuditVerification(report, missing_triggers=missing, today=today)
            stored = await r.audit.hash_of(anchor.seq)
            if stored is None and await self._prunable(r, anchor, today):  # gone by retention, not by tampering
                return AuditVerification(report, anchor.seq, None, missing, anchor_pruned=True, today=today)
            return AuditVerification(report, anchor.seq, stored == anchor.hash, missing, today=today)

    @staticmethod
    async def _prunable(r: UnitOfWork, anchor: AuditAnchor, today: date) -> bool:
        if anchor.noted_on is None or anchor.noted_on >= today - ANCHOR_PRUNABLE_AFTER:
            return False
        pruned = await r.audit.latest_prune()
        return pruned is not None and anchor.seq <= pruned[0]


class ResetMailLimits:
    """Let one address get mail again: delete its used and expired link rows (spec T-085 §2.3, D7, D8).

    With an account, its ``password_reset`` rows go (the per-account 20/day count); without one, the
    address's ``signup_request`` rows (the 3/day count). A live link stays, and no link or mail is
    made. One audit row either way (target ``parent:<id>`` or ``mail:signup``, never the email), and
    the caller prints the same line, so the CLI does not confirm who has an account.
    """

    def __init__(self, uow: UnitOfWork, emails: EmailLookup, clock: Clock, sudo_user: str | None) -> None:
        self._uow = uow
        self._emails = emails
        self._clock = clock
        self._note = operator_note(sudo_user)

    async def __call__(self, email: str) -> None:
        email_hash = self._emails.hash(email)
        async with self._uow as u:
            now = self._clock.wall()
            parent = await u.parents.get_by_email_hash(email_hash)
            if parent is not None:
                await u.password_resets.delete_spent_for_parent(parent.id, now)
                target = f"parent:{parent.id}"
            else:
                await u.signup_requests.delete_spent_for_email(email_hash, now)
                target = "mail:signup"
            await u.audit.append(Actor.system(), None, "account.mail_limits_reset", target, new=self._note)
            await u.commit()
