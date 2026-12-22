"""Use cases of the organization's operator, run from ``tools/ogk_admin.py`` as actor ``system``.

There is no admin account (spec T-085 §3.10 item 2): the operator runs the CLI on the server as
the ``ogk`` system user (``sudo -u ogk``). Each change is audited with ``via = "cli"`` and the
Linux user who ran ``sudo`` (``operator``); the sudo log is the authoritative record. The parent
sees ``device.revoked`` on the child's audit page (NT5), without the ``operator`` name: the family
learns that the organization acted, not which employee (T-047, option C). ``account.unlocked`` and
``account.mail_limits_reset`` (target ``parent:<id>`` or ``mail:signup``) are on no page yet: the audit
page lists ``child:`` and ``device:`` rows only (review #138). No command shows children's data, emails or secrets.

Owner: SV-Server · Task: T-047, T-050, T-085
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

from ogk_core.domain.clock import Clock

from ogk_server.application.ports import Actor, ChainReport, DeviceSummary, EmailLookup, UnitOfWork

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
class AuditVerification:
    """What ``verify-audit`` found: the chain report and, if an anchor was given, whether it still holds."""

    report: ChainReport
    anchor_seq: int | None = None
    anchor_ok: bool | None = None  # None when no anchor was given
    missing_triggers: tuple[str, ...] = ()  # append-only triggers no longer installed (review #138)

    @property
    def ok(self) -> bool:
        return self.report.ok and self.anchor_ok is not False and not self.missing_triggers


class VerifyAudit:
    """Walk the whole audit chain and optionally check an anchor noted earlier (T-047, D8).

    An anchor is ``(seq, hash)`` printed by an earlier run and kept *outside* the server. It catches
    what a chain cannot see by itself: a suffix rewritten with recomputed hashes, or a cut tail.
    It also reports append-only triggers that were dropped (a writer could then edit rows again).
    Read-only, writes no audit row, and the result holds no row content: the operator gets counts,
    sequence numbers and hashes (T-085 §3.10 item 2).
    """

    def __init__(self, reader: UnitOfWork) -> None:
        self._reader = reader

    async def __call__(self, anchor: tuple[int, bytes] | None = None) -> AuditVerification:
        async with self._reader as r:
            report = await r.audit.verify_chain()
            missing = await r.audit.missing_triggers()
            if anchor is None:
                return AuditVerification(report, missing_triggers=missing)
            seq, expected = anchor
            return AuditVerification(report, seq, await r.audit.hash_of(seq) == expected, missing)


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
