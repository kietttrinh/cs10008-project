"""Turning two-step verification on and off, and new recovery codes (spec T-099 §2.1, §2.3).

Every action asks for the password again: a child at the parent's unlocked browser must not turn TOTP
on with their own phone and lock the parent out. A wrong password counts like a failed login. Turning
it off or renewing the codes also needs a code. Each write transaction first checks that the session
still exists, so a password reset (which deletes every session) stops an action already in flight.

Owner: SV-Server · Task: T-099, T-114
"""

from __future__ import annotations

from ogk_core.domain.clock import Clock

from ogk_server.application.login import (
    LOCK_FOR,
    MAX_FAILURES,
    AccountLocked,
    NotAuthenticated,
    SessionContext,
    seconds_until,
)
from ogk_server.application.ports import (
    Actor,
    EncryptedColumn,
    FieldCipher,
    ParentRecord,
    PasswordChecker,
    TotpCodes,
    UnitOfWork,
)
from ogk_server.application.recovery_codes import new_recovery_codes, recovery_code_hash
from ogk_server.application.second_factor import MfaCodeInvalid, SecondFactor
from ogk_server.application.totp_setups import TotpSetups

TOTP_ENABLED = "account.totp_enabled"
TOTP_DISABLED = "account.totp_disabled"
RECOVERY_CODES_RENEWED = "account.recovery_codes_renewed"


class WrongPassword(Exception):
    """403 ``wrong_password``: inside a session, 401 would mean "logged out"."""


class TotpAlreadyEnabled(Exception):
    """409 ``totp_already_enabled``."""


class TotpNotEnabled(Exception):
    """409 ``totp_not_enabled``: nothing to turn off or renew."""


class TotpSetupExpired(Exception):
    """409 ``totp_setup_expired``: no setup in this session, or it is older than 10 minutes."""


class ConfirmPassword:
    """The logged-in parent types the password again; wrong ones use the login's counter and lock."""

    def __init__(self, uow: UnitOfWork, passwords: PasswordChecker, clock: Clock) -> None:
        self._uow = uow
        self._passwords = passwords
        self._clock = clock

    async def __call__(self, parent: ParentRecord, password: str) -> None:
        now = self._clock.wall()
        if parent.locked_until is not None and parent.locked_until > now:
            raise AccountLocked(seconds_until(parent.locked_until, now))
        ok, _ = await self._passwords.verify(parent.pw_hash, password)  # Argon2 before any write lock
        if ok:
            await self._clear_count(parent)
            return
        async with self._uow as u:
            now = self._clock.wall()
            locked_until = await u.parents.record_failure(parent.id, now, MAX_FAILURES, LOCK_FOR)
            await u.commit()
        if locked_until is not None:
            raise AccountLocked(seconds_until(locked_until, now))
        raise WrongPassword

    async def _clear_count(self, parent: ParentRecord) -> None:
        """As at login: a lock set by parallel guesses while this one was verified still answers 423."""
        async with self._uow as u:
            await u.begin()
            now = self._clock.wall()
            current = await u.parents.get(Actor.parent(parent.id))
            if current.locked_until is not None and current.locked_until > now:
                raise AccountLocked(seconds_until(current.locked_until, now))
            await u.parents.reset_failures(parent.id)
            await u.commit()


class StartTotpSetup:
    """A new secret for this session, in RAM until a code confirms it; nothing is written."""

    def __init__(self, confirm: ConfirmPassword, totp: TotpCodes, setups: TotpSetups) -> None:
        self._confirm = confirm
        self._totp = totp
        self._setups = setups

    async def __call__(self, context: SessionContext, password: str) -> str:
        if context.parent.totp_enabled:
            raise TotpAlreadyEnabled
        await self._confirm(context.parent, password)
        secret = self._totp.new_secret()
        self._setups.put(context.session.id_hash, secret)
        return secret


class EnableTotp:
    """Confirm the secret with a code and turn TOTP on; returns the recovery codes, shown once."""

    def __init__(self, uow: UnitOfWork, totp: TotpCodes, setups: TotpSetups, cipher: FieldCipher, clock: Clock) -> None:
        self._uow = uow
        self._totp = totp
        self._setups = setups
        self._cipher = cipher
        self._clock = clock

    async def __call__(self, context: SessionContext, code: str, ip: str | None) -> list[str]:
        key = context.session.id_hash
        if context.parent.totp_enabled:
            raise TotpAlreadyEnabled
        secret = self._setups.get(key)
        if secret is None:
            raise TotpSetupExpired
        step = self._totp.matching_step(secret, code, self._clock.wall())
        if step is None:
            raise MfaCodeInvalid
        codes = new_recovery_codes()
        async with self._uow as u:
            parent = await live_parent(u, context)
            sealed = self._cipher.encrypt(EncryptedColumn.PARENT_TOTP, parent.id, secret)
            if not await u.parents.enable_totp(parent.id, sealed, step, self._clock.wall()):
                raise TotpAlreadyEnabled
            await u.recovery_codes.replace_all(parent.id, [recovery_code_hash(code) for code in codes])
            await u.sessions.delete_others_of(parent.id, key)  # sessions opened with the password only
            await _audit(u, parent, ip, TOTP_ENABLED)
            await u.commit()
        self._setups.drop(key)
        return codes


class DisableTotp:
    """Password + code → everything of the second factor is cleared; the other sessions end."""

    def __init__(self, uow: UnitOfWork, confirm: ConfirmPassword, second_factor: SecondFactor) -> None:
        self._uow = uow
        self._confirm = confirm
        self._second_factor = second_factor

    async def __call__(self, context: SessionContext, password: str, code: str, ip: str | None) -> None:
        if not context.parent.totp_enabled:
            raise TotpNotEnabled
        await self._confirm(context.parent, password)
        async with self._uow as u:
            parent = await live_parent(u, context)
            if not parent.totp_enabled:
                raise TotpNotEnabled
            await self._second_factor.check(u, parent, code)
            await clear_second_factor(u, parent)
            await u.sessions.delete_others_of(parent.id, context.session.id_hash)
            await _audit(u, parent, ip, TOTP_DISABLED)
            await u.commit()


class RenewRecoveryCodes:
    """Password + code → ten new codes; every old one stops working."""

    def __init__(self, uow: UnitOfWork, confirm: ConfirmPassword, second_factor: SecondFactor) -> None:
        self._uow = uow
        self._confirm = confirm
        self._second_factor = second_factor

    async def __call__(self, context: SessionContext, password: str, code: str, ip: str | None) -> list[str]:
        if not context.parent.totp_enabled:
            raise TotpNotEnabled
        await self._confirm(context.parent, password)
        codes = new_recovery_codes()
        async with self._uow as u:
            parent = await live_parent(u, context)
            if not parent.totp_enabled:
                raise TotpNotEnabled
            await self._second_factor.check(u, parent, code)
            await u.recovery_codes.replace_all(parent.id, [recovery_code_hash(new) for new in codes])
            await _audit(u, parent, ip, RECOVERY_CODES_RENEWED)
            await u.commit()
        return codes


async def clear_second_factor(u: UnitOfWork, parent: ParentRecord) -> None:
    """Secret, dates, counter, lock and recovery codes; also used by the operator's ``disable-totp``."""
    await u.parents.disable_totp(parent.id)
    await u.recovery_codes.replace_all(parent.id, [])


async def live_parent(u: UnitOfWork, context: SessionContext) -> ParentRecord:
    """The account as this write transaction sees it, if the session was not ended meanwhile."""
    await u.begin()
    if await u.sessions.get(context.session.id_hash) is None:
        raise NotAuthenticated
    return await u.parents.get(Actor.parent(context.parent.id))


async def _audit(u: UnitOfWork, parent: ParentRecord, ip: str | None, action: str) -> None:
    await u.audit.append(Actor.parent(parent.id), ip, action, f"parent:{parent.id}")
