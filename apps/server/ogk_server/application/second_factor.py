"""One check of the second factor: a TOTP code or a recovery code (spec T-099 §3.3, §3.4).

Shared by the login code step, turning TOTP off and renewing the recovery codes, so all three count
into the same counter: 5 wrong codes in a row lock the second factor for 15 minutes, whichever kind
was typed. The lock is apart from the password's; only a right code clears the counter.

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

from ogk_core.domain.clock import Clock

from ogk_server.application.login import LOCK_FOR, MAX_FAILURES, AccountLocked, seconds_until
from ogk_server.application.ports import EncryptedColumn, FieldCipher, ParentRecord, TotpCodes, UnitOfWork
from ogk_server.application.recovery_codes import is_totp, normalise_code, recovery_code_hash


class MfaCodeInvalid(Exception):
    """403 ``mfa_code_invalid``: a wrong code, or one already used."""


class SecondFactor:
    def __init__(self, totp: TotpCodes, cipher: FieldCipher, clock: Clock) -> None:
        self._totp = totp
        self._cipher = cipher
        self._clock = clock

    async def check(self, u: UnitOfWork, parent: ParentRecord, typed: str) -> None:
        """Use up the code inside the caller's write transaction, which the caller then commits.

        ``parent`` must have been read in that transaction. A wrong code is counted and committed here,
        before ``MfaCodeInvalid`` or ``AccountLocked`` is raised, so the caller must not have written yet.
        """
        now = self._clock.wall()
        if parent.totp_locked_until is not None and parent.totp_locked_until > now:
            raise AccountLocked(seconds_until(parent.totp_locked_until, now))
        if await self._use(u, parent, normalise_code(typed)):
            await u.parents.reset_totp_failures(parent.id)
            return
        locked_until = await u.parents.record_totp_failure(parent.id, now, MAX_FAILURES, LOCK_FOR)
        await u.commit()
        if locked_until is not None:
            raise AccountLocked(seconds_until(locked_until, now))
        raise MfaCodeInvalid

    async def _use(self, u: UnitOfWork, parent: ParentRecord, code: str | None) -> bool:
        if code is None or parent.totp_secret_enc is None:
            return False
        if not is_totp(code):
            return await u.recovery_codes.use(parent.id, recovery_code_hash(code))
        secret = self._cipher.decrypt(EncryptedColumn.PARENT_TOTP, parent.id, parent.totp_secret_enc)
        step = self._totp.matching_step(secret, code, self._clock.wall())
        return step is not None and await u.parents.use_totp_step(parent.id, step)
