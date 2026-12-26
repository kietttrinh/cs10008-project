"""The second step of a login: pending ticket + code → a full session (spec T-099 §2.2, §3.4).

Everything runs in one write transaction, so a password reset orders itself before or after it: a
reset deletes the pending row, and then there is nothing left to promote (spec T-085 §3.14).

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

from ogk_core.domain.clock import Clock

from ogk_server.application.login import SESSION_TTL, LoggedIn
from ogk_server.application.ports import Actor, NotFound, ParentRecord, SessionIds, SessionRecord, UnitOfWork
from ogk_server.application.second_factor import MfaCodeInvalid, SecondFactor


class MfaSessionExpired(Exception):
    """401 ``mfa_session_expired``: no pending step, or it expired, was used or was deleted by a reset."""


class LoginCodeInvalid(Exception):
    """401 ``mfa_code_invalid``: the login's answer to a wrong or already used code."""


class ConfirmLoginCode:
    def __init__(self, uow: UnitOfWork, second_factor: SecondFactor, ids: SessionIds, clock: Clock) -> None:
        self._uow = uow
        self._second_factor = second_factor
        self._ids = ids
        self._clock = clock

    async def __call__(self, ticket: str | None, code: str) -> LoggedIn:
        if not ticket:
            raise MfaSessionExpired
        id_hash = self._ids.hash(ticket)
        sid, new_id_hash = self._ids.new()  # a new id: the pending one never becomes a session id
        csrf_secret = self._ids.new_csrf_secret()
        async with self._uow as u:
            await u.begin()  # wait for the write lock first: the step must not expire while queueing
            now = self._clock.wall()
            pending = await u.sessions.get_pending(id_hash, now)
            parent = None if pending is None else await _open_account(u, pending)
            if parent is None:
                raise MfaSessionExpired
            try:
                await self._second_factor.check(u, parent, code)
            except MfaCodeInvalid:
                raise LoginCodeInvalid from None
            if not await u.sessions.promote(id_hash, new_id_hash, csrf_secret, now + SESSION_TTL, now=now):
                raise MfaSessionExpired
            await u.sessions.delete_expired_of(parent.id, now)
            await u.commit()
        return LoggedIn(sid, csrf_secret)


async def _open_account(u: UnitOfWork, pending: SessionRecord) -> ParentRecord | None:
    """The account behind the ticket; None if it is gone, being deleted (T-046) or has TOTP off now."""
    try:
        parent = await u.parents.get(Actor.parent(pending.parent_id))
    except NotFound:
        return None
    return parent if parent.totp_enabled and parent.deletion_requested_at is None else None
