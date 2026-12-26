"""Parent login, session lookup and logout (F5, 04 §5.1–§5.2, spec T-050 §3).

``PasswordLogin`` order (cheap refusals never pay for Argon2 or the write lock; the IP limit, the
pre-session CSRF token and validation already ran in the route): lock check (account or
unknown-email throttle) → read-only lookup by ``email_hash`` → Argon2 verify in a worker thread
(dummy when there is no usable account) → failure: one atomic ``record_failure``; success: one
write transaction that inserts the session (with TOTP on: a pending step of 5 minutes that opens
nothing until ``ConfirmLoginCode`` accepts a code, T-099) only if ``pw_hash`` is unchanged (compare-and-set) and
the account is not locked, clears the counter, stores a rehash and drops expired sessions.

The lock is read before Argon2 only to skip the work; it is enforced again in the write. Guesses
that passed the first check together (a burst) all get 423 once a parallel guess has set the lock,
right or wrong, so the burst learns nothing; the failure that sets the lock answers 423 too.

Unknown email, wrong password and a role other than ``parent`` give the same ``InvalidCredentials``
after the same Argon2 work, so status, body and timing do not reveal whether an account exists.

Owner: SV-Server · Task: T-046, T-050, T-099
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import NoReturn

from ogk_core.domain.clock import Clock

from ogk_server.application.ports import (
    Actor,
    EmailLookup,
    NotFound,
    ParentRecord,
    PasswordChecker,
    SessionIds,
    SessionRecord,
    UnitOfWork,
)
from ogk_server.application.throttle import UnknownAccountThrottle

MAX_FAILURES = 5  # 04 §5.2
LOCK_FOR = timedelta(minutes=15)
MFA_TTL = timedelta(minutes=5)  # how long the code step waits (spec T-099 AC5)
SESSION_TTL = timedelta(hours=12)  # absolute lifetime (03 §3.4), checked server-side


class InvalidCredentials(Exception):
    """401 ``invalid_credentials``: wrong password, unknown email or an account that may not log in."""


class AccountLocked(Exception):
    """423 ``account_locked``; ``retry_after`` seconds until the lock ends."""

    def __init__(self, retry_after: int) -> None:
        super().__init__("account_locked")
        self.retry_after = retry_after


class NotAuthenticated(Exception):
    """401 ``not_authenticated``: no session cookie, an unknown one, or an expired one."""


@dataclass(frozen=True)
class LoggedIn:
    sid: str = field(repr=False)  # goes into the cookie only
    csrf_secret: str = field(repr=False)


@dataclass(frozen=True)
class MfaRequired:
    """The password was right and TOTP is on: ``ticket`` goes into the pending cookie, never a session."""

    ticket: str = field(repr=False)


LoginResult = LoggedIn | MfaRequired


def new_unknown_account_throttle(clock: Clock) -> UnknownAccountThrottle:
    """The throttle with the same limits as a real account (5 failures → 15 minutes)."""
    return UnknownAccountThrottle(clock, MAX_FAILURES, LOCK_FOR.total_seconds())


class PasswordLogin:
    def __init__(
        self,
        uow: UnitOfWork,
        reader: UnitOfWork,
        passwords: PasswordChecker,
        emails: EmailLookup,
        ids: SessionIds,
        unknown: UnknownAccountThrottle,
        clock: Clock,
    ) -> None:
        self._uow, self._reader = uow, reader
        self._passwords, self._emails, self._ids = passwords, emails, ids
        self._unknown = unknown
        self._clock = clock

    async def __call__(self, email: str, password: str) -> LoginResult:
        email_hash = self._emails.hash(email)
        if wait := self._unknown.locked_for(email_hash):
            raise AccountLocked(wait)
        async with self._reader as r:
            parent = await r.parents.get_by_email_hash(email_hash)
        now = self._clock.wall()
        if parent is not None and parent.locked_until is not None and parent.locked_until > now:
            raise AccountLocked(seconds_until(parent.locked_until, now))
        if parent is None or parent.role != "parent":
            await self._passwords.verify_dummy(password)
            if wait := self._unknown.record_failure(email_hash):
                raise AccountLocked(wait)
            raise InvalidCredentials
        ok, new_hash = await self._passwords.verify(parent.pw_hash, password)
        if not ok:
            await self._record_failure(parent)  # 423 once the account is locked, this failure included
            raise InvalidCredentials
        if parent.deletion_requested_at is not None:  # the operator is deleting it (T-046): a wrong password
            raise InvalidCredentials
        sid, csrf_secret = await self._open_session(parent, new_hash)
        return MfaRequired(sid) if parent.totp_enabled else LoggedIn(sid, csrf_secret)

    async def _record_failure(self, parent: ParentRecord) -> None:
        async with self._uow as u:
            now = self._clock.wall()
            locked_until = await u.parents.record_failure(parent.id, now, MAX_FAILURES, LOCK_FOR)
            await u.commit()
        if locked_until is not None:  # set now, or by a parallel guess while this one was verified
            raise AccountLocked(seconds_until(locked_until, now))

    async def _open_session(self, parent: ParentRecord, new_hash: str | None) -> tuple[str, str]:
        """A full session, or the pending second step when TOTP is on (same table, ``mfa_pending``)."""
        sid, id_hash = self._ids.new()  # always fresh: a cookie the browser sent is never adopted
        csrf_secret = self._ids.new_csrf_secret()
        pending = parent.totp_enabled
        async with self._uow as u:
            now = self._clock.wall()
            added = await u.sessions.add_if_hash_matches(
                parent.id,
                parent.pw_hash,
                id_hash,
                now + (MFA_TTL if pending else SESSION_TTL),
                csrf_secret,
                now=now,
                mfa_pending=pending,
            )
            if not added:
                await self._refuse(u, parent.id, now)
            await u.parents.reset_failures(parent.id)
            if new_hash is not None:
                await u.parents.set_pw_hash(parent.id, new_hash)
            await u.sessions.delete_expired_of(parent.id, now)
            await u.commit()
        return sid, csrf_secret

    @staticmethod
    async def _refuse(u: UnitOfWork, parent_id: uuid.UUID, now: datetime) -> NoReturn:
        """Why the insert was refused, read in the same transaction: a lock set by a parallel guess
        (423, as for a wrong guess, so a burst cannot tell right from wrong) or a password reset (401)."""
        current = await u.parents.get(Actor.parent(parent_id))
        if current.locked_until is not None and current.locked_until > now:
            raise AccountLocked(seconds_until(current.locked_until, now))
        # the password changed since it was verified (spec T-085 §3.14), or TOTP was turned on or off (T-099)
        raise InvalidCredentials


def seconds_until(moment: datetime, now: datetime) -> int:
    return max(1, math.ceil((moment - now).total_seconds()))


@dataclass(frozen=True)
class SessionContext:
    """The logged-in parent and their session, for the session dependency (actor + CSRF)."""

    parent: ParentRecord
    session: SessionRecord


class CurrentSession:
    """Session cookie → session row (not expired) → account with role ``parent``; else ``NotAuthenticated``."""

    def __init__(self, uow: UnitOfWork, reader: UnitOfWork, ids: SessionIds, clock: Clock) -> None:
        self._uow, self._reader = uow, reader
        self._ids = ids
        self._clock = clock

    async def __call__(self, sid: str | None) -> SessionContext:
        if not sid:
            raise NotAuthenticated
        id_hash = self._ids.hash(sid)
        async with self._reader as r:
            session = await r.sessions.get(id_hash)
            if session is None:
                raise NotAuthenticated
            if session.expires_at <= self._clock.wall():
                parent = None
            else:  # the session row is the credential: it establishes who the actor is
                parent = await _account(r, session.parent_id)
        if session.expires_at <= self._clock.wall():
            await self._delete(id_hash)
            raise NotAuthenticated
        if parent is None or parent.role != "parent" or parent.deletion_requested_at is not None:
            raise NotAuthenticated
        return SessionContext(parent, session)

    async def _delete(self, id_hash: str) -> None:
        async with self._uow as u:
            await u.sessions.delete(id_hash)
            await u.commit()


async def _account(uow: UnitOfWork, parent_id: uuid.UUID) -> ParentRecord | None:
    try:
        return await uow.parents.get(Actor.parent(parent_id))
    except NotFound:
        return None


class Logout:
    """Delete the session server-side, so the cookie is useless even if the browser keeps it."""

    def __init__(self, uow: UnitOfWork, ids: SessionIds) -> None:
        self._uow = uow
        self._ids = ids

    async def __call__(self, sid: str) -> None:
        async with self._uow as u:
            await u.sessions.delete(self._ids.hash(sid))
            await u.commit()
