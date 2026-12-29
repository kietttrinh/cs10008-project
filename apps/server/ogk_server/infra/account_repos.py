"""SQLAlchemy adapters for parent accounts, dashboard sessions and mail links (spec T-050 §3, T-085).

Login runs before an actor exists, so the account is found by ``email_hash`` and the login
writes take the id it found. Everything that must not race is one statement: the failure counter
(``record_failure``, a single ``UPDATE … RETURNING``) and the session insert, which happens only
if the password hash is still the one that was verified and the account is not locked
(``add_if_hash_matches``, an ``INSERT … SELECT … WHERE pw_hash = :verified AND not locked``;
spec T-085 §3.14), so a right guess verified during a burst cannot slip past a lock set meanwhile, nor
past phase 1 of an account deletion (``deletion_requested_at IS NULL``, T-046).
Writes run in the Unit of Work's ``BEGIN IMMEDIATE`` transaction, so no other writer runs between
check and write.

Mail links (T-085): ``signup_request`` and ``password_reset`` are found by ``SHA256(token)``; the
claim is one conditional ``UPDATE`` (unused and not expired), so of two concurrent confirms only
one wins. Quotas count rows in a sliding window (no counter table).

Second factor (T-099): ``get`` never returns a pending step, so no route can take one for a session;
the TOTP counter and lock are separate columns that a password reset and ``unlock`` leave alone.

Owner: SV-Server · Task: T-046, T-050, T-085, T-099, T-125
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, and_, case, delete, exists, func, insert, literal, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import (
    Actor,
    EmailTaken,
    NewParent,
    NotFound,
    ParentRecord,
    ResetLinkRecord,
    SessionRecord,
    SignupLinkRecord,
)
from ogk_server.infra.models import (
    Child,
    Device,
    Parent,
    ParentSession,
    PasswordReset,
    RecoveryCode,
    SignupRequest,
    UTCDateTime,
)

ERASED = "erased"  # ``pw_hash`` of an erased account (T-125): not an Argon2 hash, so no password matches it

_PARENT_COLUMNS = (
    Parent.id,
    Parent.role,
    Parent.locale,
    Parent.account_name_enc,
    Parent.pw_hash,
    Parent.totp_secret_enc,
    Parent.failed_logins,
    Parent.locked_until,
    Parent.deletion_requested_at,
    Parent.totp_enabled_at,
    Parent.totp_last_step,
    Parent.totp_locked_until,
)


def _parent(row: Any) -> ParentRecord:
    return ParentRecord(
        id=row.id,
        role=row.role,
        locale=row.locale,
        account_name_enc=row.account_name_enc,
        pw_hash=row.pw_hash,
        totp_enabled=row.totp_secret_enc is not None,
        failed_logins=row.failed_logins,
        locked_until=row.locked_until,
        deletion_requested_at=row.deletion_requested_at,
        totp_secret_enc=row.totp_secret_enc,
        totp_enabled_at=row.totp_enabled_at,
        totp_last_step=row.totp_last_step,
        totp_locked_until=row.totp_locked_until,
    )


class SqlParentRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_by_email_hash(self, email_hash: str) -> ParentRecord | None:
        row = (await self._s.execute(select(*_PARENT_COLUMNS).where(Parent.email_hash == email_hash))).one_or_none()
        return None if row is None else _parent(row)

    async def get(self, actor: Actor) -> ParentRecord:
        if actor.role != "parent":
            raise NotFound
        row = (await self._s.execute(select(*_PARENT_COLUMNS).where(Parent.id == actor.id))).one_or_none()
        if row is None:
            raise NotFound
        return _parent(row)

    async def record_failure(
        self, parent_id: uuid.UUID, now: datetime, max_failures: int, lock_for: timedelta
    ) -> datetime | None:
        counter = (Parent.failed_logins, Parent.locked_until)
        return await self._count_failure(counter, parent_id, now, max_failures, lock_for)

    async def record_totp_failure(
        self, parent_id: uuid.UUID, now: datetime, max_failures: int, lock_for: timedelta
    ) -> datetime | None:
        counter = (Parent.totp_failures, Parent.totp_locked_until)
        return await self._count_failure(counter, parent_id, now, max_failures, lock_for)

    async def _count_failure(
        self, counter: tuple[Any, Any], parent_id: uuid.UUID, now: datetime, max_failures: int, lock_for: timedelta
    ) -> datetime | None:
        """Count one failure atomically; lock on the ``max_failures``-th (count back to 0); a locked row stays as is."""
        failures, until = counter
        locked = and_(until.is_not(None), until > now)
        lock_expired = and_(until.is_not(None), until <= now)
        count = case((lock_expired, 0), else_=failures) + 1
        locks_now = count >= max_failures
        stmt = (
            update(Parent)
            .where(Parent.id == parent_id)
            .values(  # while locked nothing changes: a burst can neither count nor extend the lock
                {
                    failures: case((locked, failures), (locks_now, 0), else_=count),
                    until: case(
                        (locked, until),
                        (locks_now, literal(now + lock_for, UTCDateTime())),
                        (lock_expired, None),
                        else_=until,
                    ),
                }
            )
            .returning(until)
        )
        locked_until = (await self._s.execute(stmt.execution_options(synchronize_session=False))).scalar_one_or_none()
        return locked_until if locked_until is not None and locked_until > now else None

    async def reset_failures(self, parent_id: uuid.UUID) -> None:
        await self._clear_lock(parent_id)

    async def reset_totp_failures(self, parent_id: uuid.UUID) -> None:
        stmt = update(Parent).where(Parent.id == parent_id).values(totp_failures=0, totp_locked_until=None)
        await _rows_changed(self._s, stmt)

    async def use_totp_step(self, parent_id: uuid.UUID, step: int) -> bool:
        unused = or_(Parent.totp_last_step.is_(None), Parent.totp_last_step < step)
        stmt = update(Parent).where(Parent.id == parent_id, unused).values(totp_last_step=step)
        return await _rows_changed(self._s, stmt) == 1

    async def enable_totp(self, parent_id: uuid.UUID, secret_enc: str, step: int, now: datetime) -> bool:
        stmt = update(Parent).where(Parent.id == parent_id, Parent.totp_secret_enc.is_(None))
        values = {"totp_secret_enc": secret_enc, "totp_enabled_at": now, "totp_last_step": step}
        return await _rows_changed(self._s, stmt.values(**values, totp_failures=0, totp_locked_until=None)) == 1

    async def disable_totp(self, parent_id: uuid.UUID) -> bool:
        stmt = update(Parent).where(Parent.id == parent_id, Parent.totp_secret_enc.is_not(None))
        cleared = {"totp_secret_enc": None, "totp_enabled_at": None, "totp_last_step": None, "totp_locked_until": None}
        return await _rows_changed(self._s, stmt.values(**cleared, totp_failures=0)) == 1

    async def set_locale(self, actor: Actor, locale: str) -> None:
        if actor.role != "parent":
            raise NotFound
        stmt = update(Parent).where(Parent.id == actor.id).values(locale=locale)
        await self._s.execute(stmt.execution_options(synchronize_session=False))

    async def set_pw_hash(self, parent_id: uuid.UUID, pw_hash: str) -> None:
        stmt = update(Parent).where(Parent.id == parent_id).values(pw_hash=pw_hash)
        await self._s.execute(stmt.execution_options(synchronize_session=False))

    async def unlock(self, parent_id: uuid.UUID, actor: Actor) -> bool:
        if actor.role != "system":
            raise NotFound
        return await self._clear_lock(parent_id)

    async def add(self, parent: NewParent) -> None:
        row = Parent(
            id=parent.id,
            email_enc=parent.email_enc,
            email_hash=parent.email_hash,
            account_name_enc=parent.account_name_enc,
            pw_hash=parent.pw_hash,
            locale=parent.locale,
            role="parent",
        )
        self._s.add(row)
        try:
            await self._s.flush()
        except IntegrityError:
            raise EmailTaken from None  # the caller's transaction is rolled back when its block ends

    async def get_email_enc(self, parent_id: uuid.UUID) -> str | None:
        return await self._s.scalar(select(Parent.email_enc).where(Parent.id == parent_id))

    async def mark_for_deletion(self, parent_id: uuid.UUID, now: datetime, actor: Actor) -> bool:
        if actor.role != "system":
            raise NotFound
        stmt = (
            update(Parent)
            .where(Parent.id == parent_id, Parent.deletion_requested_at.is_(None))
            .values(deletion_requested_at=now)
        )
        result = cast(CursorResult[Any], await self._s.execute(stmt.execution_options(synchronize_session=False)))
        return result.rowcount == 1

    async def count_children(self, parent_id: uuid.UUID, actor: Actor) -> int:
        if actor.role != "system":
            raise NotFound
        return int(await self._s.scalar(select(func.count()).where(Child.parent_id == parent_id)) or 0)

    async def marked_without_active_device(self, limit: int, actor: Actor) -> list[uuid.UUID]:
        if actor.role != "system":
            raise NotFound
        stmt = select(Parent.id).where(_deletable()).order_by(Parent.deletion_requested_at, Parent.id).limit(limit)
        return list(await self._s.scalars(stmt))

    async def delete_marked(self, parent_id: uuid.UUID, actor: Actor) -> bool:
        if actor.role != "system":
            raise NotFound
        stmt = delete(Parent).where(Parent.id == parent_id, _deletable())
        result = cast(CursorResult[Any], await self._s.execute(stmt.execution_options(synchronize_session=False)))
        return result.rowcount == 1

    async def get_email_hash(self, parent_id: uuid.UUID, actor: Actor) -> str | None:
        if actor.role != "system":
            raise NotFound
        return await self._s.scalar(select(Parent.email_hash).where(Parent.id == parent_id))

    async def next_to_erase(self, actor: Actor) -> uuid.UUID | None:
        """A child or a password hash written by a request still running at the scrub is found again here."""
        if actor.role != "system":
            raise NotFound
        has_child = exists().where(Child.parent_id == Parent.id)
        stmt = select(Parent.id).where(
            Parent.deletion_requested_at.is_not(None), or_(Parent.pw_hash != ERASED, has_child)
        )
        return await self._s.scalar(stmt.order_by(Parent.deletion_requested_at, Parent.id).limit(1))

    async def erase_marked(self, parent_id: uuid.UUID, email_hash: str, actor: Actor) -> bool:
        if actor.role != "system":
            raise NotFound
        stmt = update(Parent).where(
            Parent.id == parent_id,
            Parent.deletion_requested_at.is_not(None),
            Parent.pw_hash != ERASED,
            ~exists().where(Child.parent_id == Parent.id),
        )
        blank = {"email_enc": "", "account_name_enc": "", "pw_hash": ERASED, "email_hash": email_hash}
        totp = {"totp_secret_enc": None, "totp_enabled_at": None, "totp_last_step": None, "totp_locked_until": None}
        counters = {"totp_failures": 0, "failed_logins": 0, "locked_until": None}
        if await _rows_changed(self._s, stmt.values(**blank, **totp, **counters)) != 1:
            return False
        await _rows_changed(self._s, update(Device).where(Device.parent_id == parent_id).values(hostname_enc=None))
        return True

    async def _clear_lock(self, parent_id: uuid.UUID) -> bool:
        stmt = update(Parent).where(Parent.id == parent_id).values(failed_logins=0, locked_until=None)
        result = cast(CursorResult[Any], await self._s.execute(stmt.execution_options(synchronize_session=False)))
        return result.rowcount == 1


def _deletable() -> Any:
    """Marked, erased (T-125) and no device left active: a revoked device never becomes active again."""
    active = exists().where(Device.parent_id == Parent.id, Device.status == "active")
    return and_(Parent.deletion_requested_at.is_not(None), Parent.pw_hash == ERASED, ~active)


class SqlSessionRepo:
    """Found by ``SHA256(session id)`` only; the session id itself never reaches the database."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add_if_hash_matches(
        self,
        parent_id: uuid.UUID,
        expected_pw_hash: str,
        id_hash: str,
        expires_at: datetime,
        csrf_secret: str,
        *,
        now: datetime,
        mfa_pending: bool = False,
    ) -> bool:
        unlocked = or_(Parent.locked_until.is_(None), Parent.locked_until <= now)
        source = select(
            literal(id_hash), Parent.id, literal(expires_at, UTCDateTime()), literal(csrf_secret), literal(mfa_pending)
        ).where(
            Parent.id == parent_id,
            Parent.pw_hash == expected_pw_hash,
            unlocked,
            Parent.deletion_requested_at.is_(None),  # phase 1 of account deletion committed meanwhile (T-046)
            # TOTP turned on or off meanwhile (T-099): a full session never replaces a missing second step
            Parent.totp_secret_enc.is_not(None) if mfa_pending else Parent.totp_secret_enc.is_(None),
        )
        columns = ["id_hash", "parent_id", "expires_at", "csrf_secret", "mfa_pending"]
        stmt = insert(ParentSession).from_select(columns, source)
        result = cast(CursorResult[Any], await self._s.execute(stmt))
        return result.rowcount == 1

    async def get(self, id_hash: str) -> SessionRecord | None:
        return await self._find(ParentSession.id_hash == id_hash, ParentSession.mfa_pending.is_(False))

    async def get_pending(self, id_hash: str, now: datetime) -> SessionRecord | None:
        return await self._find(*_live_pending(id_hash, now))

    async def _find(self, *where: Any) -> SessionRecord | None:
        columns = (ParentSession.id_hash, ParentSession.parent_id, ParentSession.expires_at, ParentSession.csrf_secret)
        row = (await self._s.execute(select(*columns).where(*where))).one_or_none()
        return None if row is None else SessionRecord(*row)

    async def promote(
        self, id_hash: str, new_id_hash: str, csrf_secret: str, expires_at: datetime, *, now: datetime
    ) -> bool:
        values = {"id_hash": new_id_hash, "csrf_secret": csrf_secret, "expires_at": expires_at, "mfa_pending": False}
        stmt = update(ParentSession).where(*_live_pending(id_hash, now)).values(**values)
        return await _rows_changed(self._s, stmt) == 1

    async def delete_others_of(self, parent_id: uuid.UUID, keep_id_hash: str) -> int:
        return await self._delete(ParentSession.parent_id == parent_id, ParentSession.id_hash != keep_id_hash)

    async def delete(self, id_hash: str) -> None:
        await self._delete(ParentSession.id_hash == id_hash)

    async def delete_all_of(self, parent_id: uuid.UUID) -> int:
        return await self._delete(ParentSession.parent_id == parent_id)

    async def delete_expired_of(self, parent_id: uuid.UUID, now: datetime) -> int:
        return await self._delete(ParentSession.parent_id == parent_id, ParentSession.expires_at <= now)

    async def _delete(self, *where: Any) -> int:
        stmt = delete(ParentSession).where(*where).execution_options(synchronize_session=False)
        result = cast(CursorResult[Any], await self._s.execute(stmt))
        return result.rowcount


def _live_pending(id_hash: str, now: datetime) -> tuple[Any, ...]:
    return (ParentSession.id_hash == id_hash, ParentSession.mfa_pending.is_(True), ParentSession.expires_at > now)


class SqlRecoveryCodeRepo:
    """Implements ``RecoveryCodeRepo`` (T-099)."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def replace_all(self, parent_id: uuid.UUID, code_hashes: list[str]) -> None:
        await _rows_changed(self._s, delete(RecoveryCode).where(RecoveryCode.parent_id == parent_id))
        self._s.add_all([RecoveryCode(code_hash=code_hash, parent_id=parent_id) for code_hash in code_hashes])
        await self._s.flush()

    async def use(self, parent_id: uuid.UUID, code_hash: str) -> bool:
        stmt = delete(RecoveryCode).where(RecoveryCode.parent_id == parent_id, RecoveryCode.code_hash == code_hash)
        return await _rows_changed(self._s, stmt) == 1

    async def count(self, parent_id: uuid.UUID) -> int:
        return await _count(self._s, RecoveryCode.parent_id == parent_id)


async def _count(session: AsyncSession, *where: Any) -> int:
    return int(await session.scalar(select(func.count()).where(*where)) or 0)


async def _exists(session: AsyncSession, *where: Any) -> bool:
    return await session.scalar(select(literal(1)).where(*where).limit(1)) is not None


async def _rows_changed(session: AsyncSession, stmt: Any) -> int:
    result = cast(CursorResult[Any], await session.execute(stmt.execution_options(synchronize_session=False)))
    return result.rowcount


class SqlSignupRequestRepo:
    """Implements ``SignupRequestRepo`` (T-085 §3.18)."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    @staticmethod
    def _live(now: datetime) -> Any:
        return and_(SignupRequest.used_at.is_(None), SignupRequest.expires_at > now)

    async def has_live(self, email_hash: str, now: datetime) -> bool:
        return await _exists(self._s, SignupRequest.email_hash == email_hash, self._live(now))

    async def count_for_email_since(self, email_hash: str, since: datetime) -> int:
        return await _count(self._s, SignupRequest.email_hash == email_hash, SignupRequest.created_at >= since)

    async def count_since(self, since: datetime) -> int:
        return await _count(self._s, SignupRequest.created_at >= since)

    async def add(
        self,
        row_id: uuid.UUID,
        email_hash: str,
        email_enc: str,
        locale: str,
        token_hash: str,
        created_at: datetime,
        expires_at: datetime,
    ) -> None:
        self._s.add(
            SignupRequest(
                id=row_id,
                email_hash=email_hash,
                email_enc=email_enc,
                locale=locale,
                token_hash=token_hash,
                created_at=created_at,
                expires_at=expires_at,
            )
        )
        await self._s.flush()

    async def find_live(self, token_hash: str, now: datetime) -> SignupLinkRecord | None:
        columns = (SignupRequest.id, SignupRequest.email_hash, SignupRequest.email_enc, SignupRequest.locale)
        stmt = select(*columns, SignupRequest.expires_at).where(SignupRequest.token_hash == token_hash, self._live(now))
        row = (await self._s.execute(stmt)).one_or_none()
        return None if row is None else SignupLinkRecord(*row)

    async def claim(self, token_hash: str, now: datetime) -> bool:
        stmt = update(SignupRequest).where(SignupRequest.token_hash == token_hash, self._live(now))
        return await _rows_changed(self._s, stmt.values(used_at=now, email_enc=None)) == 1

    async def delete_spent_for_email(self, email_hash: str, now: datetime) -> int:
        spent = or_(SignupRequest.used_at.is_not(None), SignupRequest.expires_at <= now)
        return await _rows_changed(self._s, delete(SignupRequest).where(SignupRequest.email_hash == email_hash, spent))

    async def delete_live_for_email(self, email_hash: str, now: datetime) -> int:
        stmt = delete(SignupRequest).where(SignupRequest.email_hash == email_hash, self._live(now))
        return await _rows_changed(self._s, stmt)

    async def forget_email(self, email_hash: str) -> int:
        stmt = update(SignupRequest).where(SignupRequest.email_hash == email_hash, SignupRequest.email_enc.is_not(None))
        return await _rows_changed(self._s, stmt.values(email_enc=None))

    async def delete_created_before(self, cutoff: datetime) -> int:
        return await _rows_changed(self._s, delete(SignupRequest).where(SignupRequest.created_at < cutoff))


class SqlPasswordResetRepo:
    """Implements ``PasswordResetRepo`` (T-085 §3.13)."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    @staticmethod
    def _live(now: datetime) -> Any:
        return and_(PasswordReset.used_at.is_(None), PasswordReset.expires_at > now)

    async def has_live(self, parent_id: uuid.UUID, now: datetime) -> bool:
        return await _exists(self._s, PasswordReset.parent_id == parent_id, self._live(now))

    async def count_for_parent_since(self, parent_id: uuid.UUID, since: datetime) -> int:
        return await _count(self._s, PasswordReset.parent_id == parent_id, PasswordReset.created_at >= since)

    async def count_since(self, since: datetime) -> int:
        return await _count(self._s, PasswordReset.created_at >= since)

    async def add(self, parent_id: uuid.UUID, token_hash: str, created_at: datetime, expires_at: datetime) -> None:
        row = PasswordReset(parent_id=parent_id, token_hash=token_hash, created_at=created_at, expires_at=expires_at)
        self._s.add(row)
        await self._s.flush()

    async def find_live(self, token_hash: str, now: datetime) -> ResetLinkRecord | None:
        stmt = select(PasswordReset.parent_id, PasswordReset.expires_at).where(
            PasswordReset.token_hash == token_hash, self._live(now)
        )
        row = (await self._s.execute(stmt)).one_or_none()
        return None if row is None else ResetLinkRecord(*row)

    async def claim(self, token_hash: str, now: datetime) -> bool:
        stmt = update(PasswordReset).where(PasswordReset.token_hash == token_hash, self._live(now))
        return await _rows_changed(self._s, stmt.values(used_at=now)) == 1

    async def delete_spent_for_parent(self, parent_id: uuid.UUID, now: datetime) -> int:
        spent = or_(PasswordReset.used_at.is_not(None), PasswordReset.expires_at <= now)
        return await _rows_changed(self._s, delete(PasswordReset).where(PasswordReset.parent_id == parent_id, spent))

    async def delete_live_for_parent(self, parent_id: uuid.UUID, now: datetime) -> int:
        stmt = delete(PasswordReset).where(PasswordReset.parent_id == parent_id, self._live(now))
        return await _rows_changed(self._s, stmt)

    async def delete_all_for_parent(self, parent_id: uuid.UUID) -> int:
        return await _rows_changed(self._s, delete(PasswordReset).where(PasswordReset.parent_id == parent_id))

    async def delete_created_before(self, cutoff: datetime) -> int:
        return await _rows_changed(self._s, delete(PasswordReset).where(PasswordReset.created_at < cutoff))
