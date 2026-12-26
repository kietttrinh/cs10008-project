"""SQLAlchemy adapters for parent accounts and dashboard sessions (spec T-050 §3).

Login runs before an actor exists, so the account is found by ``email_hash`` and the login
writes take the id it found. Everything that must not race is one statement: the failure counter
(``record_failure``, a single ``UPDATE … RETURNING``) and the session insert, which happens only
if the password hash is still the one that was verified and the account is not locked
(``add_if_hash_matches``, an ``INSERT … SELECT … WHERE pw_hash = :verified AND not locked``;
spec T-085 §3.14), so a right guess verified during a burst cannot slip past a lock set meanwhile, nor
past phase 1 of an account deletion (``deletion_requested_at IS NULL``, T-046).
Writes run in the Unit of Work's ``BEGIN IMMEDIATE`` transaction, so no other writer runs between
check and write.

Owner: SV-Server · Task: T-046, T-050
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, and_, case, delete, exists, func, insert, literal, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import Actor, NotFound, ParentRecord, SessionRecord
from ogk_server.infra.models import Child, Device, Parent, ParentSession, UTCDateTime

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
        """Count one failure atomically; lock on the ``max_failures``-th (count back to 0); a locked row stays as is."""
        locked = and_(Parent.locked_until.is_not(None), Parent.locked_until > now)
        lock_expired = and_(Parent.locked_until.is_not(None), Parent.locked_until <= now)
        count = case((lock_expired, 0), else_=Parent.failed_logins) + 1
        locks_now = count >= max_failures
        stmt = (
            update(Parent)
            .where(Parent.id == parent_id)
            .values(  # while locked nothing changes: a burst can neither count nor extend the lock
                failed_logins=case((locked, Parent.failed_logins), (locks_now, 0), else_=count),
                locked_until=case(
                    (locked, Parent.locked_until),
                    (locks_now, literal(now + lock_for, UTCDateTime())),
                    (lock_expired, None),
                    else_=Parent.locked_until,
                ),
            )
            .returning(Parent.locked_until)
        )
        locked_until = (await self._s.execute(stmt.execution_options(synchronize_session=False))).scalar_one_or_none()
        return locked_until if locked_until is not None and locked_until > now else None

    async def reset_failures(self, parent_id: uuid.UUID) -> None:
        await self._clear_lock(parent_id)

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

    async def _clear_lock(self, parent_id: uuid.UUID) -> bool:
        stmt = update(Parent).where(Parent.id == parent_id).values(failed_logins=0, locked_until=None)
        result = cast(CursorResult[Any], await self._s.execute(stmt.execution_options(synchronize_session=False)))
        return result.rowcount == 1


def _deletable() -> Any:
    """Marked by phase 1 and no device left active: a revoked device never becomes active again."""
    active = exists().where(Device.parent_id == Parent.id, Device.status == "active")
    return and_(Parent.deletion_requested_at.is_not(None), ~active)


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
    ) -> bool:
        unlocked = or_(Parent.locked_until.is_(None), Parent.locked_until <= now)
        source = select(literal(id_hash), Parent.id, literal(expires_at, UTCDateTime()), literal(csrf_secret)).where(
            Parent.id == parent_id,
            Parent.pw_hash == expected_pw_hash,
            unlocked,
            Parent.deletion_requested_at.is_(None),  # phase 1 of account deletion committed meanwhile (T-046)
        )
        stmt = insert(ParentSession).from_select(["id_hash", "parent_id", "expires_at", "csrf_secret"], source)
        result = cast(CursorResult[Any], await self._s.execute(stmt))
        return result.rowcount == 1

    async def get(self, id_hash: str) -> SessionRecord | None:
        row = await self._s.get(ParentSession, id_hash)
        return None if row is None else SessionRecord(row.id_hash, row.parent_id, row.expires_at, row.csrf_secret)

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
