"""Actor-scoped repositories (get_owned) against IDOR — see docs/04 §5.5.

SQLAlchemy adapters for the repository Protocols in ``application/ports.py``. Ownership is
checked *in the query* (``WHERE parent_id = actor.id``), so a row the actor may not see is never
loaded at all; "not yours" and "does not exist" are the same ``NotFound`` (→ 404, not 403).
There is deliberately no ``get(child_id)`` without an actor: it cannot be forgotten.
Repositories return plain records, never ORM rows, so use cases stay free of SQLAlchemy.

Owner: SV-Server · Task: T-006, T-011
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, cast

from sqlalchemy import CursorResult, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import Actor, ChildRecord, DeviceRecord, NotFound, RefreshTokenRecord
from ogk_server.infra.models import Child, Device, RefreshToken


class SqlChildRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_owned(self, child_id: uuid.UUID, actor: Actor) -> ChildRecord:
        """The child if ``actor`` may see it (parent: own children; child-view: itself; admin: all)."""
        stmt = select(Child.id, Child.parent_id).where(Child.id == child_id)
        if actor.role == "parent":
            stmt = stmt.where(Child.parent_id == actor.id)
        elif actor.role == "child-view":
            stmt = stmt.where(Child.id == actor.child_id)
        elif actor.role != "admin":
            raise NotFound
        row = (await self._s.execute(stmt)).one_or_none()
        if row is None:
            raise NotFound  # 404, not 403: does not reveal that child_id exists
        return ChildRecord(id=row.id, parent_id=row.parent_id)


class SqlDeviceRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_active(self, device_id: uuid.UUID) -> DeviceRecord | None:
        """Authenticate the device id of a verified access token: the device if it is ``active``."""
        stmt = select(Device.id, Device.child_id, Device.status).where(
            Device.id == device_id, Device.status == "active"
        )
        row = (await self._s.execute(stmt)).one_or_none()
        return None if row is None else DeviceRecord(id=row.id, child_id=row.child_id, status=row.status)

    async def revoke(self, device_id: uuid.UUID, actor: Actor) -> bool:
        """Active → revoked, ownership checked in the UPDATE itself (04 §5.5). True if it changed."""
        stmt = update(Device).where(Device.id == device_id, Device.status == "active").values(status="revoked")
        if actor.role == "parent":
            stmt = stmt.where(Device.child_id.in_(select(Child.id).where(Child.parent_id == actor.id)))
        elif actor.role not in ("admin", "system"):
            raise NotFound
        return await _changed_one(self._s, stmt)


class SqlRefreshTokenRepo:
    """Looked up by ``SHA256(token)`` only; the plain token never reaches the database."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add(self, token_hash: str, device_id: uuid.UUID, family_id: uuid.UUID, expires_at: datetime) -> None:
        self._s.add(
            RefreshToken(token_hash=token_hash, device_id=device_id, family_id=family_id, expires_at=expires_at)
        )
        await self._s.flush()

    async def get(self, token_hash: str) -> RefreshTokenRecord | None:
        row = await self._s.get(RefreshToken, token_hash)
        if row is None:
            return None
        return RefreshTokenRecord(row.token_hash, row.device_id, row.family_id, row.expires_at, row.used)

    async def mark_used(self, token_hash: str) -> bool:
        """Single use: of two concurrent callers only one matches ``used = false`` (rowcount 1)."""
        stmt = update(RefreshToken).where(RefreshToken.token_hash == token_hash, RefreshToken.used.is_(False))
        return await _changed_one(self._s, stmt.values(used=True))

    async def revoke_family(self, family_id: uuid.UUID) -> None:
        await self._s.execute(update(RefreshToken).where(RefreshToken.family_id == family_id).values(used=True))


async def _changed_one(session: AsyncSession, stmt: Any) -> bool:
    """Run an UPDATE (ORM objects in the session are refreshed) and say whether one row changed."""
    result = cast(CursorResult[Any], await session.execute(stmt.execution_options(synchronize_session="fetch")))
    return result.rowcount == 1
