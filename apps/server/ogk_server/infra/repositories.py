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

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import Actor, ChildRecord, DeviceRecord, NotFound
from ogk_server.infra.models import Child, Device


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
