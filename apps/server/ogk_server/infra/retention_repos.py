"""SQLAlchemy adapters that delete: a child's history on request (T-046), and later the retention job.

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import uuid

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.models import Child, ChildRequest, DailyRollup, UsageEvent

HISTORY_TABLES = (UsageEvent, DailyRollup, ChildRequest)  # "Delete all my child's data" (02 §5)


class SqlHistoryRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def clear(self, child_id: uuid.UUID, actor: Actor) -> bool:
        """Ownership first, in the statement (``child.parent_id = actor.id``); then one DELETE per table."""
        if actor.role != "parent":
            raise NotFound  # the operator and the child's own view clear nothing (no admin bypass)
        owned = select(Child.id).where(Child.id == child_id, Child.parent_id == actor.id)
        if await self._s.scalar(owned) is None:
            return False
        for table in HISTORY_TABLES:
            stmt = delete(table).where(table.child_id == child_id)
            await self._s.execute(stmt.execution_options(synchronize_session=False))
        return True
