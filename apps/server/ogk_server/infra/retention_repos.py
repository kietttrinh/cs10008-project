"""SQLAlchemy adapters that delete: a child's history on request, and the hourly retention job (T-046).

Batches use ``DELETE … WHERE pk IN (SELECT pk … LIMIT n)``: SQLite has no ``DELETE … LIMIT`` by default.

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, cast

from sqlalchemy import ColumnElement, CursorResult, Select, delete, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.models import (
    Child,
    ChildRequest,
    Command,
    DailyRollup,
    DeviceRemoval,
    EnrollCode,
    ParentSession,
    Policy,
    UsageEvent,
)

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


class SqlRetentionRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def delete_events_before(self, ts: datetime, limit: int, actor: Actor) -> int:
        return await self._batch(UsageEvent.eid, select(UsageEvent.eid).where(UsageEvent.ts < ts), limit, actor)

    async def delete_rollups_before(self, day: date, limit: int, actor: Actor) -> int:
        key = tuple_(DailyRollup.child_id, DailyRollup.day, DailyRollup.type, DailyRollup.subject)
        rows = select(DailyRollup.child_id, DailyRollup.day, DailyRollup.type, DailyRollup.subject)
        return await self._batch(key, rows.where(DailyRollup.day < day), limit, actor)

    async def delete_requests_before(self, ts: datetime, limit: int, actor: Actor) -> int:
        rows = select(ChildRequest.eid).where(ChildRequest.created_at < ts)
        return await self._batch(ChildRequest.eid, rows, limit, actor)

    async def delete_replaced_policies(self, before: datetime, limit: int, actor: Actor) -> int:
        later = aliased(Policy)
        replaced = (
            select(later.id)
            .where(later.child_id == Policy.child_id, later.version > Policy.version, later.issued_at < before)
            .exists()
        )
        return await self._batch(Policy.id, select(Policy.id).where(replaced), limit, actor)

    async def delete_commands_before(self, ts: datetime, limit: int, actor: Actor) -> int:
        return await self._batch(Command.id, select(Command.id).where(Command.created_at < ts), limit, actor)

    async def delete_done_removals(self, limit: int, actor: Actor) -> int:
        key = tuple_(DeviceRemoval.device_id, DeviceRemoval.child_id)
        rows = select(DeviceRemoval.device_id, DeviceRemoval.child_id).where(DeviceRemoval.done_at.is_not(None))
        return await self._batch(key, rows, limit, actor)

    async def delete_expired_sessions(self, now: datetime, limit: int, actor: Actor) -> int:
        rows = select(ParentSession.id_hash).where(ParentSession.expires_at < now)
        return await self._batch(ParentSession.id_hash, rows, limit, actor)

    async def delete_expired_codes(self, before: datetime, limit: int, actor: Actor) -> int:
        rows = select(EnrollCode.code_hash).where(EnrollCode.expires_at < before)
        return await self._batch(EnrollCode.code_hash, rows, limit, actor)

    async def _batch(self, key: ColumnElement[Any], rows: Select[Any], limit: int, actor: Actor) -> int:
        """Delete the first ``limit`` rows of ``rows`` (matched on ``key``); the system actor only."""
        if actor.role != "system":
            raise NotFound  # no request path may run a retention delete
        table = rows.get_final_froms()[0]
        stmt = delete(table).where(key.in_(rows.limit(limit)))
        result = cast(CursorResult[Any], await self._s.execute(stmt.execution_options(synchronize_session=False)))
        return result.rowcount
