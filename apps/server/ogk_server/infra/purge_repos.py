"""SQLAlchemy adapter of ``PurgeRepo``: the ``history_purge`` rows of "Delete all my child's data" (T-046).

The mirror of ``SqlRemovalRepo`` (T-094), with one difference: a ``done`` answer deletes the row, so the
ingest gate is "a row exists" and a closed purge leaves nothing behind.

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, cast

from sqlalchemy import CursorResult, delete, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import PurgeRecord
from ogk_server.infra.models import HistoryPurge


class SqlPurgeRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def upsert(self, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> None:
        reset = {"requested_at": now, "last_cmd_id": None, "last_issued_at": None, "rejected_at": None}
        insert = postgresql.insert if self._s.get_bind().dialect.name == "postgresql" else sqlite.insert
        stmt = insert(HistoryPurge).values(device_id=device_id, child_id=child_id, **reset)
        await self._s.execute(stmt.on_conflict_do_update(index_elements=["device_id", "child_id"], set_=reset))

    async def open_for_device(self, device_id: uuid.UUID) -> list[PurgeRecord]:
        stmt = (
            select(HistoryPurge)
            .where(HistoryPurge.device_id == device_id)
            .order_by(HistoryPurge.requested_at, HistoryPurge.child_id)
        )
        return [_record(row) for row in await self._s.scalars(stmt)]

    async def open_children(self, device_id: uuid.UUID) -> set[uuid.UUID]:
        stmt = select(HistoryPurge.child_id).where(HistoryPurge.device_id == device_id)
        return set(await self._s.scalars(stmt))

    async def mint(
        self,
        device_id: uuid.UUID,
        child_id: uuid.UUID,
        old_cmd_id: uuid.UUID | None,
        new_cmd_id: uuid.UUID,
        now: datetime,
    ) -> bool:
        last = HistoryPurge.last_cmd_id.is_(None) if old_cmd_id is None else HistoryPurge.last_cmd_id == old_cmd_id
        stmt = (
            update(HistoryPurge)
            .where(HistoryPurge.device_id == device_id, HistoryPurge.child_id == child_id, last)
            .values(last_cmd_id=new_cmd_id, last_issued_at=now, rejected_at=None)
        )
        return await _rowcount(self._s, stmt) == 1

    async def close(
        self, device_id: uuid.UUID, cmd_id: uuid.UUID, result: str, code: str, now: datetime
    ) -> PurgeRecord | None:
        match = (HistoryPurge.device_id == device_id, HistoryPurge.last_cmd_id == cmd_id)
        if result == "done":
            stmt: Any = delete(HistoryPurge).where(*match).returning(HistoryPurge)
        else:  # a refused command is never sent again; only a refusal other than "expired" waits (D2)
            values = {"last_cmd_id": None, "last_issued_at": None, "rejected_at": None if code == "expired" else now}
            stmt = update(HistoryPurge).where(*match).values(**values).returning(HistoryPurge)
        row = (await self._s.execute(stmt.execution_options(synchronize_session="fetch"))).scalar_one_or_none()
        return None if row is None else _record(row)

    async def clear_wait(self, device_id: uuid.UUID) -> None:
        await self._s.execute(update(HistoryPurge).where(HistoryPurge.device_id == device_id).values(rejected_at=None))

    async def delete(self, device_id: uuid.UUID, child_id: uuid.UUID) -> bool:
        stmt = delete(HistoryPurge).where(HistoryPurge.device_id == device_id, HistoryPurge.child_id == child_id)
        return await _rowcount(self._s, stmt) == 1


async def _rowcount(session: AsyncSession, stmt: Any) -> int:
    result = cast(CursorResult[Any], await session.execute(stmt.execution_options(synchronize_session="fetch")))
    return result.rowcount


def _record(row: HistoryPurge) -> PurgeRecord:
    return PurgeRecord(
        row.device_id, row.child_id, row.requested_at, row.last_cmd_id, row.last_issued_at, row.rejected_at
    )
