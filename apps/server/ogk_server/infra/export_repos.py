"""SQLAlchemy adapter of ``ExportRepo``: what the server holds about one child, for its parent (T-125).

Every method checks in its own transaction that the child is the acting parent's, so an export that runs
over many transactions stops with ``NotFound`` once the child is deleted, instead of looking complete.
The long tables are read by key, a page at a time.

Owner: SV-Server · Task: T-125
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Date, Uuid, literal, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import (
    Actor,
    ExportCommand,
    ExportDevice,
    ExportEvent,
    ExportProfile,
    NotFound,
    StoredRequest,
    UsageTotal,
)
from ogk_server.infra.models import (
    Child,
    ChildRequest,
    Command,
    DailyRollup,
    Device,
    DeviceProfile,
    Policy,
    UsageEvent,
    UTCDateTime,
)
from ogk_server.infra.repositories import stored_request


class SqlExportRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def _child(self, child_id: uuid.UUID, actor: Actor) -> Any:
        if actor.role != "parent":
            raise NotFound  # not for the child's own view, not for the operator
        columns = (Child.display_name_enc, Child.birth_year_enc, Child.age_preset)
        stmt = select(*columns).where(Child.id == child_id, Child.parent_id == actor.id)
        row = (await self._s.execute(stmt)).one_or_none()
        if row is None:
            raise NotFound
        return row

    async def profile(self, child_id: uuid.UUID, actor: Actor) -> ExportProfile:
        row = await self._child(child_id, actor)
        return ExportProfile(row.display_name_enc, row.birth_year_enc, row.age_preset)

    async def devices(self, child_id: uuid.UUID, actor: Actor) -> list[ExportDevice]:
        await self._child(child_id, actor)
        stmt = (
            select(
                Device.id,
                DeviceProfile.pc_number,
                DeviceProfile.created_at,
                Device.last_seen,
                Device.agent_version,
                Device.last_flags,
            )
            .join(DeviceProfile, DeviceProfile.device_id == Device.id)
            .where(DeviceProfile.child_id == child_id, Device.parent_id == actor.id, Device.status == "active")
            .order_by(DeviceProfile.pc_number)
        )
        return [
            ExportDevice(r.id, r.pc_number, r.created_at, r.last_seen, r.agent_version, tuple(r.last_flags or ()))
            for r in await self._s.execute(stmt)
        ]

    async def policy_versions(self, child_id: uuid.UUID, actor: Actor) -> list[tuple[int, datetime]]:
        await self._child(child_id, actor)
        stmt = select(Policy.version, Policy.issued_at).where(Policy.child_id == child_id).order_by(Policy.version)
        return [(r.version, r.issued_at) for r in await self._s.execute(stmt)]

    async def requests(self, child_id: uuid.UUID, actor: Actor) -> list[StoredRequest]:
        await self._child(child_id, actor)
        stmt = select(ChildRequest).where(ChildRequest.child_id == child_id)
        rows = await self._s.scalars(stmt.order_by(ChildRequest.created_at, ChildRequest.eid))
        return [stored_request(row) for row in rows]

    async def commands(self, child_id: uuid.UUID, actor: Actor) -> list[ExportCommand]:
        await self._child(child_id, actor)
        columns = (Command.kind, Command.created_at, Command.not_after, Command.status, Command.result, Command.code)
        stmt = select(*columns).where(Command.child_id == child_id).order_by(Command.created_at, Command.id)
        return [ExportCommand(*row) for row in await self._s.execute(stmt)]

    async def totals_page(
        self, child_id: uuid.UUID, after: UsageTotal | None, limit: int, actor: Actor
    ) -> list[UsageTotal]:
        await self._child(child_id, actor)
        t = DailyRollup
        stmt = select(t.day, t.type, t.subject, t.total_sec, t.count).where(t.child_id == child_id)
        if after is not None:
            last = tuple_(literal(after.day, Date()), literal(after.type), literal(after.subject))
            stmt = stmt.where(tuple_(t.day, t.type, t.subject) > last)
        rows = await self._s.execute(stmt.order_by(t.day, t.type, t.subject).limit(limit))
        return [UsageTotal(r.day, r.type, r.subject, r.total_sec, r.count) for r in rows]

    async def events_page(
        self, child_id: uuid.UUID, after: ExportEvent | None, limit: int, actor: Actor
    ) -> list[ExportEvent]:
        await self._child(child_id, actor)
        e = UsageEvent
        columns = (e.eid, e.ts, e.device_id, e.type, e.subject, e.duration_sec, e.policy_id)
        stmt = select(*columns).where(e.child_id == child_id)
        if after is not None:
            last = tuple_(literal(after.ts, UTCDateTime()), literal(after.eid, Uuid()))
            stmt = stmt.where(tuple_(e.ts, e.eid) > last)
        return [ExportEvent(*row) for row in await self._s.execute(stmt.order_by(e.ts, e.eid).limit(limit))]
