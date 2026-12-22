"""``ProfileBindings`` over the table ``device_profile`` (spec T-084 §3.1, T-094).

Replaces T-012's ``SingleChildBindings`` shim, which returned ``device.child_id``. Reads on its own
read-only session: the answer is the last committed binding set, which is what an agent request
should be judged against. A revoked device has no row left (every revoke deletes them), and the query
also requires ``device.status = 'active'``, so a revoked device serves nobody.

Owner: SV-Server · Task: T-094
"""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ogk_server.application.ports import DeviceRecord
from ogk_server.infra.repositories import SqlProfileRepo


class SqlProfileBindings:
    def __init__(self, read_sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = read_sessions

    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        """The children bound to ``device``, ordered by id; empty = idle (or revoked)."""
        async with self._sessions() as session:
            return await SqlProfileRepo(session).bound_children(device.id)
