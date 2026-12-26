"""``GET /notices`` use case: the server's notices a PC may show one of its children (NT5, T-108).

The server records three facts the PC cannot know by itself: its clock was reported as changed, it
passed its daily event quota, and a parent removed the child from a PC. The PC comes from the token;
the request may name a child, but only among the children bound to that PC. The binding and the
notices are read in one transaction of the read-only unit of work, so a child removed in between is
never served, and the call never waits for the write lock.

Owner: SV-Server · Task: T-108
"""

from __future__ import annotations

import uuid

from ogk_server.application.ingest_events import CHILD_NOT_BOUND
from ogk_server.application.policy_sync import ChildIdRequired
from ogk_server.application.ports import Actor, ChildNoticeRow, DeviceRecord, UnitOfWork


class ChildNotBound(Exception):
    """The child is not bound to this PC: unknown, another family's, removed, or the PC is idle (404)."""

    code = CHILD_NOT_BOUND

    def __init__(self) -> None:
        super().__init__(self.code)


class GetChildNotices:
    def __init__(self, uow: UnitOfWork) -> None:
        """``uow``: a read-only unit of work is enough, and the route passes one."""
        self._uow = uow

    async def __call__(
        self, device: DeviceRecord, child_id: uuid.UUID | None, limit: int
    ) -> tuple[ChildNoticeRow, ...]:
        """The newest ``limit`` notices; raises ``ChildNotBound`` (404) or ``ChildIdRequired`` (400)."""
        async with self._uow as uow:
            child = _resolve(await uow.profiles.bound_children(device.id), child_id)
            return await uow.audit.notices_for_child(Actor.child_view(child), device.id, child, limit)


def _resolve(bound: tuple[uuid.UUID, ...], named: uuid.UUID | None) -> uuid.UUID:
    """The named child if it is bound, else the only bound one."""
    if named is None and len(bound) > 1:
        raise ChildIdRequired
    if not bound or (named is not None and named not in bound):
        raise ChildNotBound
    return bound[0] if named is None else named
