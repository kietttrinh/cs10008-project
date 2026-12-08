"""``GET /policy`` use case: the newest signed policy of the device's child (F4.2, F4.3).

The child comes from the authenticated device, never from the request, and the lookup is scoped
with ``Actor.child_view`` (anti-IDOR). It only reads, so the route gives it the read-only unit of
work: a download never waits for the SQLite write lock. The stored signature is returned as is;
the server does not re-sign on download.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

from ogk_server.application.ports import Actor, DeviceRecord, PolicyRecord, UnitOfWork


class NoPolicy(Exception):
    """The child has no policy yet (heartbeat said version 0, so a correct agent never asks)."""

    code = "no_policy"

    def __init__(self) -> None:
        super().__init__(self.code)


class GetLatestPolicy:
    def __init__(self, uow: UnitOfWork) -> None:
        """``uow``: a read-only unit of work is enough, and the route passes one."""
        self._uow = uow

    async def __call__(self, device: DeviceRecord) -> PolicyRecord:
        async with self._uow as uow:
            record = await uow.policies.latest(device.child_id, Actor.child_view(device.child_id))
        if record is None:
            raise NoPolicy
        return record
