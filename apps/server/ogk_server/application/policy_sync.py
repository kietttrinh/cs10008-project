"""``GET /policy`` use case: the newest signed policy of the device's child (F4.2, F4.3).

The child comes from the authenticated device, never from the request, and the lookup is scoped
with ``Actor.child_view`` (anti-IDOR). It only reads, so the route gives it the read-only unit of
work: a download never waits for the SQLite write lock. The stored signature is returned as is;
the server does not re-sign on download. An agent that is already up to date (``is_current``)
gets only the version back: the body, which can be MBs with large domain lists, is not loaded.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ogk_server.application.ports import Actor, DeviceRecord, PolicyRecord, UnitOfWork


class NoPolicy(Exception):
    """The child has no policy yet (heartbeat said version 0, so a correct agent never asks)."""

    code = "no_policy"

    def __init__(self) -> None:
        super().__init__(self.code)


@dataclass(frozen=True)
class PolicyNotModified:
    """The agent already holds the latest version (304): no body was read."""

    version: int


def _never(_version: int) -> bool:
    return False


class GetLatestPolicy:
    def __init__(self, uow: UnitOfWork) -> None:
        """``uow``: a read-only unit of work is enough, and the route passes one."""
        self._uow = uow

    async def __call__(
        self, device: DeviceRecord, is_current: Callable[[int], bool] = _never
    ) -> PolicyRecord | PolicyNotModified:
        """The latest policy, or ``PolicyNotModified`` if ``is_current(latest version)``.

        Both reads run in one read transaction, so the version and the record agree.
        """
        actor = Actor.child_view(device.child_id)
        async with self._uow as uow:
            version = await uow.policies.latest_version(device.child_id, actor)
            if version == 0:
                raise NoPolicy
            if is_current(version):
                return PolicyNotModified(version)
            record = await uow.policies.latest(device.child_id, actor)
        if record is None:  # unreachable inside one read transaction; kept as a guard
            raise NoPolicy
        return record
