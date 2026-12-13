"""``GET /policy`` use case: the newest signed policy of a child bound to the device (F4.2, F4.3).

The device comes from the token. The request may name a child (spec T-084 §3.2), but only among
the children bound to that device: anything else is ``NoPolicy`` (the same answer as "no policy
yet", so it does not reveal whether the child exists), and this check runs **before** the caller's
``is_current`` so a 304 can never confirm the version of an unbound child. The lookup is scoped
with ``Actor.child_view`` (anti-IDOR). It only reads, so the route gives it the read-only unit of
work: a download never waits for the SQLite write lock. The stored signature is returned as is;
the server does not re-sign on download. An agent that is already up to date (``is_current``)
gets only the version back: the body, which can be MBs with large domain lists, is not loaded.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass

from ogk_server.application.ports import Actor, DeviceRecord, PolicyRecord, ProfileBindings, UnitOfWork


class NoPolicy(Exception):
    """The child has no policy yet (heartbeat said version 0, so a correct agent never asks)."""

    code = "no_policy"

    def __init__(self) -> None:
        super().__init__(self.code)


class ChildIdRequired(Exception):
    """Several children are bound and the request named none: 400 (T-084 §3.2)."""

    code = "child_id_required"

    def __init__(self) -> None:
        super().__init__(self.code)


@dataclass(frozen=True)
class PolicyNotModified:
    """The agent already holds the latest version (304): no body was read."""

    version: int


def _never(_version: int) -> bool:
    return False


class GetLatestPolicy:
    def __init__(self, uow: UnitOfWork, bindings: ProfileBindings) -> None:
        """``uow``: a read-only unit of work is enough, and the route passes one."""
        self._uow = uow
        self._bindings = bindings

    async def __call__(
        self,
        device: DeviceRecord,
        child_id: uuid.UUID | None = None,
        is_current: Callable[[int], bool] = _never,
    ) -> PolicyRecord | PolicyNotModified:
        """The latest policy of ``child_id`` (or of the only bound child), or ``PolicyNotModified``.

        ``is_current(latest version)`` is asked only after the binding was checked. Both reads run
        in one read transaction, so the version and the record agree.
        """
        child = await self._resolve(device, child_id)
        actor = Actor.child_view(child)
        async with self._uow as uow:
            version = await uow.policies.latest_version(child, actor)
            if version == 0:
                raise NoPolicy
            if is_current(version):
                return PolicyNotModified(version)
            record = await uow.policies.latest(child, actor)
        if record is None:  # unreachable inside one read transaction; kept as a guard
            raise NoPolicy
        return record

    async def _resolve(self, device: DeviceRecord, child_id: uuid.UUID | None) -> uuid.UUID:
        bound = await self._bindings.bound_children(device)
        if child_id is not None:
            if child_id not in bound:
                raise NoPolicy
            return child_id
        if len(bound) > 1:
            raise ChildIdRequired
        if not bound:
            raise NoPolicy
        return bound[0]
