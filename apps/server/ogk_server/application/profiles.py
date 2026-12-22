"""``UnbindProfile``: a parent removes one child from one of their PCs (T-084 §3.2, §3.10; T-094).

One write transaction deletes the binding, opens its ``device_removal`` row, mints the first signed
``deprovision`` and appends the audit row ``device.profile_unbound`` (target ``child:<cid>``, so the
child can see who removed them from a PC, NT4/NT5). The route pushes the returned command over the
WebSocket after the commit; the heartbeat delivers it otherwise. A PC left with no binding is
**idle**: still active, it only waits for its clean-up (revoked when every removal is done).

Owner: SV-Server · Task: T-094
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import Actor, NotFound, UnitOfWork
from ogk_server.application.removals import remove_binding

log = structlog.get_logger(__name__)

PROFILE_UNBOUND = "device.profile_unbound"


@dataclass(frozen=True)
class UnbindResult:
    envelope: SignedEnvelope  # the first deprovision, to push after the commit
    device_idle: bool


class UnbindProfile:
    def __init__(self, uow: UnitOfWork, signer: CommandSigner, clock: Clock) -> None:
        self._uow = uow
        self._signer = signer
        self._clock = clock

    async def __call__(self, actor: Actor, device_id: uuid.UUID, child_id: uuid.UUID, ip: str | None) -> UnbindResult:
        """``NotFound`` (404) for a device the parent does not own, a revoked one, or a child not bound to it."""
        async with self._uow as uow:
            if not await uow.profiles.unbind(device_id, child_id, actor):
                raise NotFound
            now = self._clock.wall()
            envelope = await remove_binding(uow, self._signer, device_id, child_id, now)
            idle = not await uow.profiles.bound_children(device_id)
            new = {"device_id": str(device_id), "device_idle": idle}
            await uow.audit.append(actor, ip, PROFILE_UNBOUND, f"child:{child_id}", new=new)
            await uow.commit()
        log.info("profile_unbound", device_id=str(device_id), child_id=str(child_id), device_idle=idle)
        return UnbindResult(envelope, idle)
