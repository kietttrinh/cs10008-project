"""Which children a PC serves: ``BindProfile`` adds one (T-110), ``UnbindProfile`` removes one (T-094).

``BindProfile``: a paired PC trades a parent's pairing code for one more child (T-084 §3.2, §3.3). One
write transaction locks the device row, so the cap cannot be raced, then checks, uses up the code,
inserts the binding, cancels an open removal of the pair and audits. The code is the idempotency key: a
retry after a lost 201 finds it used for a child this PC already serves and gets the same child back.

``UnbindProfile`` (T-084 §3.2, §3.10): one write transaction deletes the binding, opens its
``device_removal`` row, mints the first signed ``deprovision`` and appends the audit row
``device.profile_unbound`` (target ``child:<cid>``, so the child can see who removed them from a PC,
NT4/NT5). The route pushes the returned command over the WebSocket after the commit; the heartbeat
delivers it otherwise. A PC left with no binding is **idle**: still active, it only waits for its
clean-up (revoked when every removal is done).

Owner: SV-Server · Task: T-094, T-110, T-111
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import MAX_PROFILES_PER_DEVICE, ProfileBindRequest, SignedEnvelope

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.enroll import (
    EnrollCodeNotFound,
    EnrollCodeUsed,
    EnrollError,
    claim_code,
    enroll_code_hash,
    require_fresh,
)
from ogk_server.application.heartbeat import DeviceNotActive
from ogk_server.application.ports import Actor, DeviceRecord, EnrollCodeRecord, NotFound, UnitOfWork
from ogk_server.application.removals import remove_binding

log = structlog.get_logger(__name__)

PROFILE_BOUND = "device.profile_bound"
PROFILE_UNBOUND = "device.profile_unbound"


class DeviceIdle(EnrollError):
    """409: a PC with no child left only finishes its clean-up; it is paired again with ``/enroll``."""

    code = "device_idle"


class ProfileLimitReached(EnrollError):
    """409: the PC already serves ``limit`` children (T-084 D9). The code is not used up."""

    code = "profile_limit"
    limit = MAX_PROFILES_PER_DEVICE


@dataclass(frozen=True)
class BindResult:
    child_id: uuid.UUID
    created: bool  # False: the PC already served this child


class BindProfile:
    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(
        self, device: DeviceRecord, device_id: uuid.UUID, req: ProfileBindRequest, ip: str | None
    ) -> BindResult:
        """``device`` comes from the verified token; the path's ``device_id`` must match it (anti-IDOR)."""
        if device_id != device.id:
            raise NotFound
        async with self._uow as uow:
            if not await uow.devices.lock_active(device.id):
                raise DeviceNotActive  # revoked after authentication
            now = self._clock.wall()
            code = await self._family_code(uow, device, enroll_code_hash(req.code))
            children = await uow.profiles.bound_children(device.id)
            bound = code.child_id in children
            if code.used_at is not None:
                if not bound:
                    raise EnrollCodeUsed
                return BindResult(code.child_id, created=False)  # a retry: nothing to write
            require_fresh(code, now)
            if not children:
                raise DeviceIdle
            if not bound and len(children) >= MAX_PROFILES_PER_DEVICE:
                raise ProfileLimitReached
            await claim_code(uow, code, now)
            await self._record(uow, device.id, code, now, ip, bind=not bound)
            await uow.commit()
        if not bound:
            log.info("profile_bound", device_id=str(device.id), child_id=str(code.child_id))
        return BindResult(code.child_id, created=not bound)

    @staticmethod
    async def _family_code(uow: UnitOfWork, device: DeviceRecord, code_hash: str) -> EnrollCodeRecord:
        """The code if this family issued it. Checked before "used" and "expired": both would tell a
        stranger's PC that the code exists."""
        code = await uow.enroll_codes.get(code_hash)
        if code is None or code.parent_id != device.parent_id:
            raise EnrollCodeNotFound
        return code

    @staticmethod
    async def _record(
        uow: UnitOfWork, device_id: uuid.UUID, code: EnrollCodeRecord, now: datetime, ip: str | None, *, bind: bool
    ) -> None:
        """Audit the consent the code stands for and, for a new child, write and audit the binding."""
        actor, target = Actor.parent(code.parent_id), f"child:{code.child_id}"  # who issued the code
        new = {"device_id": str(device_id)}
        await uow.audit.append(actor, ip, "consent_recorded", target, new=new)
        if not bind:
            return
        if not await uow.profiles.bind(device_id, code.child_id, now):
            raise EnrollCodeNotFound  # the insert's own same-family rule refused (defence in depth)
        await uow.removals.delete_pending(device_id, code.child_id)
        await uow.audit.append(actor, ip, PROFILE_BOUND, target, new=new)


@dataclass(frozen=True)
class UnbindResult:
    envelope: SignedEnvelope  # the first deprovision, to push after the commit
    device_idle: bool


async def unbind_child(
    uow: UnitOfWork, signer: CommandSigner, actor: Actor, device_id: uuid.UUID, child_id: uuid.UUID,
    ip: str | None, now: datetime,
) -> UnbindResult:  # fmt: skip
    """Remove the child from one PC in ``uow``'s transaction: binding, removal row, first command, audit row.

    ``NotFound`` when the PC is not the parent's, is revoked, or does not serve the child. Shared with
    the deletion of the child (T-111).
    """
    if not await uow.profiles.unbind(device_id, child_id, actor):
        raise NotFound
    envelope = await remove_binding(uow, signer, device_id, child_id, now)
    idle = not await uow.profiles.bound_children(device_id)
    new = {"device_id": str(device_id), "device_idle": idle}
    await uow.audit.append(actor, ip, PROFILE_UNBOUND, f"child:{child_id}", new=new)
    return UnbindResult(envelope, idle)


class UnbindProfile:
    def __init__(self, uow: UnitOfWork, signer: CommandSigner, clock: Clock) -> None:
        self._uow = uow
        self._signer = signer
        self._clock = clock

    async def __call__(self, actor: Actor, device_id: uuid.UUID, child_id: uuid.UUID, ip: str | None) -> UnbindResult:
        """``NotFound`` (404) for a device the parent does not own, a revoked one, or a child not bound to it."""
        async with self._uow as uow:
            result = await unbind_child(uow, self._signer, actor, device_id, child_id, ip, self._clock.wall())
            await uow.commit()
        log.info("profile_unbound", device_id=str(device_id), child_id=str(child_id), device_idle=result.device_idle)
        return result
