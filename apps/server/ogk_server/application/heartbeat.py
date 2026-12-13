"""``POST /heartbeat`` use case: the agent's check-in about once a minute (F4.6, 02 §7.2).

One write transaction: store the device's health snapshot (overwritten, no history: PRIVACY.md),
read the latest policy version of each child bound to the device, and audit a newly raised
``clock_tamper`` (F1.5).

Several profiles (spec T-084 §3.2, §3.10): the response lists the bound children's versions in
``latest_policy_versions`` when the request carried ``policy_versions`` and always for an idle
device (no binding). An idle device that answers with an empty ``policy_versions`` has finished its
clean-up: it is revoked here, which is the only way a device leaves the idle state.
"Newly" is decided against the stored snapshot, not memory, so a server restart does not audit
the same flag twice; and at most one row per device per ``CLOCK_TAMPER_AUDIT_WINDOW``, so a
device toggling the flag cannot flood the append-only log (review T-012 sec #3).
``server_time`` is read after the commit: a commit that waited for the write lock must not hand
the agent a time from before the wait.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import Heartbeat, HeartbeatResponse

from ogk_server.application.ports import (
    Actor,
    DeviceHealth,
    DeviceRecord,
    NotFound,
    ProfileBindings,
    UnitOfWork,
)

CLOCK_TAMPER = "clock_tamper"
CLOCK_TAMPER_AUDIT = "device.clock_tamper_detected"
CLOCK_TAMPER_AUDIT_WINDOW = timedelta(hours=1)
DEPROVISIONED_AUDIT = "device.deprovisioned"


class HeartbeatError(Exception):
    """Base of the heartbeat refusals; ``code`` is the problem+json ``code``."""

    code = "heartbeat_error"

    def __init__(self) -> None:
        super().__init__(self.code)


class DeviceMismatch(HeartbeatError):
    """The body names another device than the access token: 403, nothing written."""

    code = "device_mismatch"


class DeviceNotActive(HeartbeatError):
    """The device was revoked after authentication: the same 401 as a revoked token."""

    code = "invalid_token"


class RecordHeartbeat:
    def __init__(self, uow: UnitOfWork, clock: Clock, bindings: ProfileBindings) -> None:
        self._uow = uow
        self._clock = clock
        self._bindings = bindings

    async def __call__(self, device: DeviceRecord, hb: Heartbeat) -> HeartbeatResponse:
        """``device`` comes from the verified token; ``hb.device_id`` must match it (anti-IDOR)."""
        if hb.device_id != device.id:
            raise DeviceMismatch
        health = DeviceHealth(hb.policy_version, hb.agent_version, frozenset(hb.flags))
        async with self._uow as uow:
            try:
                previous = await uow.devices.record_heartbeat(device.id, self._clock.wall(), health)
            except NotFound:
                raise DeviceNotActive from None
            children = await self._bindings.bound_children(device)
            if not children and hb.policy_versions == {}:
                await self._deprovision(uow, device)
            versions = {child: await uow.policies.latest_version(child, Actor.child_view(child)) for child in children}
            if CLOCK_TAMPER in health.flags and (previous is None or CLOCK_TAMPER not in previous.flags):
                await self._audit_clock_tamper(uow, device)
            await uow.commit()
        return self._response(hb, children, versions)

    def _response(
        self, hb: Heartbeat, children: tuple[uuid.UUID, ...], versions: dict[uuid.UUID, int]
    ) -> HeartbeatResponse:
        """``server_time`` is read here, after the commit. The map is set only when the spec says so."""
        # pending_commands set explicitly: the route serializes with exclude_unset (T-044 fills it)
        extra = {"latest_policy_versions": versions} if hb.policy_versions is not None or not children else {}
        return HeartbeatResponse(
            server_time=self._clock.wall(),
            latest_policy_version=_active_version(hb, children, versions),
            pending_commands=[],
            **extra,
        )

    async def _deprovision(self, uow: UnitOfWork, device: DeviceRecord) -> None:
        """The idle device confirmed its clean-up (T-084 §3.10): revoke it. Evicted from the cache on commit."""
        if await uow.devices.revoke(device.id, Actor.system()):
            await uow.audit.append(Actor.system(), None, DEPROVISIONED_AUDIT, f"device:{device.id}")

    async def _audit_clock_tamper(self, uow: UnitOfWork, device: DeviceRecord) -> None:
        target = f"device:{device.id}"
        if not await uow.audit.exists_since(CLOCK_TAMPER_AUDIT, target, self._clock.wall() - CLOCK_TAMPER_AUDIT_WINDOW):
            await uow.audit.append(Actor.system(), None, CLOCK_TAMPER_AUDIT, target)


def _active_version(hb: Heartbeat, children: tuple[uuid.UUID, ...], versions: dict[uuid.UUID, int]) -> int:
    """``latest_policy_version``: the active child's, never another child's (T-084 §3.2).

    A key ``active_child_id`` sent at all (even ``null``) is a multi-profile agent: ``null`` or an
    unbound child gives 0. With no key (revision 1) the only bound child counts, else 0.
    """
    if hb.active_child_id is not None:
        return versions.get(hb.active_child_id, 0)
    if "active_child_id" in hb.model_fields_set:
        return 0
    return versions[children[0]] if len(children) == 1 else 0
