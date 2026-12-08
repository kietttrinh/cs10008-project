"""``POST /heartbeat`` use case: the agent's check-in about once a minute (F4.6, 02 §7.2).

One write transaction: store the device's health snapshot (overwritten, no history: PRIVACY.md),
read the latest policy version of its child, and audit a newly raised ``clock_tamper`` (F1.5).
"Newly" is decided against the stored snapshot, not memory, so a server restart does not audit
the same flag twice; and at most one row per device per ``CLOCK_TAMPER_AUDIT_WINDOW``, so a
device toggling the flag cannot flood the append-only log (review T-012 sec #3).
``server_time`` is read after the commit: a commit that waited for the write lock must not hand
the agent a time from before the wait.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

from datetime import timedelta

from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import Heartbeat, HeartbeatResponse

from ogk_server.application.ports import Actor, DeviceHealth, DeviceRecord, NotFound, UnitOfWork

CLOCK_TAMPER = "clock_tamper"
CLOCK_TAMPER_AUDIT = "device.clock_tamper_detected"
CLOCK_TAMPER_AUDIT_WINDOW = timedelta(hours=1)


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
    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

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
            latest = await uow.policies.latest_version(device.child_id, Actor.child_view(device.child_id))
            if CLOCK_TAMPER in health.flags and (previous is None or CLOCK_TAMPER not in previous.flags):
                await self._audit_clock_tamper(uow, device)
            await uow.commit()
        # pending_commands set explicitly: the route serializes with exclude_unset (T-044 fills it)
        return HeartbeatResponse(server_time=self._clock.wall(), latest_policy_version=latest, pending_commands=[])

    async def _audit_clock_tamper(self, uow: UnitOfWork, device: DeviceRecord) -> None:
        target = f"device:{device.id}"
        if not await uow.audit.exists_since(CLOCK_TAMPER_AUDIT, target, self._clock.wall() - CLOCK_TAMPER_AUDIT_WINDOW):
            await uow.audit.append(Actor.system(), None, CLOCK_TAMPER_AUDIT, target)
