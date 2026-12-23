"""``POST /heartbeat`` use case: the agent's check-in about once a minute (F4.6, 02 §7.2).

One write transaction: store the device's health snapshot (overwritten, no history: PRIVACY.md),
read the latest policy version of each child bound to the device, and audit a newly raised
``clock_tamper`` (F1.5).

Several profiles (spec T-084 §3.2, §3.10): the response lists the bound children's versions in
``latest_policy_versions`` when the request carried ``policy_versions`` and always for an idle
device (no binding), and every response carries ``contract: CONTRACT_VERSION``. No heartbeat
revokes a device: the map is only a hint, and an empty ``policy_versions`` is no acknowledgement
(T-084 §3.10, second revision of D10.2): an idle device is revoked by the ``done`` ack of its last
signed ``deprovision`` (``AckCommand``) or after 30 days of silence (``ExpireIdleDevices``), T-094.
"Newly" is decided against the stored snapshot, not memory, so a server restart does not audit
the same flag twice; and at most one row per device per ``CLOCK_TAMPER_AUDIT_WINDOW``, so a
device toggling the flag cannot flood the append-only log (review T-012 sec #3).
``server_time`` is read after the commit: a commit that waited for the write lock must not hand
the agent a time from before the wait.

``pending_commands`` carries the device's unacknowledged, unexpired commands (at most ``MAX_PENDING``,
oldest first), each rebuilt from its row so it is byte for byte the frame the WebSocket pushed (T-044).
The signed ``deprovision`` of every open ``device_removal`` comes first (T-094, ``removals.py``), then the
signed ``purge`` of every open ``history_purge`` (T-046, ``history.py``), then the stored commands.

Owner: SV-Server · Task: T-012, T-044, T-046, T-094
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import CONTRACT_VERSION, Heartbeat, HeartbeatResponse, SignedEnvelope

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.history import PurgeDelivery
from ogk_server.application.ports import (
    Actor,
    DeviceHealth,
    DeviceRecord,
    NotFound,
    ProfileBindings,
    UnitOfWork,
)
from ogk_server.application.removals import RemovalDelivery

MAX_PENDING = 20  # commands listed in one heartbeat answer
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
    def __init__(self, uow: UnitOfWork, clock: Clock, bindings: ProfileBindings, signer: CommandSigner) -> None:
        self._uow = uow
        self._clock = clock
        self._bindings = bindings
        self._signer = signer
        self._removals = RemovalDelivery(signer)
        self._purges = PurgeDelivery(signer)

    async def __call__(self, device: DeviceRecord, hb: Heartbeat) -> HeartbeatResponse:
        """``device`` comes from the verified token; ``hb.device_id`` must match it (anti-IDOR)."""
        if hb.device_id != device.id:
            raise DeviceMismatch
        health = DeviceHealth(hb.agent_version, frozenset(hb.flags))
        now = self._clock.wall()  # one instant for last_seen, minting and the audit window (review #140)
        async with self._uow as uow:
            try:
                previous = await uow.devices.record_heartbeat(device.id, now, health)
            except NotFound:
                raise DeviceNotActive from None
            children = await self._bindings.bound_children(device)
            await uow.profiles.record_versions(device.id, _reported_versions(hb, children))
            versions = {child: await uow.policies.latest_version(child, Actor.child_view(child)) for child in children}
            if CLOCK_TAMPER in health.flags and (previous is None or CLOCK_TAMPER not in previous.flags):
                await self._audit_clock_tamper(uow, device, now)
            commands = await self._pending(uow, device, health, previous, now)
            await uow.commit()
        return self._response(hb, children, versions, [c.model_dump(mode="json") for c in commands])

    async def _pending(
        self,
        uow: UnitOfWork,
        device: DeviceRecord,
        health: DeviceHealth,
        previous: DeviceHealth | None,
        now: datetime,
    ) -> list[SignedEnvelope]:
        """``deprovision`` (T-094), then ``purge`` (T-046), then the stored commands of T-044, at most
        ``MAX_PENDING`` in all.

        A new agent version may now know ``deprovision`` or clear its outbox: the wait after its refusals
        ends (D3), and the old version's silence about a delivered command is no refusal of the new one, so
        the expired command is re-minted at once instead of starting a new wait (review #140).
        """
        upgraded = previous is not None and previous.agent_version != health.agent_version
        if upgraded:
            await uow.removals.clear_wait(device.id)
            await uow.purges.clear_wait(device.id)
        seen = None if previous is None or upgraded else previous.last_seen
        signed = await self._removals.for_heartbeat(uow, device.id, now, seen)
        signed += await self._purges.for_heartbeat(uow, device.id, now, seen)
        signed = signed[:MAX_PENDING]
        stored = await uow.commands.pending_for_device(device.id, now, MAX_PENDING - len(signed))
        return [*signed, *(self._signer.sign(c) for c in stored)]

    def _response(
        self,
        hb: Heartbeat,
        children: tuple[uuid.UUID, ...],
        versions: dict[uuid.UUID, int],
        pending: list[dict[str, Any]],
    ) -> HeartbeatResponse:
        """``server_time`` is read here, after the commit. The map is set only when the spec says so."""
        # pending_commands and contract set explicitly: the route serializes with exclude_unset
        extra = {"latest_policy_versions": versions} if hb.policy_versions is not None or not children else {}
        return HeartbeatResponse(
            server_time=self._clock.wall(),
            latest_policy_version=_active_version(hb, children, versions),
            pending_commands=pending,
            contract=CONTRACT_VERSION,
            **extra,
        )

    async def _audit_clock_tamper(self, uow: UnitOfWork, device: DeviceRecord, now: datetime) -> None:
        target = f"device:{device.id}"
        if not await uow.audit.exists_since(CLOCK_TAMPER_AUDIT, target, now - CLOCK_TAMPER_AUDIT_WINDOW):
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


def _reported_versions(hb: Heartbeat, children: tuple[uuid.UUID, ...]) -> dict[uuid.UUID, int]:
    """What to store on each binding (T-012 Q7, T-094): the map as sent, or the scalar of a one-child PC.

    The scalar of a PC with several children is the *active* child's version: storing it would record
    which child was at the PC, so it is dropped. Unbound ids in the map are ignored by the repository.
    """
    if hb.policy_versions is not None:
        return dict(hb.policy_versions)
    return {children[0]: hb.policy_version} if len(children) == 1 else {}
