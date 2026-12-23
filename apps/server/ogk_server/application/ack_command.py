"""``AckCommand`` use case: the agent says whether a command ran (``done``) or was refused (``rejected``).

One conditional ``UPDATE`` limited to the authenticated device, so another device's command is never
touched and the first answer wins. The caller always gets the same "nothing to report", whether a row
matched, the command is unknown, belongs to another device or was already acked (spec T-044 D4): a 404
would reveal ids and would turn every ack of an unstored ``refresh_policy`` nudge into a warning on the
agent. A late ack of a command that has expired is still recorded: what the agent really did wins over
the lazy expiry.

An id that matches no stored command may be a ``deprovision`` (T-094): it closes the device's removal
instead, and the last ``done`` of an idle PC revokes it in the same transaction. Otherwise it may be a
``purge`` (T-046): ``done`` deletes the ``history_purge`` row, which reopens the PC's uploads for that child.

Owner: SV-Server · Task: T-044, T-046, T-094
"""

from __future__ import annotations

import uuid

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import CommandAck

from ogk_server.application.ports import DeviceRecord, UnitOfWork
from ogk_server.application.removals import DEPROVISIONED, finished, retire_device

log = structlog.get_logger(__name__)


class AckCommand:
    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self, device: DeviceRecord, cmd_id: uuid.UUID, ack: CommandAck) -> None:
        now = self._clock.wall()
        retired = False
        async with self._uow as uow:
            changed = await uow.commands.ack(cmd_id, device.id, ack.result, ack.code, now)
            if not changed:
                await uow.devices.lock_active(device.id)  # acks of one PC decide its revoke one at a time
                removal = await uow.removals.close(device.id, cmd_id, ack.result, ack.code, now)
                changed = removal is not None
                if removal is not None and removal.done_at is not None and await finished(uow, device.id):
                    retired = await retire_device(uow, device.id, DEPROVISIONED)
                if removal is None:
                    changed = await uow.purges.close(device.id, cmd_id, ack.result, ack.code, now) is not None
            await uow.commit()
        if changed:
            log.info("command_acked", cmd_id=str(cmd_id), code=ack.code, status=ack.result)
        if retired:
            log.info("device_deprovisioned", device_id=str(device.id))
