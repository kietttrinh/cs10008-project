"""``AckCommand`` use case: the agent says whether a command ran (``done``) or was refused (``rejected``).

One conditional ``UPDATE`` limited to the authenticated device, so another device's command is never
touched and the first answer wins. The caller always gets the same "nothing to report", whether a row
matched, the command is unknown, belongs to another device or was already acked (spec T-044 D4): a 404
would reveal ids and would turn every ack of an unstored ``refresh_policy`` nudge into a warning on the
agent. A late ack of a command that has expired is still recorded: what the agent really did wins over
the lazy expiry.

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import uuid

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import CommandAck

from ogk_server.application.ports import DeviceRecord, UnitOfWork

log = structlog.get_logger(__name__)


class AckCommand:
    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self, device: DeviceRecord, cmd_id: uuid.UUID, ack: CommandAck) -> None:
        async with self._uow as uow:
            changed = await uow.commands.ack(cmd_id, device.id, ack.result, ack.code, self._clock.wall())
            await uow.commit()
        if changed:
            log.info("command_acked", cmd_id=str(cmd_id), code=ack.code, status=ack.result)
