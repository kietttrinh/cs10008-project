"""``GetCommandStatus`` use case: what happened to a command, for the parent's dashboard (spec T-044 D6).

Read only. The device must be one the parent owns and the command one of that device (``NotFound``
otherwise, a 404). An unbinding stores ``expired`` (T-112); otherwise it is computed here, because no job
rewrites old rows: a ``pending`` command whose ``not_after`` has passed is reported as ``expired`` (the PC
never ran it, or its ack is lost).
A late ack still turns the row into ``acked`` (``AckCommand``), so the real outcome wins.

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, replace

from ogk_core.domain.clock import Clock

from ogk_server.application.ports import Actor, CommandRecord, UnitOfWork


@dataclass(frozen=True)
class CommandStatus:
    """``status``: ``pending`` | ``acked`` | ``expired``; ``result``/``code`` only once acked."""

    command: CommandRecord


class GetCommandStatus:
    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self, actor: Actor, device_id: uuid.UUID, cmd_id: uuid.UUID) -> CommandStatus:
        async with self._uow as uow:
            device = await uow.devices.get_owned(device_id, actor)
            record = await uow.commands.get_owned(cmd_id, device)
        if record.status == "pending" and self._clock.wall() >= record.not_after:
            record = replace(record, status="expired")
        return CommandStatus(record)
