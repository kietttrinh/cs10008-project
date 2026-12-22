"""``SendCommand`` use case: a parent's Lock / Unlock / Add time becomes a stored, audited, signed command.

One transaction (05 §3.2): owned device → child bound to it → insert the command and ``command.issued``
audit row → commit. Only after the commit is the command signed and pushed to the device's WebSocket, so
an ack can never arrive for a row that does not exist yet. The push only queues a frame and can never
fail the request: if the PC is not connected, the next heartbeat carries the same signed command.

The sender's name comes from the session's ``Actor``, never from the request body (NT4). It is fitted to
the agent's ``CommandBody`` before signing: a name the agent refuses would drop the whole command.

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import MAX_ACTOR_DISPLAY

from ogk_server.application.command_envelope import COMMAND_LIFETIME, CommandSigner
from ogk_server.application.ports import (
    Actor,
    CommandPusher,
    CommandRecord,
    EncryptedColumn,
    FieldCipher,
    NewCommand,
    NotFound,
    ProfileBindings,
    UnitOfWork,
)

log = structlog.get_logger(__name__)

ParentCommandKind = Literal["lock", "unlock", "add_minutes"]
AUDIT_ACTION = "command.issued"


def display_for_child(display: str | None) -> str | None:
    """The session name as the agent accepts it: trimmed, at most ``MAX_ACTOR_DISPLAY`` characters, else ``None``.

    Cut, never refused: refusing would leave the parent unable to lock the PC because of their own name.
    A blank name becomes ``None`` and the lock screen shows its fallback text (review #123, item 3).
    """
    name = (display or "").strip()[:MAX_ACTOR_DISPLAY].rstrip()
    return name or None


@dataclass(frozen=True)
class SendResult:
    cmd_id: uuid.UUID
    not_after: datetime
    pushed: bool  # False: the PC is not connected right now; the heartbeat will deliver it


class SendCommand:
    def __init__(
        self,
        uow: UnitOfWork,
        signer: CommandSigner,
        pusher: CommandPusher,
        bindings: ProfileBindings,
        cipher: FieldCipher,
        clock: Clock,
    ) -> None:
        self._uow = uow
        self._signer = signer
        self._pusher = pusher
        self._bindings = bindings
        self._cipher = cipher
        self._clock = clock

    async def __call__(
        self,
        actor: Actor,
        device_id: uuid.UUID,
        child_id: uuid.UUID,
        kind: ParentCommandKind,
        minutes: int | None,
        ip: str | None,
    ) -> SendResult:
        """Raises ``NotFound`` (404) for a device the parent does not own, a revoked one, or a child not bound to it."""
        if actor.role != "parent" or actor.id is None:
            raise NotFound  # only a parent sends commands; the operator has no child data (T-050)
        command = self._new_command(actor, actor.id, child_id, kind, minutes)
        await self._store(actor, device_id, command, minutes, ip)
        return SendResult(command.id, command.not_after, self._push(device_id, command))

    def _new_command(
        self, actor: Actor, sender: uuid.UUID, child_id: uuid.UUID, kind: str, minutes: int | None
    ) -> NewCommand:
        now = self._clock.wall().replace(microsecond=0)  # whole seconds: the signed times round-trip exactly
        cmd_id = uuid.uuid4()  # chosen first: the sender's name is sealed to this row (spec T-051 D1)
        return NewCommand(
            id=cmd_id,
            child_id=child_id,
            kind=kind,
            args={} if minutes is None else {"minutes": minutes},
            created_by=sender,
            actor_display_enc=self._encrypted_display(cmd_id, actor.display),
            created_at=now,
            not_after=now + COMMAND_LIFETIME,
        )

    def _encrypted_display(self, cmd_id: uuid.UUID, display: str | None) -> str | None:
        name = display_for_child(display)
        return None if name is None else self._cipher.encrypt(EncryptedColumn.COMMAND_ACTOR_DISPLAY, cmd_id, name)

    async def _store(
        self, actor: Actor, device_id: uuid.UUID, command: NewCommand, minutes: int | None, ip: str | None
    ) -> None:
        async with self._uow as uow:
            device = await uow.devices.get_owned(device_id, actor)
            if command.child_id not in await self._bindings.bound_children(device):
                raise NotFound  # a child of this parent, but not served by this PC (or someone else's child)
            await uow.commands.add(device, command)
            new = {"kind": command.kind, "device_id": str(device.id), "cmd_id": str(command.id)}
            if minutes is not None:
                new["minutes"] = minutes
            await uow.audit.append(actor, ip, AUDIT_ACTION, f"child:{command.child_id}", None, new)
            await uow.commit()

    def _push(self, device_id: uuid.UUID, command: NewCommand) -> bool:
        """Best effort, after the commit: sign what was stored and queue it for the WebSocket."""
        try:
            record = CommandRecord(
                id=command.id,
                device_id=device_id,
                child_id=command.child_id,
                kind=command.kind,
                args=command.args,
                created_by=command.created_by,
                actor_display_enc=command.actor_display_enc,
                created_at=command.created_at,
                not_after=command.not_after,
                status="pending",
                result=None,
                code=None,
                acked_at=None,
            )
            return self._pusher.push(device_id, self._signer.sign(record))
        except Exception:  # the command is stored; the heartbeat still delivers it (F4.6)
            log.warning("command_push_failed", cmd_id=str(command.id), kind=command.kind)
            return False
