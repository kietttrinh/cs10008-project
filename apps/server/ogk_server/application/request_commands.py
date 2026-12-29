"""The commands that carry a child request's outcome to the PC (NT3, spec T-048 D1, D3, D6).

* an approved ``more_time`` → ``add_minutes`` with ``request_id``: 5 minutes, a grant must be fresh;
* every other outcome → ``request_decided``: 12 hours, so a PC that was offline still hears it. A
  replay is harmless: the agent matches it to the request id (T-100 §2.4).

The sender's name is sealed to the command row, as for a parent's own command (T-044, T-051).
``push_after_commit`` signs what was stored and queues it; it never fails the caller (F4.6).

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

import structlog
from ogk_core.protocol.messages import REQUEST_DECIDED

from ogk_server.application.command_envelope import COMMAND_LIFETIME, CommandSigner
from ogk_server.application.ports import (
    Actor,
    CommandPusher,
    CommandRecord,
    DeviceRecord,
    EncryptedColumn,
    FieldCipher,
    NewCommand,
    NotFound,
    StoredRequest,
    UnitOfWork,
)
from ogk_server.application.send_command import display_for_child

log = structlog.get_logger(__name__)

MORE_TIME_TTL = timedelta(minutes=30)  # the child waits behind the tray lock (D3)
REPORT_TTL = timedelta(hours=24)  # the agent's own SENT_LIMIT (T-100)
REQUEST_DECISION_LIFETIME = timedelta(hours=12)  # under the agent's 24 h MAX_LIFETIME, room for clock skew (D6)
NOTICE_GRACE = timedelta(minutes=2)  # after an `add_minutes` expired unacked: room for a late ack (§2.3)


def expires_at(row: StoredRequest) -> datetime:
    return row.created_at + (MORE_TIME_TTL if row.kind == "more_time" else REPORT_TTL)


class DecisionCommands:
    """Builds the ``NewCommand`` of each outcome; pure apart from the cipher."""

    def __init__(self, cipher: FieldCipher) -> None:
        self._cipher = cipher

    def grant(self, actor: Actor, row: StoredRequest, now: datetime) -> NewCommand:
        """The approved ``more_time``: exactly the minutes asked (D5)."""
        args: dict[str, object] = {"minutes": row.minutes, "request_id": str(row.eid)}
        return self._new(actor, row, "add_minutes", args, now, COMMAND_LIFETIME)

    def decided(self, actor: Actor | None, row: StoredRequest, decision: str, code: str, now: datetime) -> NewCommand:
        """``request_decided``; ``actor=None`` is the system (expiry, not delivered): no sender name."""
        args: dict[str, object] = {"request_id": str(row.eid), "decision": decision, "reason_code": code}
        return self._new(actor, row, REQUEST_DECIDED, args, now, REQUEST_DECISION_LIFETIME)

    def _new(
        self,
        actor: Actor | None,
        row: StoredRequest,
        kind: str,
        args: dict[str, object],
        now: datetime,
        life: timedelta,
    ) -> NewCommand:
        cmd_id = uuid.uuid4()  # chosen first: the sender's name is sealed to this row (spec T-051 D1)
        name = None if actor is None else display_for_child(actor.display)
        sealed = None if name is None else self._cipher.encrypt(EncryptedColumn.COMMAND_ACTOR_DISPLAY, cmd_id, name)
        return NewCommand(
            id=cmd_id,
            child_id=row.child_id,
            kind=kind,
            args=args,
            created_by=None if actor is None else actor.id,
            actor_display_enc=sealed,
            created_at=now,
            not_after=now + life,
        )


def push_after_commit(pusher: CommandPusher, signer: CommandSigner, device_id: uuid.UUID, command: NewCommand) -> bool:
    """Best effort: sign the stored command and queue it for the WebSocket; the heartbeat delivers it otherwise."""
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
        return pusher.push(device_id, signer.sign(record))
    except Exception:  # the command is stored; the heartbeat still delivers it (F4.6)
        log.warning("command_push_failed", cmd_id=str(command.id), kind=command.kind)
        return False


async def serving_device(uow: UnitOfWork, row: StoredRequest, actor: Actor | None) -> DeviceRecord | None:
    """The request's PC if it is still active and still serves the child; ``None`` otherwise.

    A parent reads it through ``get_owned`` (anti-IDOR); the system (expiry) through ``get_active``. The
    binding is read in the caller's write transaction, so an unbind cannot slip in before the commit.
    """
    try:
        device = (
            await uow.devices.get_active(row.device_id)
            if actor is None
            else await uow.devices.get_owned(row.device_id, actor)
        )
    except NotFound:
        return None
    if device is None or row.child_id not in await uow.profiles.bound_children(device.id):
        return None
    return device


async def expire_request(
    uow: UnitOfWork, commands: DecisionCommands, row: StoredRequest, now: datetime
) -> tuple[bool, NewCommand | None, DeviceRecord | None]:
    """Close an unanswered request as ``rejected`` / ``expired`` with a system ``request_decided`` (D3).

    Returns ``(expired, command, device)``; ``expired`` is False when someone decided it first. No audit:
    nobody decided (D8). The caller commits, then pushes the command.
    """
    device = await serving_device(uow, row, None)
    command = None if device is None else commands.decided(None, row, "rejected", "expired", now)
    if device is not None and command is not None:
        await uow.commands.add(device, command)
    expired = await uow.requests.decide(row.eid, "rejected", "expired", command.id if command else None, now)
    return expired, command, device
