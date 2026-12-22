"""``DecideRequest``: the parent approves or rejects a child request (NT3, spec T-048 §2.2).

One transaction (05 §3.2): the owned request → closed if past its expiry → the PC that sent it → the
decision's command → the conditional ``decide`` (exactly one winner) → audit ``request.approved`` or
``request.rejected`` → commit. Only then is the command signed and pushed. The same decision again (a
lost 200) answers the stored outcome; anything else on a decided request is 409 ``request_closed``.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

import structlog
from ogk_core.domain.clock import Clock

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import (
    Actor,
    CommandPusher,
    DeviceRecord,
    FieldCipher,
    NewCommand,
    ProfileBindings,
    StoredRequest,
    UnitOfWork,
)
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.publish_policy import PublishPolicy, PublishResult
from ogk_server.application.request_commands import (
    DecisionCommands,
    expire_request,
    expires_at,
    push_after_commit,
    serving_device,
)
from ogk_server.application.requests import RequestRefused
from ogk_server.application.rule_changes import AllowSubject

log = structlog.get_logger(__name__)

Decision = Literal["approved", "rejected"]
BY_PARENT = "by_parent"


@dataclass(frozen=True)
class DecideResult:
    status: str
    cmd_id: uuid.UUID | None  # None: there was no PC to tell (a reject after the PC was removed)
    pushed: bool  # False: not connected now (the heartbeat delivers it), a repeat, or no command


@dataclass(frozen=True)
class _Outcome:
    status: str
    command: NewCommand | None
    device: DeviceRecord | None
    closed: bool = False  # True: the request had expired; the caller answers 409 after the commit
    policy_version: int | None = None  # an approved report published this version: nudge after the commit


class DecideRequest:
    def __init__(
        self,
        uow: UnitOfWork,
        signer: CommandSigner,
        pusher: CommandPusher,
        bindings: ProfileBindings,
        cipher: FieldCipher,
        clock: Clock,
        publisher: PublishPolicy,
        presets: PresetCatalog,
    ) -> None:
        """``publisher`` and ``presets``: an approved ``wrong_block`` allows its subject (D2)."""
        self._uow = uow
        self._signer = signer
        self._pusher = pusher
        self._bindings = bindings
        self._commands = DecisionCommands(cipher)
        self._clock = clock
        self._publisher = publisher
        self._presets = presets

    async def __call__(
        self, actor: Actor, child_id: uuid.UUID, request_id: uuid.UUID, decision: Decision, ip: str | None
    ) -> DecideResult:
        """Raises ``NotFound`` (404) and ``RequestRefused`` (409 ``request_closed`` / ``device_unavailable``)."""
        now = self._clock.wall().replace(microsecond=0)  # whole seconds: the signed times round-trip exactly
        async with self._uow as uow:
            row = await uow.requests.get_owned(child_id, request_id, actor)
            if row.status != "pending":
                return self._repeat(row, decision)
            if now >= expires_at(row):
                outcome = await self._expire(uow, actor, row, now)
            else:
                outcome = await self._decide(uow, actor, row, decision, now, ip)
            await uow.commit()
        pushed = self._push(outcome)
        if outcome.policy_version is not None:
            await self._publisher.nudge(row.child_id, outcome.policy_version)
        if outcome.closed:
            raise RequestRefused(409, "request_closed", request_status=outcome.status)
        log.info("child_request_decided", status=outcome.status, kind=row.kind, pushed=pushed)
        return DecideResult(outcome.status, outcome.command.id if outcome.command else None, pushed)

    @staticmethod
    def _repeat(row: StoredRequest, decision: Decision) -> DecideResult:
        if row.status == decision and row.decision_code == BY_PARENT:
            return DecideResult(row.status, row.cmd_id, pushed=False)  # a lost 200: nothing new
        raise RequestRefused(409, "request_closed", request_status=row.status)

    async def _expire(self, uow: UnitOfWork, actor: Actor, row: StoredRequest, now: datetime) -> _Outcome:
        expired, command, device = await expire_request(uow, self._commands, self._bindings, row, now)
        if not expired:
            await _lost_race(uow, actor, row)
        return _Outcome("rejected", command, device, closed=True)

    async def _decide(
        self, uow: UnitOfWork, actor: Actor, row: StoredRequest, decision: Decision, now: datetime, ip: str | None
    ) -> _Outcome:
        device = await serving_device(uow, self._bindings, row, actor)
        if device is None and decision == "approved":
            raise RequestRefused(409, "device_unavailable")  # the request stays pending until it expires
        published = await self._allow(uow, actor, row, ip) if decision == "approved" else None
        command = None if device is None else self._command_for(actor, row, decision, now)
        if device is not None and command is not None:
            await uow.commands.add(device, command)
        if not await uow.requests.decide(row.eid, decision, BY_PARENT, command.id if command else None, now):
            await _lost_race(uow, actor, row)
        audit = _audit(row, command) | ({} if published is None else {"policy_version": published.version})
        await uow.audit.append(actor, ip, f"request.{decision}", f"child:{row.child_id}", None, audit)
        nudge = published.version if published is not None and published.changed else None
        return _Outcome(decision, command, device, policy_version=nudge)

    async def _allow(self, uow: UnitOfWork, actor: Actor, row: StoredRequest, ip: str | None) -> PublishResult | None:
        """An approved report: the next signed policy allows its subject, in this transaction (D2).

        ``RuleLimitReached`` (409) leaves before anything is written. ``None`` for a ``more_time``.
        """
        if row.kind != "wrong_block" or row.subject is None:
            return None
        change = AllowSubject(row.subject, self._presets)
        return await self._publisher.publish_in(uow, actor, row.child_id, change, None, ip)

    def _command_for(self, actor: Actor, row: StoredRequest, decision: Decision, now: datetime) -> NewCommand:
        if decision == "approved" and row.kind == "more_time":
            return self._commands.grant(actor, row, now)
        return self._commands.decided(actor, row, decision, BY_PARENT, now)

    def _push(self, outcome: _Outcome) -> bool:
        if outcome.command is None or outcome.device is None:
            return False
        return push_after_commit(self._pusher, self._signer, outcome.device.id, outcome.command)


async def _lost_race(uow: UnitOfWork, actor: Actor, row: StoredRequest) -> None:
    """Another transaction decided first: answer with its outcome; leaving without commit drops our writes."""
    winner = await uow.requests.get_owned(row.child_id, row.eid, actor)
    raise RequestRefused(409, "request_closed", request_status=winner.status)


def _audit(row: StoredRequest, command: NewCommand | None) -> dict[str, Any]:
    """Codes and ids only: never the subject (NT2, spec T-048 §3.7)."""
    new: dict[str, Any] = {"kind": row.kind, "request_id": str(row.eid), "device_id": str(row.device_id)}
    if command is not None:
        new["cmd_id"] = str(command.id)
        if command.kind == "add_minutes":
            new["minutes"] = row.minutes
    return new
