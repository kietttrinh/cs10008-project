"""CommandIntake: the single path a command takes, whether the WebSocket or a heartbeat brought it.

Order: size and envelope shape, verification, save the id, publish, acknowledge. The id is
saved BEFORE the command is published, so a crash in between loses one command instead of
ever running it twice ("at most once").

"done" means the command was published on the agent bus. The bus logs and swallows handler
errors, and the screen time meter ignores a command while it has no policy (a lock also while
the enforcement gate is closed), so "done" does not prove a visible effect.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Literal

import structlog
from ogk_core.protocol.messages import SignedEnvelope

from ogk_agent.modules.command_body import CommandBody
from ogk_agent.modules.command_registry import CommandRegistry
from ogk_agent.modules.command_verifier import CommandRejected, CommandVerifier
from ogk_agent.store.seen_commands import SeenCommands, SeenCommandsError

log = structlog.get_logger()

MAX_COMMAND_BYTES = 8 * 1024
_MAX_UNSENT_ACKS = 64
_ACK_TIMEOUT_S = 10.0

AckResult = Literal["done", "rejected"]
Acknowledge = Callable[[str, AckResult, str], Awaitable[None]]


class CommandIntake:
    """Verify, run at most once, and tell the server what happened.

    Owner: SV-Client · Task: T-045
    """

    def __init__(
        self,
        *,
        verifier: CommandVerifier,
        seen: SeenCommands,
        registry: CommandRegistry,
        acknowledge: Acknowledge,
        ack_timeout_s: float = _ACK_TIMEOUT_S,
    ) -> None:
        self._verifier = verifier
        self._seen = seen
        self._registry = registry
        self._acknowledge = acknowledge
        self._ack_timeout_s = ack_timeout_s
        # Answers the server has not received yet. Memory only: a restart forgets them.
        self._unsent: dict[str, tuple[AckResult, str]] = {}
        self._running: set[asyncio.Task[None]] = set()

    def load(self) -> None:
        """Read the used ids now, so a damaged file is noticed at start and not at the first command."""
        self._seen.load()

    async def handle(self, data: object) -> None:
        """Take one envelope as parsed JSON. Refused input is logged with a code and dropped."""
        envelope = _parse_envelope(data)
        if envelope is None:
            log.warning("command_rejected", code="malformed")
            return
        verdict = self._verifier.check(envelope)
        if isinstance(verdict, CommandRejected):
            await self._refuse(verdict)
        else:
            # No `await` between the check above and the record in `_accept`: otherwise a
            # second delivery of the same command could pass the check in the gap.
            await self._accept(verdict.command)

    async def drain(self, timeout_s: float) -> None:
        """Give running commands a moment to finish, then cancel the rest (used when stopping)."""
        if not self._running:
            return
        _done, late = await asyncio.wait(set(self._running), timeout=timeout_s)
        for task in late:
            task.cancel()
        if late:
            await asyncio.wait(late)

    async def _refuse(self, verdict: CommandRejected) -> None:
        log.warning("command_rejected", code=verdict.code)
        if verdict.cmd_id is None:
            return
        # A redelivery is the chance to resend an answer that got lost. That earlier answer
        # wins: "replay" or "expired" must not replace "done".
        unsent = self._unsent.get(verdict.cmd_id)
        if unsent is not None:
            await self._send(verdict.cmd_id, *unsent)
        elif verdict.report:
            await self._send(verdict.cmd_id, "rejected", verdict.code)

    async def _accept(self, command: CommandBody) -> None:
        try:
            self._seen.record(command.cmd_id, command.not_after)
        except SeenCommandsError as exc:
            # Not run and not acknowledged, so the server offers it again later.
            log.error("command_not_recorded", code=exc.code)
            return
        task = asyncio.create_task(self._execute(command))
        self._running.add(task)
        task.add_done_callback(self._running.discard)
        # The id is used up now. Cancelling the delivery must not stop the command half way.
        await asyncio.shield(task)

    async def _execute(self, command: CommandBody) -> None:
        try:
            await self._registry.execute(command.cmd_id, command.kind, command.args)
        except Exception as exc:
            log.error("command_failed", error_type=type(exc).__name__)
            await self._send(command.cmd_id, "rejected", "execution_failed")
            return
        log.info("command_executed", kind=command.kind)
        await self._send(command.cmd_id, "done", "")

    async def _send(self, cmd_id: str, result: AckResult, code: str) -> None:
        sent = False
        try:
            async with asyncio.timeout(self._ack_timeout_s):
                await self._acknowledge(cmd_id, result, code)
            sent = True
        except Exception as exc:  # the type only: the text may hold the server address
            log.warning("command_ack_failed", error_type=type(exc).__name__)
        finally:  # also runs on cancellation
            if sent:
                self._unsent.pop(cmd_id, None)
            else:
                self._remember(cmd_id, result, code)

    def _remember(self, cmd_id: str, result: AckResult, code: str) -> None:
        self._unsent[cmd_id] = (result, code)
        while len(self._unsent) > _MAX_UNSENT_ACKS:
            del self._unsent[next(iter(self._unsent))]  # the oldest


def _parse_envelope(data: object) -> SignedEnvelope | None:
    """Size first, then the envelope shape. None for anything else."""
    try:
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        if len(text.encode("utf-8")) > MAX_COMMAND_BYTES:
            return None
        return SignedEnvelope.model_validate(data)
    except (ValueError, TypeError, RecursionError):
        return None
