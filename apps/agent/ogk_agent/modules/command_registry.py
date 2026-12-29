"""CommandRegistry (Command pattern): one object per command kind, looked up by its wire name.

Commands usually publish on the bus. When acknowledgement depends on a handler's result,
the registry calls that handler directly so its errors reach command intake.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import replace
from inspect import signature
from typing import Literal, cast, get_args

from ogk_agent.modules.command_body import CommandArgs
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.event_bus import EventBus

# The same names as `CommandReceived.kind`; a test fails if the two lists ever differ.
CommandKind = Literal["lock", "unlock", "add_minutes", "refresh_policy", "purge"]
RegistryKind = Literal[CommandKind, "request_decided", "deprovision"]
DecideRequest = Callable[[str, Literal["approved", "rejected"], str], Awaitable[None]]
ClearData = Callable[[], Awaitable[None] | None] | Callable[[str | None], Awaitable[None] | None]
DeprovisionChild = Callable[[str], Awaitable[None]]
GrantChildMinutes = Callable[[str, str, int, str | None], Awaitable[int]]


class CommandNotApplied(Exception):
    """The command was understood but changed nothing; the server must hear "rejected" with this code.

    Owner: SV-Client · Task: T-100
    """

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class Command(ABC):
    """One kind of urgent command.

    Owner: SV-Client · Task: T-045
    """

    def __init__(self, kind: RegistryKind) -> None:
        self.kind = kind

    @abstractmethod
    async def execute(
        self, cmd_id: str, args: CommandArgs, *, child_id: str | None = None, actor_display: str | None = None
    ) -> int | None:
        """Execute a verified command and return minutes when there is a history item to record.

        A lock returns zero because it has no duration. None means there is no history item.
        `actor_display` is the sending parent's signed name; only a command that shows it uses it.

        Owner: SV-Client · Task: T-075
        """


class BusCommand(Command):
    """Hand the command to whoever listens on the agent bus.

    Owner: SV-Client · Task: T-045
    """

    def __init__(self, kind: CommandKind, bus: EventBus) -> None:
        super().__init__(kind)
        self._bus = bus
        self._bus_kind = kind

    async def execute(
        self, cmd_id: str, args: CommandArgs, *, child_id: str | None = None, actor_display: str | None = None
    ) -> int | None:
        # An absent value stays absent: the meter reads a missing "minutes" as "use the default".
        params = args.model_dump(exclude_none=True)
        await self._bus.publish(
            CommandReceived(cmd_id, self._bus_kind, params, child_id=child_id, actor_display=actor_display)
        )
        return None


_UNLOCK_MINUTES = 15  # the meter's default for an `unlock` without a length


class ScopedLockCommand(BusCommand):
    """A `lock` for a child who is not active does nothing; an `unlock` edits his ledger (T-084 §3.8).

    Owner: SV-Client · Task: T-084
    """

    def __init__(
        self,
        kind: Literal["lock", "unlock"],
        bus: EventBus,
        *,
        active_child: Callable[[], str | None] | None = None,
        absent: Callable[[str, int], Awaitable[int | None]] | None = None,
        apply: Callable[[CommandReceived], Awaitable[int | None]] | None = None,
    ) -> None:
        super().__init__(kind, bus)
        self._active_child = active_child
        self._apply = apply
        self._absent = absent  # `unlock` changes the saved state of a child who is away

    async def execute(
        self, cmd_id: str, args: CommandArgs, *, child_id: str | None = None, actor_display: str | None = None
    ) -> int | None:
        if child_id is not None and self._active_child is not None and child_id != self._active_child():
            if self._absent is not None:
                return await self._absent(child_id, args.minutes or _UNLOCK_MINUTES)
            # T-084 leaves an away child's lock alone, so there is no change to show.
            return None
        if self._apply is not None:
            params = args.model_dump(exclude_none=True)
            event = CommandReceived(cmd_id, self._bus_kind, params, child_id=child_id, actor_display=actor_display)
            minutes = await self._apply(event)
            await self._bus.publish(replace(event, already_applied=True))
            return minutes
        await super().execute(cmd_id, args, child_id=child_id, actor_display=actor_display)
        return None


class PurgeCommand(Command):
    """Delete the child's queued data and let a failure reach the caller.

    It does not go over the bus: the bus swallows handler errors, so the server would be told
    "done" for data that is still on disk. `clear_outbox` (plain or async) ends only when
    the data is gone.

    Owner: SV-Client · Task: T-045, T-084
    """

    def __init__(self, clear_outbox: ClearData) -> None:
        super().__init__("purge")
        self._clear_outbox = clear_outbox
        self._takes_child = len(signature(clear_outbox).parameters) >= 1

    async def execute(
        self, cmd_id: str, args: CommandArgs, *, child_id: str | None = None, actor_display: str | None = None
    ) -> None:
        del cmd_id, args, actor_display
        if self._takes_child:
            pending = cast(Callable[[str | None], Awaitable[None] | None], self._clear_outbox)(child_id)
        else:
            pending = cast(Callable[[], Awaitable[None] | None], self._clear_outbox)()
        if pending is not None:
            await pending


class RequestDecidedCommand(Command):
    """Save a display decision directly so a failed write rejects the command.

    Owner: SV-Client · Task: T-100
    """

    def __init__(self, decide: DecideRequest, belongs_to: Callable[[str, str | None], bool] | None = None) -> None:
        super().__init__("request_decided")
        self._decide = decide
        self._belongs_to = belongs_to

    async def execute(
        self, cmd_id: str, args: CommandArgs, *, child_id: str | None = None, actor_display: str | None = None
    ) -> None:
        del cmd_id, actor_display
        assert args.request_id is not None and args.decision is not None  # Already validated.
        if self._belongs_to is not None and not self._belongs_to(args.request_id, child_id):
            raise CommandNotApplied("wrong_child")
        await self._decide(args.request_id, args.decision, args.reason_code or "")


class DeprovisionCommand(Command):
    """Erase one child's local files, rows, requests, and mapping before answering `done` (T-084 §3.10).

    Owner: SV-Client · Task: T-084
    """

    def __init__(self, deprovision: DeprovisionChild) -> None:
        super().__init__("deprovision")
        self._deprovision = deprovision

    async def execute(
        self, cmd_id: str, args: CommandArgs, *, child_id: str | None = None, actor_display: str | None = None
    ) -> None:
        del cmd_id, args, actor_display
        if child_id is None:
            raise CommandNotApplied("wrong_child")
        await self._deprovision(child_id)


class GrantMinutesCommand(Command):
    """Credit extra minutes directly to the target child, even when another child is active (T-084 §2).

    Owner: SV-Client · Task: T-084
    """

    def __init__(self, grant: GrantChildMinutes) -> None:
        super().__init__("add_minutes")
        self._grant = grant

    async def execute(
        self, cmd_id: str, args: CommandArgs, *, child_id: str | None = None, actor_display: str | None = None
    ) -> int:
        del actor_display  # the history line gets the name from the signed command itself
        if child_id is None:
            raise CommandNotApplied("wrong_child")
        assert args.minutes is not None  # Already validated.
        return await self._grant(child_id, cmd_id, args.minutes, args.request_id)


class CommandRegistry:
    """The kinds this agent understands.

    Owner: SV-Client · Task: T-045
    """

    def __init__(self, commands: Iterable[Command]) -> None:
        self._commands: dict[str, Command] = {}
        for command in commands:
            if command.kind in self._commands:
                raise ValueError("duplicate_command_kind")
            self._commands[command.kind] = command

    def knows(self, kind: str) -> bool:
        return kind in self._commands

    async def execute(
        self,
        cmd_id: str,
        kind: str,
        args: CommandArgs,
        *,
        child_id: str | None = None,
        actor_display: str | None = None,
    ) -> int | None:
        return await self._commands[kind].execute(cmd_id, args, child_id=child_id, actor_display=actor_display)


def bus_registry(bus: EventBus, *, clear_outbox: ClearData, direct: Iterable[Command] = ()) -> CommandRegistry:
    """Keep bus commands as defaults and let production supply the handlers that need a result.

    Owner: SV-Client · Task: T-100
    """
    direct_commands = [PurgeCommand(clear_outbox), *direct]
    direct_kinds = {command.kind for command in direct_commands}
    published = [BusCommand(kind, bus) for kind in get_args(CommandKind) if kind not in direct_kinds]
    return CommandRegistry([*published, *direct_commands])
