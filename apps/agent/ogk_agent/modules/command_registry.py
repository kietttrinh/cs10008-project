"""CommandRegistry (Command pattern): one object per command kind, looked up by its wire name.

Adding a kind means registering one more object; nothing has a switch over kinds. Every kind but
one publishes `CommandReceived`, and the module that owns the effect (the meter, the policy
sync) listens for the kinds it cares about. `purge` calls the outbox directly, because its
acknowledgement must say whether the data is really gone.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from typing import Literal, get_args

from ogk_agent.modules.command_body import CommandArgs
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.event_bus import EventBus

# The same names as `CommandReceived.kind`; a test fails if the two lists ever differ.
CommandKind = Literal["lock", "unlock", "add_minutes", "refresh_policy", "purge"]


class Command(ABC):
    """One kind of urgent command.

    Owner: SV-Client · Task: T-045
    """

    def __init__(self, kind: CommandKind) -> None:
        self.kind: CommandKind = kind

    @abstractmethod
    async def execute(self, cmd_id: str, args: CommandArgs) -> None:
        """Carry out a command that already passed verification."""


class BusCommand(Command):
    """Hand the command to whoever listens on the agent bus.

    Owner: SV-Client · Task: T-045
    """

    def __init__(self, kind: CommandKind, bus: EventBus) -> None:
        super().__init__(kind)
        self._bus = bus

    async def execute(self, cmd_id: str, args: CommandArgs) -> None:
        # An absent value stays absent: the meter reads a missing "minutes" as "use the default".
        await self._bus.publish(CommandReceived(cmd_id, self.kind, args.model_dump(exclude_none=True)))


class PurgeCommand(Command):
    """Delete the queued usage data and let a failure reach the caller.

    It does not go over the bus: the bus swallows handler errors, so the server would be told
    "done" for data that is still on disk. `clear_outbox` is synchronous and returns only when
    the data is gone.

    Owner: SV-Client · Task: T-045
    """

    def __init__(self, clear_outbox: Callable[[], None]) -> None:
        super().__init__("purge")
        self._clear_outbox = clear_outbox

    async def execute(self, cmd_id: str, args: CommandArgs) -> None:
        self._clear_outbox()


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

    async def execute(self, cmd_id: str, kind: str, args: CommandArgs) -> None:
        await self._commands[kind].execute(cmd_id, args)


def bus_registry(bus: EventBus, *, clear_outbox: Callable[[], None]) -> CommandRegistry:
    """Every wire kind: `purge` calls `clear_outbox`, each other kind publishes on `bus`.

    `clear_outbox` has no default, so the service cannot be wired with a purge that only publishes.
    """
    published = [BusCommand(kind, bus) for kind in get_args(CommandKind) if kind != "purge"]
    return CommandRegistry([*published, PurgeCommand(clear_outbox)])
