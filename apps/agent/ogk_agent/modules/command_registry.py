"""CommandRegistry (Command pattern): one object per command kind, looked up by its wire name.

Adding a kind means registering one more object; nothing has a switch over kinds. Today every
kind does the same thing, publishing `CommandReceived`, and the module that owns the effect
(the meter, the policy sync, the outbox) listens for the kinds it cares about.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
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


def bus_registry(bus: EventBus) -> CommandRegistry:
    """Every wire kind, each publishing on `bus`."""
    return CommandRegistry(BusCommand(kind, bus) for kind in get_args(CommandKind))
