"""CommandRegistry: every wire kind becomes exactly one CommandReceived on the bus.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

from typing import get_args, get_type_hints

import pytest
from ogk_agent.modules.command_body import CommandArgs
from ogk_agent.modules.command_registry import BusCommand, CommandKind, CommandRegistry, bus_registry
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.event_bus import EventBus

CMD = "0192f0d1-0000-4000-8000-000000000001"
KINDS = ("lock", "unlock", "add_minutes", "refresh_policy", "purge")


def test_f4_2_registry_kinds_match_the_bus_message() -> None:
    """A kind added on one side only would be silently refused as unknown."""
    bus_kinds = get_args(get_type_hints(CommandReceived)["kind"])
    assert bus_kinds == get_args(CommandKind) == KINDS


def test_f4_2_unknown_kind_is_not_registered() -> None:
    registry = bus_registry(EventBus())
    assert not registry.knows("shutdown_now")
    assert not registry.knows("")
    assert not registry.knows("LOCK")


def test_f4_2_a_kind_cannot_be_registered_twice() -> None:
    bus = EventBus()
    with pytest.raises(ValueError, match="duplicate_command_kind"):
        CommandRegistry([BusCommand("lock", bus), BusCommand("lock", bus)])


@pytest.mark.parametrize(
    ("kind", "args", "params"),
    [
        ("lock", CommandArgs(), {}),
        ("unlock", CommandArgs(), {}),  # no "minutes": None, the meter applies its own default
        ("unlock", CommandArgs(minutes=30), {"minutes": 30}),
        ("add_minutes", CommandArgs(minutes=15), {"minutes": 15}),
        ("refresh_policy", CommandArgs(), {}),
        ("purge", CommandArgs(), {}),
    ],
)
async def test_f4_2_every_kind_publishes_command_received(kind: str, args: CommandArgs, params: dict[str, int]) -> None:
    bus = EventBus()
    received: list[CommandReceived] = []

    async def collect(event: CommandReceived) -> None:
        received.append(event)

    bus.subscribe(CommandReceived, collect)
    registry = bus_registry(bus)
    assert all(registry.knows(name) for name in KINDS)
    await registry.execute(CMD, kind, args)
    assert received == [CommandReceived(CMD, kind, params)]
