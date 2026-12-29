"""CommandRegistry calls the local purge directly so a failure can reach the caller.

Owner: SV-Client · Task: T-090
"""

from __future__ import annotations

from typing import Literal, get_args, get_type_hints

import pytest
from ogk_agent.modules.command_body import CommandArgs
from ogk_agent.modules.command_registry import BusCommand, CommandKind, CommandRegistry, ScopedLockCommand, bus_registry
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.event_bus import EventBus

CMD = "0192f0d1-0000-4000-8000-000000000001"
KINDS = ("lock", "unlock", "add_minutes", "refresh_policy", "purge")


def _nothing_to_clear() -> None:
    pass


def _collector(bus: EventBus) -> list[CommandReceived]:
    received: list[CommandReceived] = []

    async def collect(event: CommandReceived) -> None:
        received.append(event)

    bus.subscribe(CommandReceived, collect)
    return received


def test_f4_2_registry_kinds_match_the_bus_message() -> None:
    """A kind added on one side only would be silently refused as unknown."""
    bus_kinds = get_args(get_type_hints(CommandReceived)["kind"])
    assert bus_kinds == get_args(CommandKind) == KINDS


def test_f4_2_unknown_kind_is_not_registered() -> None:
    registry = bus_registry(EventBus(), clear_outbox=_nothing_to_clear)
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
    ],
)
async def test_f4_2_bus_kinds_publish_command_received(kind: str, args: CommandArgs, params: dict[str, int]) -> None:
    bus = EventBus()
    received = _collector(bus)
    cleared: list[str] = []
    registry = bus_registry(bus, clear_outbox=lambda: cleared.append(kind))
    assert all(registry.knows(name) for name in KINDS)
    await registry.execute(CMD, kind, args)
    assert received == [CommandReceived(CMD, kind, params)]
    assert cleared == []


async def test_f3_4_purge_calls_the_clearer_and_publishes_nothing() -> None:
    """The bus swallows handler errors, so a purge sent over it could never report a failure."""
    bus = EventBus()
    received = _collector(bus)
    cleared: list[str] = []

    def clear_local_data() -> None:
        cleared.append("outbox")
        cleared.append("ledger")

    registry = bus_registry(bus, clear_outbox=clear_local_data)
    await registry.execute(CMD, "purge", CommandArgs())
    assert (cleared, received) == (["outbox", "ledger"], [])


def test_f3_4_registry_cannot_be_built_without_an_outbox_clearer() -> None:
    with pytest.raises(TypeError):
        bus_registry(EventBus())  # type: ignore[call-arg]


@pytest.mark.parametrize("kind", ["lock", "unlock"])
async def test_nt4_scoped_lock_command_keeps_the_sender_name(kind: Literal["lock", "unlock"]) -> None:
    """T-122: the direct path of production (`apply`) and the bus copy both carry the name."""
    bus = EventBus()
    received = _collector(bus)
    applied: list[CommandReceived] = []

    async def apply(event: CommandReceived) -> int:
        applied.append(event)
        return 0

    for command in (ScopedLockCommand(kind, bus, apply=apply), ScopedLockCommand(kind, bus)):
        await CommandRegistry([command]).execute(CMD, kind, CommandArgs(), actor_display="Bố")
    assert [event.actor_display for event in applied] == ["Bố"]
    assert [event.actor_display for event in received] == ["Bố", "Bố"]
