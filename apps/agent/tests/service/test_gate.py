"""Owner: SV-Client — NT1 (EnforcementGate, T-021).

NT1 requires that the child always sees the tray icon while rules are enforced.
The gate starts closed and opens only when the tray connects over the pipe, closing
again whenever the tray disconnects.
"""

from __future__ import annotations

from ogk_agent.service.bus_messages import TrayConnected, TrayLost
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate


def test_nt1_gate_closed_by_default() -> None:
    gate = EnforcementGate()
    assert gate.is_open is False
    assert gate.generation == 0


def test_nt1_gate_open_and_close_are_idempotent_and_bump_generation_only_on_real_change() -> None:
    gate = EnforcementGate()
    gate.close()  # already closed: no change
    assert gate.is_open is False
    assert gate.generation == 0

    gate.open()
    assert gate.is_open is True
    assert gate.generation == 1

    gate.open()  # already open: no change
    assert gate.is_open is True
    assert gate.generation == 1

    gate.close()
    assert gate.is_open is False
    assert gate.generation == 2

    gate.close()
    assert gate.is_open is False
    assert gate.generation == 2


async def test_nt1_gate_opens_on_tray_connected_and_closes_on_tray_lost() -> None:
    bus = EventBus()
    gate = EnforcementGate()
    gate.attach(bus)

    await bus.publish(TrayConnected(session_id=1))
    assert gate.is_open is True
    assert gate.generation == 1

    # Repeated TrayConnected does not bump the generation counter.
    await bus.publish(TrayConnected(session_id=1))
    assert gate.is_open is True
    assert gate.generation == 1

    await bus.publish(TrayLost())
    assert gate.is_open is False
    assert gate.generation == 2

    # Repeated TrayLost does not bump the generation counter.
    await bus.publish(TrayLost())
    assert gate.is_open is False
    assert gate.generation == 2


async def test_nt1_gate_attach_twice_does_not_double_subscribe() -> None:
    bus = EventBus()
    gate = EnforcementGate()
    gate.attach(bus)
    gate.attach(bus)  # attaching again to the same bus is a no-op

    assert len(bus._subs[TrayConnected]) == 1
    assert len(bus._subs[TrayLost]) == 1

    await bus.publish(TrayConnected(session_id=2))
    assert gate.is_open is True
    assert gate.generation == 1

    # Attaching to a fresh second bus still works independently.
    second_bus = EventBus()
    gate.attach(second_bus)
    await second_bus.publish(TrayLost())
    assert gate.is_open is False
    assert gate.generation == 2


async def test_nt1_gate_ignores_other_sessions_and_closes_on_tray_loss() -> None:
    from ogk_agent.platform.fake.session import FakeSessionInfo

    bus = EventBus()
    gate = EnforcementGate(session_info=FakeSessionInfo(active=1))
    gate.attach(bus)
    await bus.publish(TrayConnected(session_id=2))
    assert not gate.is_open
    await bus.publish(TrayLost())
    assert gate.generation == 0
    await bus.publish(TrayConnected(session_id=1))
    assert gate.is_open
    await bus.publish(TrayLost())
    assert not gate.is_open
    assert gate.generation == 2


async def test_nt1_old_tray_cannot_enforce_after_console_switch() -> None:
    from ogk_agent.platform.fake.session import FakeSessionInfo

    bus = EventBus()
    sessions = FakeSessionInfo(active=1)
    gate = EnforcementGate(session_info=sessions)
    gate.attach(bus)
    await bus.publish(TrayConnected(session_id=1))
    sessions.set_active(2)
    assert not gate.is_open
    sessions.set_active(1)
    assert not gate.is_open
    await bus.publish(TrayConnected(session_id=1))
    assert gate.is_open


async def test_nt1_gate_closes_only_when_the_tray_session_leaves() -> None:
    """A logoff of ANOTHER account must not close the gate; the tray's own session leaving must."""
    from ogk_agent.platform.fake.session import FakeSessionInfo
    from ogk_agent.service.bus_messages import SessionChanged

    bus = EventBus()
    gate = EnforcementGate(session_info=FakeSessionInfo(active=1))
    gate.attach(bus)
    await bus.publish(TrayConnected(1))
    assert gate.is_open is True

    await bus.publish(SessionChanged("logoff", 2))  # a second account signs out
    assert gate.is_open is True
    await bus.publish(SessionChanged("lock", 1))  # locking is not leaving
    assert gate.is_open is True
    await bus.publish(SessionChanged("logoff", 1))  # the tray's own session is gone
    assert gate.is_open is False
