"""EnforcementGate (NT1): prevents any enforcement while the tray icon is absent.

Why this exists: under principle NT1 ("the child knows they are being supported"),
the background service must never block apps, filter DNS or lock the screen unless
the user-session tray application is connected and visible. Starting closed by
default guarantees that a service running without a connected tray is passive.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import weakref

from ogk_agent.service.bus_events import TrayConnected, TrayLost
from ogk_agent.service.event_bus import EventBus


class EnforcementGate:
    """Shared switch read by ScreenTimeMeter, AppGuard and DnsGuard before enforcing.

    `generation` increments by 1 every time `is_open` actually flips between False
    and True, so callers or tests can tell whether a transition happened.

    Owner: SV-Client · Task: T-021
    """

    def __init__(self) -> None:
        self._is_open = False
        self._generation = 0
        # Keep weak references to attached buses so calling attach(bus) twice on the
        # same bus does not register duplicate handlers, while letting temporary buses
        # be garbage-collected normally.
        self._attached_buses: weakref.WeakSet[EventBus] = weakref.WeakSet()

    @property
    def is_open(self) -> bool:
        """True only while a tray process is connected; False at startup and on tray loss."""
        return self._is_open

    @property
    def generation(self) -> int:
        """Number of times the gate has actually changed state since creation."""
        return self._generation

    def open(self) -> None:
        """Open the gate. Calling `open()` when already open does nothing."""
        if not self._is_open:
            self._is_open = True
            self._generation += 1

    def close(self) -> None:
        """Close the gate. Calling `close()` when already closed does nothing."""
        if self._is_open:
            self._is_open = False
            self._generation += 1

    def attach(self, bus: EventBus) -> None:
        """Subscribe to `TrayConnected` and `TrayLost` on `bus` (idempotent per bus)."""
        if bus in self._attached_buses:
            return
        self._attached_buses.add(bus)
        bus.subscribe(TrayConnected, self._on_tray_connected)
        bus.subscribe(TrayLost, self._on_tray_lost)

    async def _on_tray_connected(self, _event: TrayConnected) -> None:
        self.open()

    async def _on_tray_lost(self, _event: TrayLost) -> None:
        self.close()
