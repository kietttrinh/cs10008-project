"""EnforcementGate (NT1): prevents any enforcement while the tray icon is absent.

Why this exists: under principle NT1 ("the child knows they are being supported"),
the background service must never block apps, filter DNS or lock the screen unless
the user-session tray application is connected and visible. Starting closed by
default guarantees that a service running without a connected tray is passive.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import weakref

from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import SessionChanged, TrayConnected, TrayLost
from ogk_agent.service.event_bus import EventBus


class EnforcementGate:
    """Shared switch read by ScreenTimeMeter, AppGuard and DnsGuard before enforcing.

    `generation` increments by 1 every time `is_open` actually flips between False
    and True, so callers or tests can tell whether a transition happened.

    Owner: SV-Client · Task: T-021
    """

    def __init__(self, session_info: SessionInfo | None = None) -> None:
        self._session_info = session_info
        self._session_id: int | None = None
        self._is_open = False
        self._generation = 0
        # Keep weak references to attached buses so calling attach(bus) twice on the
        # same bus does not register duplicate handlers, while letting temporary buses
        # be garbage-collected normally.
        self._attached_buses: weakref.WeakSet[EventBus] = weakref.WeakSet()

    @property
    def is_open(self) -> bool:
        """True only while a tray process is connected; False at startup and on tray loss."""
        if self._session_info is not None and self._session_id is not None:
            if self._session_id != self._session_info.active_console_session():
                self.close()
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
        self._session_id = None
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
        bus.subscribe(SessionChanged, self._on_session_changed)

    async def _on_tray_connected(self, event: TrayConnected) -> None:
        if self._session_info is not None and event.session_id != self._session_info.active_console_session():
            return
        self._session_id = event.session_id
        self.open()

    async def _on_tray_lost(self, _event: TrayLost) -> None:
        # TrayLost has no session ID, so it refers to whichever tray opened the gate.
        if self._is_open:
            self.close()

    async def _on_session_changed(self, event: SessionChanged) -> None:
        if event.session_id == self._session_id and event.kind in ("logoff", "console_disconnect"):
            self.close()
