"""EnforcementGate (NT1): prevents any enforcement while the tray icon is absent.

Why this exists: under principle NT1 ("the child knows they are being supported"),
the background service must never block apps, filter DNS or lock the screen unless
the user-session tray application is connected and visible. Starting closed by
default guarantees that a service running without a connected tray is passive.

A PC shared by several children (T-084) can have one tray per Windows session, so the
gate keeps the SET of connected sessions and looks only at the console one.

Owner: SV-Client · Task: T-021, T-084
"""

from __future__ import annotations

import weakref
from collections.abc import Callable

from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import SessionChanged, TrayConnected, TrayLost
from ogk_agent.service.event_bus import EventBus


class EnforcementGate:
    """Shared switch read by ScreenTimeMeter, AppGuard and DnsGuard before enforcing.

    Open means: the session at the console has a connected tray, and (when a check is set)
    the agent knows which child that session belongs to.

    `generation` increments by 1 every time `is_open` actually flips between False
    and True, so callers or tests can tell whether a transition happened.

    Owner: SV-Client · Task: T-021, T-084
    """

    def __init__(self, session_info: SessionInfo | None = None) -> None:
        self._session_info = session_info
        self._trays: set[int] = set()  # sessions with a connected tray
        self._at_console: set[int] = set()  # those of them that have been at the console
        self._forced = False  # `open()` was called directly (tests and simple setups)
        self._identity_current: Callable[[], bool] | None = None
        self._is_open = False
        self._open_for: int | None = None  # the session the open answer belongs to
        self._generation = 0
        # Keep weak references to attached buses so calling attach(bus) twice on the
        # same bus does not register duplicate handlers, while letting temporary buses
        # be garbage-collected normally.
        self._attached_buses: weakref.WeakSet[EventBus] = weakref.WeakSet()

    @property
    def is_open(self) -> bool:
        """True only while the console's tray is connected; False at startup and on tray loss."""
        self._refresh()
        return self._is_open

    @property
    def generation(self) -> int:
        """Number of times the gate has changed since creation: opened, closed or moved to another tray."""
        return self._generation

    def set_identity_check(self, check: Callable[[], bool]) -> None:
        """Stay closed while `check` says the child at the console is not confirmed yet (T-084)."""
        self._identity_current = check
        self._refresh()

    def open(self) -> None:
        """Open the gate. Calling `open()` when already open does nothing."""
        self._forced = True
        self._refresh()

    def close(self) -> None:
        """Forget every tray and close. Calling `close()` when already closed does nothing."""
        self._forced = False
        self._trays.clear()
        self._at_console.clear()
        self._refresh()

    def attach(self, bus: EventBus) -> None:
        """Subscribe to `TrayConnected` and `TrayLost` on `bus` (idempotent per bus)."""
        if bus in self._attached_buses:
            return
        self._attached_buses.add(bus)
        bus.subscribe(TrayConnected, self._on_tray_connected)
        bus.subscribe(TrayLost, self._on_tray_lost)
        bus.subscribe(SessionChanged, self._on_session_changed)

    def _refresh(self) -> None:
        """Recompute the answer and count a real change."""
        value = self._compute()
        info = self._session_info
        session = info.active_console_session() if value and info is not None and self._trays else None
        moved = session is not None and self._open_for is not None and session != self._open_for
        if value != self._is_open or moved:
            self._is_open = value
            self._generation += 1
        self._open_for = session

    def _compute(self) -> bool:
        if self._session_info is None:
            return (self._forced or bool(self._trays)) and self._identity_ok()
        console = self._session_info.active_console_session()
        # A tray that WAS at the console and left it must say Hello again when it returns:
        # nothing told us it is still alive and visible there.
        left = {session for session in self._at_console if session != console}
        self._trays -= left
        self._at_console -= left
        if console is not None and console in self._trays:
            self._at_console.add(console)
        elif not self._forced:
            return False
        return self._identity_ok()

    def _identity_ok(self) -> bool:
        return self._identity_current is None or self._identity_current()

    def _forget(self, session_id: int) -> None:
        self._trays.discard(session_id)
        self._at_console.discard(session_id)
        self._refresh()

    async def _on_tray_connected(self, event: TrayConnected) -> None:
        self._trays.add(event.session_id)
        self._refresh()

    async def _on_tray_lost(self, event: TrayLost) -> None:
        if event.session_id is None:
            self.close()
        else:
            self._forget(event.session_id)

    async def _on_session_changed(self, event: SessionChanged) -> None:
        if event.kind in ("logoff", "console_disconnect"):
            self._forget(event.session_id)
