"""Gate site reporting on local activity. Owner: SV-Client · Task: T-103."""

from __future__ import annotations

from collections.abc import Callable

from ogk_agent.platform.session_signals import ActiveSessionFilter, SessionInfo
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    PowerEvent,
    SessionChanged,
    TrayConnected,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate

_MAX_IDLE_SEC = 300


class ReportingGate:
    """Read tray presence and track whether the console user was recently active."""

    def __init__(
        self,
        bus: EventBus,
        monotonic: Callable[[], float],
        *,
        session_info: SessionInfo | None = None,
        identity_current: Callable[[], bool] | None = None,
    ) -> None:
        # Reuse the tray rules without changing the shared enforcement switch.
        self._tray = EnforcementGate(session_info)
        self._tray.attach(bus)
        if identity_current is not None:  # T-084: not until we know whose session this is
            self._tray.set_identity_check(identity_current)
        self._session_filter = ActiveSessionFilter(session_info) if session_info is not None else None
        self._monotonic = monotonic
        self._locked = False
        self._input: tuple[float, int, int] | None = None
        bus.subscribe(SessionChanged, self._on_session)
        bus.subscribe(UserInput, self._on_input)
        bus.subscribe(TrayConnected, self._clear_input)
        bus.subscribe(PowerEvent, self._clear_input)
        bus.subscribe(ActiveProfileChanged, self._clear_input)  # T-084: the last child's input

    def open(self) -> bool:
        """An input sample only applies to the tray connection that supplied it."""
        if self._locked or not self._tray.is_open or self._input is None:
            return False
        seen, idle, generation = self._input
        return generation == self._tray.generation and 0 <= self._monotonic() - seen <= _MAX_IDLE_SEC - idle

    async def _on_input(self, event: UserInput) -> None:
        if type(event.idle_sec) is int and event.idle_sec >= 0 and self._tray.is_open and not self._locked:
            self._input = (self._monotonic(), event.idle_sec, self._tray.generation)

    async def _on_session(self, event: SessionChanged) -> None:
        if self._session_filter is not None and not self._session_filter.accept(event):
            return
        if event.kind in ("lock", "logoff", "console_disconnect"):
            self._locked = True
        elif event.kind in ("unlock", "logon"):
            self._locked = False
        # A console attach alone does not prove the desktop is unlocked.
        self._input = None

    async def _clear_input(self, _event: PowerEvent | TrayConnected | ActiveProfileChanged) -> None:
        self._input = None  # A replaced tray or a waking device needs a fresh sample.
