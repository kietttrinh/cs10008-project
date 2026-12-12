"""Parent commands that outlast one tick: a "lock now" and a schedule "unlock".

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

from ogk_agent.store.state_store import AgentState


class ParentOverrides:
    """Remember what a parent asked for, so a reboot or a child unlocking Windows cannot undo it.

    Why a separate class: the meter already tracks quota, grace and budgets. These two small
    pieces of state (a lock held until the parent lifts it, and a timed schedule override)
    are saved with the rest of the state file and share one reset rule, so they live together.
    """

    def __init__(self) -> None:
        self.lock_by: str | None = None  # display name of the parent who locked the PC
        self.schedule_sec = 0.0  # seconds left of the override, counted with the monotonic clock

    def restore(self, state: AgentState | None) -> None:
        """Load the saved values. A missing or corrupt save means nothing is held."""
        self.lock_by = state.parent_lock_by if state is not None else None
        self.schedule_sec = float(state.schedule_override_sec) if state is not None else 0.0

    def lock(self, parent: str) -> None:
        """A new lock replaces an earlier unlock, so a later `add_minutes` cannot revive that unlock."""
        self.lock_by = parent
        self.schedule_sec = 0.0

    def clear_lock(self) -> bool:
        """Lift the parent lock. Returns True when there was one, so the caller knows to save."""
        was_locked = self.lock_by is not None
        self.lock_by = None
        return was_locked

    def grant_schedule(self, minutes: int) -> None:
        """Let the child in during closed slots for this long, replacing any earlier grant."""
        self.schedule_sec = minutes * 60.0

    def count_down(self, elapsed: float) -> None:
        """Spend the override with monotonic time, so moving the wall clock cannot extend it."""
        self.schedule_sec = max(0.0, self.schedule_sec - elapsed)

    @property
    def schedule_active(self) -> bool:
        return self.schedule_sec > 0

    def schedule_is_open(self) -> bool:
        """The grant was only for a closed slot: once a slot is open again, it is used up.

        Returns True when something was cleared so the caller can save.
        """
        had_override = self.schedule_sec > 0
        self.schedule_sec = 0.0
        return had_override

    def reset_day(self) -> None:
        """A new accounting day starts clean: no lock and no override carry over."""
        self.lock_by = None
        self.schedule_sec = 0.0
