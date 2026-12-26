"""Edit the saved counters of a child who is not at the PC right now.

Pure functions on `AgentState`: the meter decides WHEN, these say WHAT changes.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

from dataclasses import replace
from datetime import date, datetime

from ogk_agent.store.state_store import MAX_EXTRA_MINUTES, AgentState


def new_day_state(day: date, now: datetime) -> AgentState:
    """Nothing used, granted or locked yet on `day`."""
    return AgentState(
        version=1,
        last_trusted_time=now,
        day=day,
        used_today_sec=0,
        budgets_used={},
        mono_since_reset_sec=0.0,
    )


def after_absence(state: AgentState, away_sec: float) -> AgentState:
    """Credit the time the PC ran without the child, as his return would do."""
    return replace(
        state,
        mono_since_reset_sec=state.mono_since_reset_sec + away_sec,
        schedule_override_sec=max(0, int(state.schedule_override_sec - away_sec)),
    )


def unlocked(state: AgentState, minutes: int, *, slot_closed: bool) -> AgentState:
    """What `unlock` does to the child at the PC: lift the lock, add time, open a closed slot.

    Unlike a grant, the lock is lifted even at the daily cap.
    """
    granted = max(0, min(minutes, MAX_EXTRA_MINUTES - state.extra_minutes_today))
    return replace(
        state,
        extra_minutes_today=state.extra_minutes_today + granted,
        parent_lock_by=None,
        schedule_override_sec=minutes * 60 if slot_closed else state.schedule_override_sec,
    )


def with_extra_minutes(state: AgentState, minutes: int) -> tuple[AgentState, int]:
    """Add up to `minutes` within the daily cap and lift a parent lock, like a grant to the active child.

    At the cap nothing changes at all: a refused grant must not lift a lock.
    """
    granted = min(minutes, MAX_EXTRA_MINUTES - state.extra_minutes_today)
    if granted <= 0:
        return state, 0
    updated = replace(state, extra_minutes_today=state.extra_minutes_today + granted, parent_lock_by=None)
    return updated, granted
