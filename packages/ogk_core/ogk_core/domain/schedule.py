"""Weekly schedule of 7×48 half-hour cells = 336 bits = 42 bytes (F1.2). Owner: SV-Client."""

from __future__ import annotations

import base64
from collections.abc import Iterable
from datetime import datetime, timedelta

SLOT_MINUTES = 30
MINUTES_PER_DAY = 1440
NIGHT_START_MIN = 22 * 60  # night lock starts at 22:00 ...
NIGHT_END_MIN = 6 * 60  # ... and ends at 06:00 the next morning


def snap_range(start_min: int, end_min: int, *, open_: bool) -> tuple[int, int]:
    """Snap a typed range ``[start_min, end_min)`` (minutes since midnight) to cell boundaries.

    Conservative for the child: an opening range shrinks inward (start up, end
    down) so it never grants more time than typed; a closing range grows
    outward (start down, end up) so the lock is never smaller than typed.
    Raises ``ValueError`` for an invalid range, or for an opening range that
    contains no whole 30-minute cell.

    Owner: SV-Client · Task: T-003
    """
    if not 0 <= start_min < end_min <= MINUTES_PER_DAY:
        raise ValueError(f"invalid range: start_min={start_min}, end_min={end_min} (need 0 <= start < end <= 1440)")
    if open_:
        start = -(-start_min // SLOT_MINUTES) * SLOT_MINUTES  # ceil
        end = end_min // SLOT_MINUTES * SLOT_MINUTES  # floor
        if start >= end:
            raise ValueError(f"range contains no whole 30-minute cell: {start_min}-{end_min}")
        return start, end
    return start_min // SLOT_MINUTES * SLOT_MINUTES, -(-end_min // SLOT_MINUTES) * SLOT_MINUTES


class Schedule:
    """Immutable weekly grid of 7x48 half-hour cells, compared and hashed by value.

    Owner: SV-Client · Task: T-003
    """

    SLOTS = 48

    def __init__(self, bits: bytes = b"\xff" * 42) -> None:
        if len(bits) != 42:
            raise ValueError("exactly 42 bytes (336 bits) required")
        self._bits = bytes(bits)

    @classmethod
    def from_b64(cls, s: str) -> Schedule:
        """Decode strict base64 (no stray characters) into a Schedule.

        Owner: SV-Client · Task: T-003
        """
        try:
            raw = base64.b64decode(s, validate=True)
        except ValueError as exc:  # binascii.Error is a ValueError subclass
            raise ValueError("schedule is not valid strict base64") from exc
        return cls(raw)

    def __eq__(self, other: object) -> bool:
        """Two schedules are equal when all 42 bytes match.

        Owner: SV-Client · Task: T-003
        """
        if not isinstance(other, Schedule):
            return NotImplemented
        return self._bits == other._bits

    def __hash__(self) -> int:
        """Hash of the 42 bytes, consistent with ``__eq__``.

        Owner: SV-Client · Task: T-003
        """
        return hash(self._bits)

    @classmethod
    def all_open(cls) -> Schedule:
        """Schedule with every one of the 336 cells open.

        Owner: SV-Client · Task: T-003
        """
        return cls(b"\xff" * 42)

    @classmethod
    def all_closed(cls) -> Schedule:
        """Schedule with every one of the 336 cells closed.

        Owner: SV-Client · Task: T-003
        """
        return cls(b"\x00" * 42)

    @classmethod
    def night_lock(cls) -> Schedule:
        """Open all day except 22:00-06:00, on every day of the week.

        Owner: SV-Client · Task: T-003
        """
        sched = cls.all_open()
        for weekday in range(7):
            sched = sched.with_range(weekday, NIGHT_START_MIN, MINUTES_PER_DAY, False)
            sched = sched.with_range(weekday, 0, NIGHT_END_MIN, False)
        return sched

    def to_b64(self) -> str:
        return base64.b64encode(self._bits).decode()

    @staticmethod
    def _idx(weekday: int, slot: int) -> int:
        """Map (weekday, slot) to a bit index, rejecting out-of-range cells.

        Owner: SV-Client · Task: T-003
        """
        if not (0 <= weekday < 7 and 0 <= slot < 48):
            raise ValueError(f"cell out of range: weekday={weekday} (0-6), slot={slot} (0-47)")
        return weekday * 48 + slot

    def _bit(self, i: int) -> bool:
        """Return the state of bit ``i`` (0-335, MSB-first within each byte).

        Owner: SV-Client · Task: T-003
        """
        return bool(self._bits[i // 8] >> (7 - i % 8) & 1)

    def is_open(self, weekday: int, slot: int) -> bool:
        return self._bit(self._idx(weekday, slot))

    def with_slot(self, weekday: int, slot: int, open_: bool) -> Schedule:
        i = self._idx(weekday, slot)
        b = bytearray(self._bits)
        if open_:
            b[i // 8] |= 1 << (7 - i % 8)
        else:
            b[i // 8] &= ~(1 << (7 - i % 8)) & 0xFF
        return Schedule(bytes(b))

    def with_range(self, weekday: int, start_min: int, end_min: int, open_: bool) -> Schedule:
        """Return a copy with the snapped cells of ``weekday`` set to ``open_``.

        The range is snapped by ``snap_range`` (conservative rounding); every
        other cell and the original schedule stay unchanged.

        Owner: SV-Client · Task: T-003
        """
        self._idx(weekday, 0)  # validates the weekday
        start, end = snap_range(start_min, end_min, open_=open_)
        result = self
        for slot in range(start // SLOT_MINUTES, end // SLOT_MINUTES):
            result = result.with_slot(weekday, slot, open_)
        return result

    def open_ranges(self, weekday: int) -> list[tuple[int, int]]:
        """Maximal runs of open cells of ``weekday`` as ``(start_min, end_min)``.

        Sorted by start, never overlapping or touching (a closed cell lies
        between two runs), boundaries are multiples of 30, never past midnight.

        Owner: SV-Client · Task: T-003
        """
        self._idx(weekday, 0)  # validates the weekday
        ranges: list[tuple[int, int]] = []
        run_start: int | None = None
        for slot in range(self.SLOTS + 1):  # one extra step closes a run that ends at midnight
            is_open = slot < self.SLOTS and self.is_open(weekday, slot)
            if is_open and run_start is None:
                run_start = slot
            elif not is_open and run_start is not None:
                ranges.append((run_start * SLOT_MINUTES, slot * SLOT_MINUTES))
                run_start = None
        return ranges

    def copy_day(self, source: int, targets: Iterable[int]) -> Schedule:
        """Return a copy where every target day equals the ``source`` day.

        All weekdays are validated before anything is applied. Duplicate
        targets and ``source`` among the targets are harmless.

        Owner: SV-Client · Task: T-003
        """
        self._idx(source, 0)
        target_days = set(targets)  # also consumes one-shot iterables
        for weekday in target_days:
            self._idx(weekday, 0)
        result = self
        for weekday in sorted(target_days):
            for slot in range(self.SLOTS):
                result = result.with_slot(weekday, slot, self.is_open(source, slot))
        return result

    def is_open_at(self, t: datetime) -> bool:
        return self.is_open(t.weekday(), t.hour * 2 + t.minute // 30)

    @staticmethod
    def _floor_to_slot(t: datetime) -> datetime:
        """Return the start of the half-hour cell containing ``t`` (tzinfo kept).

        Owner: SV-Client · Task: T-003
        """
        return t.replace(minute=t.minute // 30 * 30, second=0, microsecond=0)

    def next_change(self, now: datetime) -> datetime | None:
        """Start of the first slot after ``now`` whose open state differs from now's.

        ``now`` must already be in the policy time zone (the caller converts
        ``TrustedTime.now()``); this method never calls ``datetime.now()``.
        Returns ``None`` when all 336 cells are equal. The result is within
        7 days of ``now`` and keeps ``now.tzinfo`` (wall-clock arithmetic).

        Owner: SV-Client · Task: T-003
        """
        i = now.weekday() * 48 + now.hour * 2 + now.minute // 30
        state = self._bit(i)
        for k in range(1, 336):
            if self._bit((i + k) % 336) != state:
                return self._floor_to_slot(now) + timedelta(minutes=30 * k)
        return None
