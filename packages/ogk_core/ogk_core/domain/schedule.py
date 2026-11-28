"""Weekly schedule of 7×48 half-hour cells = 336 bits = 42 bytes (F1.2). Owner: SV-Client."""

from __future__ import annotations

import base64
from collections.abc import Iterable
from datetime import datetime, timedelta
from itertools import islice

SLOT_MINUTES = 30
MINUTES_PER_DAY = 1440
NIGHT_START_MIN = 22 * 60  # night lock starts at 22:00 ...
NIGHT_END_MIN = 6 * 60  # ... and ends at 06:00 the next morning


SCHEDULE_BYTES = 42  # 7 days x 48 cells = 336 bits
B64_LENGTH = 56  # 42 bytes encode to exactly 56 base64 characters (no padding)
MAX_COPY_TARGETS = 7  # one entry per weekday; bounds how much of an iterable is read


def _require_int(name: str, value: object) -> int:
    """Return ``value`` if it is a real ``int`` (not ``bool``, ``float`` or ``str``), else raise ``ValueError``.

    Owner: SV-Client · Task: T-003
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    return int.__index__(value)  # a plain int, so an int subclass cannot change later arithmetic


def _require_bool(name: str, value: object) -> bool:
    """Return ``value`` if it is exactly a ``bool``; a truthy string such as ``"false"`` must never open time.

    Owner: SV-Client · Task: T-003
    """
    if type(value) is not bool:  # not isinstance: an object can fake its class
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def _require_datetime(name: str, value: object) -> datetime:
    """Return ``value`` if it is a ``datetime`` (a plain ``date``, ``str`` or timestamp is rejected).

    Owner: SV-Client · Task: T-003
    """
    if not isinstance(value, datetime):
        raise ValueError(f"{name} must be a datetime, got {type(value).__name__}")
    return value


def snap_range(start_min: int, end_min: int, *, open_: bool) -> tuple[int, int]:
    """Snap a typed range ``[start_min, end_min)`` (minutes since midnight) to cell boundaries.

    Conservative for the child: an opening range shrinks inward (start up, end
    down) so it never grants more time than typed; a closing range grows
    outward (start down, end up) so the lock is never smaller than typed.
    Raises ``ValueError`` for an invalid range, or for an opening range that
    contains no whole 30-minute cell.

    Owner: SV-Client · Task: T-003
    """
    start_min = _require_int("start_min", start_min)
    end_min = _require_int("end_min", end_min)
    open_ = _require_bool("open_", open_)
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

    def __init__(self, bits: bytes = b"\xff" * SCHEDULE_BYTES) -> None:
        """Copy ``bits`` first, then check the length of the copy that is actually stored.

        Owner: SV-Client · Task: T-003
        """
        try:
            data = memoryview(bits).tobytes()  # the real buffer content: __len__ and __bytes__ overrides are ignored
        except TypeError as exc:
            raise ValueError(f"bits must be a bytes-like object, got {type(bits).__name__}") from exc
        if len(data) != SCHEDULE_BYTES:
            raise ValueError("exactly 42 bytes (336 bits) required")
        self._bits = data

    @classmethod
    def from_b64(cls, s: str) -> Schedule:
        """Decode a canonical 56-character base64 string into a Schedule.

        Only ``str`` is accepted. Anything that is not exactly the canonical
        encoding of 42 bytes raises ``ValueError``. The canonical check (re-encode
        and compare) matters because CPython up to 3.12.3 still decodes extra
        trailing ``=`` with ``validate=True``.

        Owner: SV-Client · Task: T-003
        """
        if type(s) is not str or len(s) != B64_LENGTH:  # exact str, checked before decoding: no huge allocation
            raise ValueError(f"schedule must be a base64 str of exactly {B64_LENGTH} characters")
        try:
            sched = cls(base64.b64decode(s, validate=True))
        except ValueError as exc:  # binascii.Error is a ValueError subclass
            raise ValueError("schedule is not valid strict base64") from exc
        if sched.to_b64() != s:
            raise ValueError("schedule is not in canonical base64 form")
        return sched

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
        """Map (weekday, slot) to a bit index, rejecting non-int and out-of-range cells.

        Owner: SV-Client · Task: T-003
        """
        weekday = _require_int("weekday", weekday)
        slot = _require_int("slot", slot)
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
        _require_bool("open_", open_)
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

        Every entry is validated as it is read, before it goes into a set (so
        ``True`` or ``1.0`` cannot hide behind ``1``). Nothing is applied unless all
        entries are valid. Duplicates and ``source`` among the targets are
        harmless, but they count towards the limit: at most 7 entries are
        accepted and an 8th is read only to detect the excess, so an endless
        iterable fails with ``ValueError`` instead of hanging.

        Owner: SV-Client · Task: T-003
        """
        self._idx(source, 0)
        try:
            entries = iter(targets)
        except TypeError as exc:
            raise ValueError(f"targets must be an iterable of weekdays, got {type(targets).__name__}") from exc
        target_days: set[int] = set()
        for count, weekday in enumerate(islice(entries, MAX_COPY_TARGETS + 1), start=1):
            if count > MAX_COPY_TARGETS:
                raise ValueError(f"copy_day accepts at most {MAX_COPY_TARGETS} target entries")
            target_days.add(self._idx(weekday, 0) // self.SLOTS)  # validated, plain int
        result = self
        for weekday in sorted(target_days):
            for slot in range(self.SLOTS):
                result = result.with_slot(weekday, slot, self.is_open(source, slot))
        return result

    def is_open_at(self, t: datetime) -> bool:
        t = _require_datetime("t", t)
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
        ``now`` must be a ``datetime`` at least 7 days before ``datetime.max``
        (otherwise ``OverflowError``); trusted time never gets near year 9999.

        Owner: SV-Client · Task: T-003
        """
        now = _require_datetime("now", now)
        i = now.weekday() * 48 + now.hour * 2 + now.minute // 30
        state = self._bit(i)
        for k in range(1, 336):
            if self._bit((i + k) % 336) != state:
                return self._floor_to_slot(now) + timedelta(minutes=30 * k)
        return None
