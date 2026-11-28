"""Weekly schedule of 7×48 half-hour cells = 336 bits = 42 bytes (F1.2). Owner: SV-Client."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta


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
