"""Weekly schedule of 7×48 half-hour cells = 336 bits = 42 bytes (F1.2). Owner: SV-Client."""

from __future__ import annotations

import base64
from datetime import datetime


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

    def is_open(self, weekday: int, slot: int) -> bool:
        i = self._idx(weekday, slot)
        return bool(self._bits[i // 8] >> (7 - i % 8) & 1)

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
