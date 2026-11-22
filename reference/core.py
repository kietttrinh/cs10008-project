from __future__ import annotations
import base64, json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Protocol

# ---------- canonical JSON (RFC 8785 subset sufficient for OGK data: str, int, bool, null, list, dict) ----------
def jcs(obj) -> bytes:
    def check(o):
        if isinstance(o, float):
            raise TypeError("OGK policies do not use floats — use int (seconds, minutes)")
        if isinstance(o, dict):
            for v in o.values(): check(v)
        if isinstance(o, list):
            for v in o: check(v)
    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

# ---------- 7x48 schedule ----------
class Schedule:
    SLOTS = 48
    def __init__(self, bits: bytes = b"\xff" * 42) -> None:
        if len(bits) != 42: raise ValueError("exactly 42 bytes (336 bits) required")
        self._bits = bytes(bits)
    @classmethod
    def from_b64(cls, s: str) -> "Schedule": return cls(base64.b64decode(s))
    def to_b64(self) -> str: return base64.b64encode(self._bits).decode()
    @staticmethod
    def _idx(weekday: int, slot: int) -> int:
        if not (0 <= weekday < 7 and 0 <= slot < 48): raise ValueError
        return weekday * 48 + slot
    def is_open(self, weekday: int, slot: int) -> bool:
        i = self._idx(weekday, slot); return bool(self._bits[i // 8] >> (7 - i % 8) & 1)
    def with_slot(self, weekday: int, slot: int, open_: bool) -> "Schedule":
        i = self._idx(weekday, slot); b = bytearray(self._bits)
        if open_: b[i // 8] |= 1 << (7 - i % 8)
        else: b[i // 8] &= ~(1 << (7 - i % 8)) & 0xFF
        return Schedule(bytes(b))
    def is_open_at(self, t: datetime) -> bool:
        return self.is_open(t.weekday(), t.hour * 2 + t.minute // 30)

# ---------- Trusted clock ----------
class Clock(Protocol):
    def monotonic(self) -> float: ...
    def wall(self) -> datetime: ...

class TrustedTime:
    """'Trustworthy' time = server time anchor + monotonic time elapsed since the anchor.
    Detects clock tampering when the wall clock drifts from trusted time by more than a threshold."""
    TAMPER_THRESHOLD = 120.0
    def __init__(self, clock: Clock, anchor_server: datetime | None = None) -> None:
        self.clock = clock
        self._anchor_wall = anchor_server or clock.wall()
        self._anchor_mono = clock.monotonic()
        self._high_water = self._anchor_wall
    def sync(self, server_time: datetime) -> None:
        self._anchor_wall, self._anchor_mono = server_time, self.clock.monotonic()
    def now(self) -> datetime:
        t = self._anchor_wall + timedelta(seconds=self.clock.monotonic() - self._anchor_mono)
        self._high_water = max(self._high_water, t)   # time never goes backwards
        return self._high_water
    def skew_seconds(self) -> float:
        return (self.clock.wall() - self.now()).total_seconds()
    def tampered(self) -> bool:
        return abs(self.skew_seconds()) > self.TAMPER_THRESHOLD

# ---------- Usage meter ----------
class Phase(str, Enum):
    IDLE = "IDLE"; ACTIVE = "ACTIVE"; WARNING = "WARNING"; GRACE = "GRACE"; LOCKED = "LOCKED"

@dataclass
class MeterOutput:
    warnings: list[int] = field(default_factory=list)   # minutes left: 10, 5, 1
    lock: bool = False
    phase: Phase = Phase.IDLE

class UsageMeter:
    IDLE_LIMIT = 300; GRACE = 60; WARN_AT = (10, 5, 1)
    def __init__(self, tt: TrustedTime, quota_sec: int) -> None:
        self.tt, self.quota = tt, quota_sec
        self.used = 0.0
        self.phase = Phase.IDLE
        self._last_mono = tt.clock.monotonic()
        self._grace_start: float | None = None
        self._warned: set[int] = set()
        self.day = tt.now().date()
    def remaining(self) -> float: return max(0.0, self.quota - self.used)
    def add_minutes(self, m: int) -> None:
        self.quota += m * 60
        if self.phase in (Phase.GRACE, Phase.LOCKED): self.phase, self._grace_start = Phase.ACTIVE, None
        self._warned = {w for w in self._warned if w * 60 >= self.remaining()}
    def tick(self, idle_sec: float, session_locked: bool) -> MeterOutput:
        out = MeterOutput()
        mono = self.tt.clock.monotonic()
        dt = max(0.0, min(mono - self._last_mono, 5.0))   # sleep/hang: never credit more than 5 s
        self._last_mono = mono
        today = self.tt.now().date()
        if today != self.day:                                # new day according to TRUSTED time
            self.day, self.used, self._warned = today, 0.0, set()
            if self.phase in (Phase.GRACE, Phase.LOCKED): self.phase = Phase.IDLE
        if self.phase == Phase.LOCKED:
            out.phase, out.lock = self.phase, True; return out
        if self.phase == Phase.GRACE:
            if mono - (self._grace_start or mono) >= self.GRACE:
                self.phase = Phase.LOCKED; out.lock = True
            out.phase = self.phase; return out
        active = (not session_locked) and idle_sec < self.IDLE_LIMIT
        if active:
            self.used += dt
            self.phase = Phase.ACTIVE
            for w in self.WARN_AT:
                if self.remaining() <= w * 60 and w not in self._warned and self.remaining() > 0:
                    self._warned.add(w); out.warnings.append(w); self.phase = Phase.WARNING
            if self.remaining() <= 0:
                self.phase, self._grace_start = Phase.GRACE, mono
        else:
            self.phase = Phase.IDLE
        out.phase = self.phase
        return out
