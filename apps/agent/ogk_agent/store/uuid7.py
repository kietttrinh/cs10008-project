"""Generate time-ordered event IDs on Python 3.12.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_RANDOM_BITS = 74
_LOW_BITS = 62


class UUID7Generator:
    """Generate ordered UUIDv7 values for one event producer.

    Owner: SV-Client · Task: T-014
    """

    def __init__(self) -> None:
        self._millis = -1
        self._random = 0

    def __call__(self, now: datetime) -> UUID:
        """Use trusted milliseconds and keep IDs increasing if time is corrected."""
        millis = (now - _EPOCH) // timedelta(milliseconds=1)
        if millis > self._millis:
            self._millis = millis
            self._random = secrets.randbits(_RANDOM_BITS)
        else:
            # Increment within the same millisecond so sorting retains recording order.
            self._random += 1
            if self._random == 1 << _RANDOM_BITS:
                self._millis += 1
                self._random = secrets.randbits(_RANDOM_BITS)
        high, low = divmod(self._random, 1 << _LOW_BITS)
        return UUID(int=(self._millis << 80) | (7 << 76) | (high << 64) | (2 << _LOW_BITS) | low)
