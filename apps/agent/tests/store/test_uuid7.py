"""Check the event ID layout and ordering without waiting for a real clock.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import RFC_4122

import pytest
from ogk_agent.store import uuid7
from ogk_agent.store.uuid7 import UUID7Generator


def test_f4_6_uuid7_is_ordered_even_with_equal_or_corrected_time(monkeypatch: pytest.MonkeyPatch) -> None:
    start = datetime(2026, 12, 2, 3, 4, 5, 123456, tzinfo=UTC)
    monkeypatch.setattr(uuid7.secrets, "randbits", lambda bits: 1 << (bits - 1))
    generate = UUID7Generator()
    ids = [generate(start + timedelta(milliseconds=offset)) for offset in (0, 0, -100, 1)]
    assert ids == sorted(set(ids))
    assert all(item.version == 7 and item.variant == RFC_4122 for item in ids)
    millis = int(start.timestamp() * 1000)
    assert [item.int >> 80 for item in ids] == [millis, millis, millis, millis + 1]
