"""FakeServiceBridge: emits fake messages to build the tray WITHOUT a real service (runs on macOS/Linux).

Owner: SV-UI · Task: T-016. Contract: ogk_core/protocol/ipc.py
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

from ogk_core.protocol import ipc


def demo_script() -> Iterator[ipc._Msg]:
    """Demo script D1: 11 minutes left → warning → game blocked → grace period → lock → time added."""
    d = ipc.DecisionView(kind="quota", subject="", reason_code="quota_exhausted", category="", set_by="Mẹ", minutes=45)
    yield ipc.StatusUpdate(phase="ACTIVE", remaining_sec=660, quota_sec=5400, budgets={"games": 900})
    yield ipc.TodayReport(
        items=[
            ipc.TodayItem(subject="study.example", category="education", seconds=2400),
            ipc.TodayItem(subject="minecraft.exe", category="games", seconds=1800),
            ipc.TodayItem(subject="msedge.exe", category="uncategorized", seconds=540),
        ]
    )
    yield ipc.PolicyChanges(
        items=[
            ipc.AuditItemView(
                ts=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
                actor_display="Mẹ",
                action_code="policy.quota_updated",
                target="",
                params={"day_type": "weekday", "from_min": 60, "to_min": 90},
            ),
            ipc.AuditItemView(
                ts=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
                actor_display="Mẹ",
                action_code="policy.domain_blocked",
                target="example-game.test",
                params={},
            ),
            ipc.AuditItemView(
                ts=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
                actor_display="Mẹ",
                action_code="policy.schedule_updated",
                target="",
                params={"day": 0, "slots_opened": 2, "slots_closed": 1},
            ),
            ipc.AuditItemView(
                ts=datetime(2026, 4, 15, 11, 15, tzinfo=UTC),
                actor_display="Bố",
                action_code="command.add_minutes",
                target="",
                params={"minutes": 15},
            ),
            ipc.AuditItemView(
                ts=datetime(2026, 4, 14, 13, 0, tzinfo=UTC),
                actor_display="",
                action_code="policy.first_applied",
                target="",
                params={},
            ),
        ]
    )
    yield ipc.Warn(minutes_left=10)
    yield ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="domain", subject="example-game.test", reason_code="category_blocked", category="games", set_by="Mẹ"
        )
    )
    yield ipc.Warn(minutes_left=1)
    yield ipc.GraceStart(seconds=60, decision=d)
    yield ipc.LockNow(decision=d)
    yield ipc.RequestUpdate(request_id="r1", status="approved", minutes=15)
    yield ipc.StatusUpdate(phase="ACTIVE", remaining_sec=900, quota_sec=6300, budgets={"games": 900})
    yield ipc.TodayReport(
        items=[
            ipc.TodayItem(subject="study.example", category="education", seconds=2700),
            ipc.TodayItem(subject="minecraft.exe", category="games", seconds=2700),
        ]
    )
