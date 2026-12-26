"""SqlReportRepo: the read side of the parent report, scoped by actor (spec T-041 §3.6, 04 §5.5).

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, DeviceRow, EncryptedColumn, NotFound, UsageTotal
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import ChildRequest, DailyRollup, Device, DeviceProfile
from ogk_server.infra.repositories import SqlReportRepo
from sqlalchemy import update

if TYPE_CHECKING:
    from conftest import Family, Seed

D = [date(2026, 12, n) for n in (17, 18, 19)]
BOTH = frozenset({"app_stop", "domain_query"})


async def _rollup(db: Database, child_id: uuid.UUID, day: date, type_: str, subject: str, sec: int, n: int = 1) -> None:
    async with db.sessions() as session, session.begin():
        session.add(DailyRollup(child_id=child_id, day=day, type=type_, subject=subject, total_sec=sec, count=n))


async def _request(
    db: Database, family: Family, minute: int, status: str = "pending", *, report: bool = False
) -> uuid.UUID:
    """A `more_time` request, or with ``report`` a `wrong_block` (one pending `more_time` per child, T-048 D4)."""
    eid = uuid.uuid4()
    kind_fields: dict[str, object] = (
        {"kind": "wrong_block", "subject": "a.test"}
        if report
        else {"kind": "more_time", "minutes": 15, "reason": "homework"}
    )
    async with db.sessions() as session, session.begin():
        session.add(
            ChildRequest(
                eid=eid,
                child_id=family.child_id,
                device_id=family.device_id,
                **kind_fields,
                status=status,
                created_at=datetime(2026, 12, 19, 8, minute, tzinfo=UTC),
                decided_at=None if status == "pending" else datetime(2026, 12, 19, 9, 0, tzinfo=UTC),
                decision_code=None if status == "pending" else "by_parent",
            )
        )
    return eid


async def test_f3_2_totals_filter_by_child_days_and_types(db: Database, seed: Seed) -> None:
    mine, other = await seed(), await seed()
    await _rollup(db, mine.child_id, D[0], "app_stop", "a.exe", 10)  # before the window
    await _rollup(db, mine.child_id, D[1], "app_stop", "a.exe", 20, 2)
    await _rollup(db, mine.child_id, D[2], "domain_query", "x.example", 30)
    await _rollup(db, mine.child_id, D[2], "blocked_app", "b.exe", 0, 4)  # a type not asked for
    await _rollup(db, other.child_id, D[1], "app_stop", "leak.exe", 99)
    async with db.read_sessions() as session:
        found = await SqlReportRepo(session).totals(mine.child_id, D[1], D[2], BOTH, Actor.parent(mine.parent_id))
    assert sorted(found, key=lambda t: t.day) == [
        UsageTotal(D[1], "app_stop", "a.exe", 20, 2),
        UsageTotal(D[2], "domain_query", "x.example", 30, 1),
    ]


async def test_f3_2_pending_requests_oldest_first_limited(db: Database, seed: Seed) -> None:
    family = await seed()
    late, early, _decided = (
        await _request(db, family, 30, report=True),
        await _request(db, family, 5),
        await _request(db, family, 1, "approved"),
    )
    async with db.read_sessions() as session:
        repo, actor = SqlReportRepo(session), Actor.parent(family.parent_id)
        records = await repo.pending_requests(family.child_id, 20, actor)
        one = await repo.pending_requests(family.child_id, 1, actor)
    assert [r.id for r in records] == [early, late]
    assert [r.id for r in one] == [early]
    assert (records[0].kind, records[0].minutes, records[0].reason, records[0].status) == (
        "more_time",
        15,
        "homework",
        "pending",
    )
    assert records[0].created_at == datetime(2026, 12, 19, 8, 5, tzinfo=UTC)


async def test_f3_2_devices_active_only_with_health_snapshot(db: Database, seed: Seed) -> None:
    family = await seed()
    seen = datetime(2026, 12, 19, 9, 0, tzinfo=UTC)
    async with db.sessions() as session, session.begin():
        await session.execute(
            update(Device)
            .where(Device.id == family.device_id)
            .values(last_seen=seen, last_flags=["dns_tamper", "clock_tamper"])
        )
        await session.execute(
            update(DeviceProfile).where(DeviceProfile.device_id == family.device_id).values(last_policy_version=7)
        )
    async with db.sessions() as session, session.begin():
        session.add(
            Device(parent_id=family.parent_id, fingerprint_hash="f" * 64, agent_pubkey=b"k" * 32, status="revoked")
        )
    async with db.read_sessions() as session:
        rows = await SqlReportRepo(session).devices(family.child_id, Actor.parent(family.parent_id))
    assert rows == [DeviceRow(family.device_id, None, seen, 7, ("dns_tamper", "clock_tamper"), 1)]


async def test_f3_2_device_never_seen_has_no_snapshot(db: Database, seed: Seed) -> None:
    family = await seed()
    async with db.read_sessions() as session:
        rows = await SqlReportRepo(session).devices(family.child_id, Actor.parent(family.parent_id))
    assert rows == [DeviceRow(family.device_id, None, None, None, (), 1)]


async def test_f3_2_profile_is_the_display_name(db: Database, seed: Seed, field_cipher: AesGcmFieldCipher) -> None:
    family = await seed()
    async with db.read_sessions() as session:
        profile = await SqlReportRepo(session).profile(family.child_id, Actor.parent(family.parent_id))
    assert field_cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, family.child_id, profile.display_name_enc) == "enc"


async def test_f3_2_report_repo_refuses_a_non_owner(db: Database, seed: Seed) -> None:
    """Another parent, a parent id that exists nowhere, an unknown child, a child-view of another child, system."""
    mine, other = await seed(), await seed()
    await _request(db, mine, 1)
    actors = [
        Actor.parent(other.parent_id),
        Actor.parent(uuid.uuid4()),
        Actor.child_view(other.child_id),
        Actor.system(),
    ]
    async with db.read_sessions() as session:
        repo = SqlReportRepo(session)
        for actor in actors:
            calls = (
                lambda a=actor: repo.totals(mine.child_id, D[0], D[2], BOTH, a),
                lambda a=actor: repo.pending_requests(mine.child_id, 20, a),
                lambda a=actor: repo.devices(mine.child_id, a),
                lambda a=actor: repo.profile(mine.child_id, a),
            )
            for call in calls:
                with pytest.raises(NotFound):
                    await call()
        with pytest.raises(NotFound):  # a child that does not exist looks the same
            await repo.profile(uuid.uuid4(), Actor.parent(mine.parent_id))


async def test_f3_2_child_view_reads_its_own_child(db: Database, seed: Seed, field_cipher: AesGcmFieldCipher) -> None:
    family = await seed()
    async with db.read_sessions() as session:
        profile = await SqlReportRepo(session).profile(family.child_id, Actor.child_view(family.child_id))
    assert field_cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, family.child_id, profile.display_name_enc) == "enc"
