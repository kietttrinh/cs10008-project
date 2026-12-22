"""SqlAuditRepo.page_for_child: a child's audit rows, keyset paging, link check (F4.4, T-047 §2.3).

Owner: SV-Server · Task: T-047
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, AuditPage, NotFound
from ogk_server.infra.audit import SqlAuditRepo, row_content, row_hash
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device, DeviceProfile
from sqlalchemy import Executable, delete, select, text, update

if TYPE_CHECKING:
    from conftest import AddSibling, Family, Seed

Tamper = Callable[[Database, Executable], Awaitable[None]]
START = datetime(2026, 12, 22, 9, 0, 0, tzinfo=UTC)


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(START)


async def _append(
    db: Database, clock: FixedClock, actor: Actor, target: str, action: str = "policy.quota_updated"
) -> int:
    ip = None if actor.role == "system" else "203.0.113.7"
    async with db.sessions() as session, session.begin():
        repo = SqlAuditRepo(session, clock)
        await repo.append(actor, ip, action, target, {"m": 1}, {"m": 2})
    clock.advance(timedelta(seconds=1))
    async with db.sessions() as session:
        return (await session.scalar(select(AuditLog.seq).order_by(AuditLog.seq.desc()).limit(1))) or 0


async def _page(
    db: Database, clock: FixedClock, actor: Actor, child_id: uuid.UUID, before_seq: int | None = None, limit: int = 50
) -> AuditPage:
    async with db.sessions() as session:
        return await SqlAuditRepo(session, clock).page_for_child(actor, child_id, before_seq, limit)


async def test_f4_4_audit_page_lists_child_and_device_rows(db: Database, clock: FixedClock, seed: Seed) -> None:
    lan, other = await seed(), await seed()
    revoked = await seed(device_status="revoked")
    parent = Actor.parent(lan.parent_id)
    s1 = await _append(db, clock, parent, f"child:{lan.child_id}")
    s2 = await _append(db, clock, Actor.system(), f"device:{lan.device_id}", "device.clock_tamper_detected")
    await _append(db, clock, Actor.parent(other.parent_id), f"child:{other.child_id}")  # another family
    await _append(db, clock, Actor.system(), f"device:{other.device_id}", "device.clock_tamper_detected")
    await _append(db, clock, Actor.system(), f"parent:{lan.parent_id}", "account.unlocked")  # not about a child
    await _append(db, clock, Actor.system(), f"device:{revoked.device_id}", "device.revoked")
    page = await _page(db, clock, parent, lan.child_id)
    assert [r.seq for r in page.rows] == [s2, s1]  # newest first
    assert (page.has_more, page.chain_intact) == (False, True)


async def test_f4_4_audit_page_includes_the_rows_of_a_revoked_device(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    fam = await seed(device_status="revoked")
    seq = await _append(db, clock, Actor.system(), f"device:{fam.device_id}", "device.revoked")
    page = await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)
    assert [r.seq for r in page.rows] == [seq]


async def _family_device(db: Database, fam: Family) -> uuid.UUID:
    """A second PC of the same parent, bound to no child yet."""
    async with db.sessions() as session, session.begin():
        device = Device(parent_id=fam.parent_id, fingerprint_hash=uuid.uuid4().hex * 2, agent_pubkey=b"k" * 32)
        session.add(device)
        await session.flush()
        return device.id


async def test_f4_4_audit_page_keeps_the_rows_of_an_unbound_device(db: Database, clock: FixedClock, seed: Seed) -> None:
    """T-094 deletes the profile on unbind: the parent still sees the PC's rows (review #138 B3)."""
    fam = await seed()
    seq = await _append(db, clock, Actor.system(), f"device:{fam.device_id}", "device.clock_tamper_detected")
    async with db.sessions() as session, session.begin():
        await session.execute(delete(DeviceProfile).where(DeviceProfile.device_id == fam.device_id))
    idle = await _append(db, clock, Actor.system(), f"device:{fam.device_id}", "device.idle_expired")
    page = await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)
    assert [r.seq for r in page.rows] == [idle, seq]
    assert (await _page(db, clock, Actor.child_view(fam.child_id), fam.child_id)).rows == ()


async def test_f4_4_audit_page_shows_a_shared_device_on_every_child_page(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    fam = await seed()
    sibling = await add_sibling(fam)
    seq = await _append(db, clock, Actor.system(), f"device:{fam.device_id}", "device.clock_tamper_detected")
    for child in (fam.child_id, sibling):
        assert [r.seq for r in (await _page(db, clock, Actor.parent(fam.parent_id), child)).rows] == [seq]
        assert [r.seq for r in (await _page(db, clock, Actor.child_view(child), child)).rows] == [seq]


async def test_f4_4_audit_page_child_view_never_sees_a_sibling_device(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    """The parent page lists every PC of the family; a child's own view only the PCs bound to it (D3, B3)."""
    fam = await seed()
    other_pc = await _family_device(db, fam)
    await add_sibling(fam, device_id=other_pc)
    seq = await _append(db, clock, Actor.system(), f"device:{other_pc}", "device.event_quota_exceeded")
    assert [r.seq for r in (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).rows] == [seq]
    assert (await _page(db, clock, Actor.child_view(fam.child_id), fam.child_id)).rows == ()


async def test_f4_4_audit_page_not_owner_404(db: Database, clock: FixedClock, seed: Seed) -> None:
    lan, other = await seed(), await seed()
    await _append(db, clock, Actor.parent(lan.parent_id), f"child:{lan.child_id}")
    for actor, child in [
        (Actor.parent(other.parent_id), lan.child_id),  # another family's child
        (Actor.parent(lan.parent_id), uuid.uuid4()),  # unknown id
        (Actor.child_view(other.child_id), lan.child_id),  # another child's view
        (Actor.system(), lan.child_id),  # the operator gets no family data
    ]:
        with pytest.raises(NotFound):
            await _page(db, clock, actor, child)


async def test_f4_4_audit_page_child_view_reads_its_own_child(db: Database, clock: FixedClock, seed: Seed) -> None:
    fam = await seed()
    seq = await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}")
    page = await _page(db, clock, Actor.child_view(fam.child_id), fam.child_id)
    assert [r.seq for r in page.rows] == [seq]


async def test_f4_4_audit_page_pagination(db: Database, clock: FixedClock, seed: Seed) -> None:
    fam, other = await seed(), await seed()
    mine: list[int] = []
    for _ in range(5):
        mine.append(await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}"))
        await _append(db, clock, Actor.parent(other.parent_id), f"child:{other.child_id}")  # interleaved
    parent = Actor.parent(fam.parent_id)
    first = await _page(db, clock, parent, fam.child_id, limit=2)
    assert ([r.seq for r in first.rows], first.has_more) == (mine[:2:-1], True)
    second = await _page(db, clock, parent, fam.child_id, before_seq=first.rows[-1].seq, limit=2)
    assert ([r.seq for r in second.rows], second.has_more) == ([mine[2], mine[1]], True)
    last = await _page(db, clock, parent, fam.child_id, before_seq=second.rows[-1].seq, limit=2)
    assert ([r.seq for r in last.rows], last.has_more) == ([mine[0]], False)
    assert first.chain_intact and second.chain_intact and last.chain_intact


@pytest.mark.parametrize("limit", [0, 101, -1])
async def test_f4_4_audit_page_rejects_a_bad_limit(db: Database, clock: FixedClock, seed: Seed, limit: int) -> None:
    fam = await seed()
    with pytest.raises(ValueError, match="limit"):
        await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id, limit=limit)


async def test_f4_4_audit_page_keeps_old_and_new_values(db: Database, clock: FixedClock, seed: Seed) -> None:
    fam = await seed()
    await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}")
    (row,) = (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).rows
    assert (row.old_value, row.new_value, row.ip, row.actor_role) == ({"m": 1}, {"m": 2}, "203.0.113.7", "parent")
    assert row.ts == START


async def _three(db: Database, clock: FixedClock, seed: Seed) -> tuple[Family, list[int]]:
    """Mine, someone else's, mine: the shown rows are not next to each other in the chain."""
    fam, other = await seed(), await seed()
    a = await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}")
    b = await _append(db, clock, Actor.parent(other.parent_id), f"child:{other.child_id}")
    c = await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}")
    return fam, [a, b, c]


async def test_f4_4_audit_page_chain_valid(db: Database, clock: FixedClock, seed: Seed) -> None:
    fam, _ = await _three(db, clock, seed)
    assert (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).chain_intact


async def test_f4_4_audit_page_chain_invalid_after_edit(
    db: Database, clock: FixedClock, seed: Seed, tamper_audit: Tamper
) -> None:
    fam, (a, _, _) = await _three(db, clock, seed)
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == a).values(ip="198.51.100.9"))
    assert not (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).chain_intact


async def test_f4_4_audit_page_chain_invalid_after_neighbour_deleted(
    db: Database, clock: FixedClock, seed: Seed, tamper_audit: Tamper
) -> None:
    """The row between two shown rows belongs to another family and is deleted: both links break."""
    fam, (_, b, _) = await _three(db, clock, seed)
    await tamper_audit(db, delete(AuditLog).where(AuditLog.seq == b))
    assert not (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).chain_intact


async def test_f4_4_audit_page_cannot_see_a_cut_tail(
    db: Database, clock: FixedClock, seed: Seed, tamper_audit: Tamper
) -> None:
    """Rows cut from the very end leave a consistent chain: only an anchor notices (spec §5)."""
    fam, (a, b, c) = await _three(db, clock, seed)
    await tamper_audit(db, delete(AuditLog).where(AuditLog.seq.in_([b, c])))
    page = await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)
    assert [r.seq for r in page.rows] == [a]
    assert page.chain_intact


async def test_f4_4_audit_page_chain_invalid_when_the_head_is_cut(
    db: Database, clock: FixedClock, seed: Seed, tamper_audit: Tamper
) -> None:
    """The row before the shown one is deleted: the shown row's ``prev_hash`` points at nothing."""
    fam, other = await seed(), await seed()
    first = await _append(db, clock, Actor.parent(other.parent_id), f"child:{other.child_id}")
    await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}")
    await tamper_audit(db, delete(AuditLog).where(AuditLog.seq == first))
    assert not (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).chain_intact


async def test_f4_4_audit_page_chain_invalid_when_the_next_row_does_not_link(
    db: Database, clock: FixedClock, seed: Seed, tamper_audit: Tamper
) -> None:
    """The row just after the newest shown one points elsewhere: the successor check fails (review #138 item 7)."""
    fam, other = await seed(), await seed()
    await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}")
    after = await _append(db, clock, Actor.parent(other.parent_id), f"child:{other.child_id}")
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == after).values(prev_hash=b"\x02" * 32))
    assert not (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).chain_intact


async def test_f4_4_audit_page_links_only_to_the_next_row_in_seq(
    db: Database, clock: FixedClock, seed: Seed, tamper_audit: Tamper
) -> None:
    """``c`` is rewritten to link to ``a``, skipping ``b`` that still sits between them (review #138 item 6)."""
    fam, (a, b, c) = await _three(db, clock, seed)
    async with db.sessions() as session:
        a_hash = await session.scalar(select(AuditLog.hash).where(AuditLog.seq == a))
    assert a_hash is not None
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == b).values(prev_hash=b"\x03" * 32))
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == c).values(prev_hash=a_hash))
    async with db.sessions() as session:
        edited = await session.get_one(AuditLog, c)
        new_hash = row_hash(a_hash, row_content(edited))
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == c).values(hash=new_hash))
    assert not (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).chain_intact


async def test_f4_4_audit_page_has_no_more_at_exactly_limit_rows(db: Database, clock: FixedClock, seed: Seed) -> None:
    fam = await seed()
    for _ in range(2):
        await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}")
    page = await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id, limit=2)
    assert (len(page.rows), page.has_more) == (2, False)


UNREADABLE = {
    "float": "UPDATE audit_log SET new_value = '{\"m\": 1.5}' WHERE seq = :s",
    "not_json": "UPDATE audit_log SET new_value = 'not json {' WHERE seq = :s",
    "garbage_ts": "UPDATE audit_log SET ts = 'yesterday-ish' WHERE seq = :s",
}


@pytest.mark.parametrize("sql", UNREADABLE.values(), ids=UNREADABLE.keys())
async def test_f4_4_audit_page_flags_a_row_it_cannot_read(
    db: Database, clock: FixedClock, seed: Seed, tamper_audit: Tamper, sql: str
) -> None:
    """A hand-edited value is a broken chain on the page, not a 500 (review #138 item 5)."""
    fam, (a, _, c) = await _three(db, clock, seed)
    await tamper_audit(db, text(sql).bindparams(s=a))
    page = await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)
    assert not page.chain_intact
    assert c in [r.seq for r in page.rows]


async def test_f4_4_audit_page_read_only(db: Database, clock: FixedClock, seed: Seed) -> None:
    fam, _ = await _three(db, clock, seed)
    async with db.sessions() as session:
        before = await session.scalar(select(AuditLog.seq).order_by(AuditLog.seq.desc()).limit(1))
    await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)
    async with db.sessions() as session:
        assert (await session.scalar(select(AuditLog.seq).order_by(AuditLog.seq.desc()).limit(1))) == before


async def test_f4_4_audit_page_query_does_not_sort(db: Database) -> None:
    """One target at a time reads ``(target, seq)`` in order: no temporary sort of the child's rows."""
    async with db.sessions() as session:
        plan = await session.execute(
            text(
                "EXPLAIN QUERY PLAN SELECT seq FROM audit_log "
                "WHERE target = 'child:a' AND seq < 100 ORDER BY seq DESC LIMIT 51"
            )
        )
        details = " | ".join(str(row[3]).upper() for row in plan)
    assert "IX_AUDIT_LOG_TARGET_SEQ" in details
    assert "TEMP B-TREE" not in details


async def test_f4_4_audit_page_merges_the_targets_of_a_child_newest_first(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    """Child row, device rows and a second device interleave by ``seq``; ``limit`` cuts the merged list."""
    fam = await seed()
    mom = Actor.parent(fam.parent_id)
    order = [
        await _append(db, clock, mom, f"child:{fam.child_id}"),
        await _append(db, clock, Actor.system(), f"device:{fam.device_id}", "device.clock_tamper_detected"),
        await _append(db, clock, mom, f"child:{fam.child_id}"),
        await _append(db, clock, Actor.system(), f"device:{fam.device_id}", "device.clock_tamper_detected"),
    ]
    page = await _page(db, clock, mom, fam.child_id, limit=3)
    assert [r.seq for r in page.rows] == order[:0:-1][:3] and page.has_more
    assert [r.seq for r in (await _page(db, clock, mom, fam.child_id, before_seq=order[1])).rows] == [order[0]]


async def test_f4_4_audit_page_repo_hides_ip_from_child_view_but_not_the_parent(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    fam = await seed()
    await _append(db, clock, Actor.parent(fam.parent_id), f"child:{fam.child_id}")
    assert [r.ip for r in (await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)).rows] == ["203.0.113.7"]
    assert [r.ip for r in (await _page(db, clock, Actor.child_view(fam.child_id), fam.child_id)).rows] == [None]


async def test_f4_4_audit_page_hides_the_operator_name_from_the_family(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    """Option C (2026-12-22): a family sees that the organization acted (``via = "cli"``), not which employee.

    The stored row keeps ``operator`` (internal accountability, with the sudo log) and the chain stays intact.
    """
    fam = await seed()
    async with db.sessions() as session, session.begin():
        await SqlAuditRepo(session, clock).append(
            Actor.system(), None, "device.revoked", f"device:{fam.device_id}", new={"via": "cli", "operator": "alice"}
        )
    for actor in (Actor.parent(fam.parent_id), Actor.child_view(fam.child_id)):
        page = await _page(db, clock, actor, fam.child_id)
        assert [(r.action, r.new_value) for r in page.rows] == [("device.revoked", {"via": "cli"})]
        assert page.chain_intact
    async with db.sessions() as session:
        stored = await session.scalar(select(AuditLog.new_value))
    assert stored == {"via": "cli", "operator": "alice"}


async def test_f4_4_audit_page_hides_the_token_family_id(db: Database, clock: FixedClock, seed: Seed) -> None:
    """``token_reuse_detected`` stores the refresh-token family id: internal, not shown (review #138)."""
    fam = await seed()
    async with db.sessions() as session, session.begin():
        await SqlAuditRepo(session, clock).append(
            Actor.system(), None, "token_reuse_detected", f"device:{fam.device_id}", new={"family_id": "f-1"}
        )
    page = await _page(db, clock, Actor.parent(fam.parent_id), fam.child_id)
    assert [(r.action, r.new_value) for r in page.rows] == [("token_reuse_detected", {})]
    assert page.chain_intact
