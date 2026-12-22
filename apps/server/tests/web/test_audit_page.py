"""GetAuditPage: the child's audit page read model (contract B, F4.4, T-047 §2.3).

Owner: SV-Server · Task: T-047
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, EncryptedColumn, NotFound
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import AuditLog, Child, Parent
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web.audit_page import GetAuditPage
from sqlalchemy import Executable, delete, select, update

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Family, Seed

Tamper = Callable[[Database, Executable], Awaitable[None]]
START = datetime(2026, 12, 22, 9, 0, 0, tzinfo=UTC)


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(START)


@pytest.fixture
def page_of(db: Database, clock: FixedClock, field_cipher: AesGcmFieldCipher) -> GetAuditPage:
    return GetAuditPage(SqlUnitOfWork(db.read_sessions, clock, read_only=True), field_cipher)


async def _name(db: Database, cipher: AesGcmFieldCipher, family: Family, parent: str, child: str) -> None:
    """The seed names both ``"enc"``; give them distinct ones so a mix-up shows."""
    async with db.sessions() as session, session.begin():
        await session.execute(
            update(Parent)
            .where(Parent.id == family.parent_id)
            .values(account_name_enc=cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, family.parent_id, parent))
        )
        await session.execute(
            update(Child)
            .where(Child.id == family.child_id)
            .values(display_name_enc=cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, family.child_id, child))
        )


async def _append(
    db: Database,
    clock: FixedClock,
    actor: Actor,
    target: str,
    action: str,
    ip: str | None = "203.0.113.7",
    **values: dict,
) -> None:  # type: ignore[type-arg]
    async with db.sessions() as session, session.begin():
        await SqlAuditRepo(session, clock).append(actor, ip, action, target, values.get("old"), values.get("new"))
    clock.advance(timedelta(seconds=1))


async def test_f4_4_audit_page_lists_child_and_device_rows(
    db: Database, clock: FixedClock, seed: Seed, page_of: GetAuditPage
) -> None:
    lan, other = await seed(), await seed()
    parent = Actor.parent(lan.parent_id)
    await _append(db, clock, parent, f"child:{lan.child_id}", "policy.quota_updated")
    await _append(db, clock, Actor.system(), f"device:{lan.device_id}", "device.clock_tamper_detected", None)
    await _append(db, clock, Actor.parent(other.parent_id), f"child:{other.child_id}", "policy.quota_updated")
    await _append(db, clock, Actor.system(), f"parent:{lan.parent_id}", "account.unlocked", None)
    vm = await page_of(parent, lan.child_id)
    assert vm.child_id == str(lan.child_id)
    assert [e.action_code for e in vm.entries] == ["device.clock_tamper_detected", "policy.quota_updated"]
    assert (vm.chain_valid, vm.next_before_seq) == (True, None)


async def test_f4_4_audit_entry_fields(
    db: Database,
    clock: FixedClock,
    seed: Seed,
    add_policy: AddPolicy,
    page_of: GetAuditPage,
    field_cipher: AesGcmFieldCipher,
) -> None:
    lan, other = await seed(), await seed()
    await _name(db, field_cipher, lan, "Mẹ", "An")
    await add_policy(lan.child_id, 1, body={"version": 1, "tz": "Asia/Ho_Chi_Minh"})
    mom = Actor.parent(lan.parent_id)
    await _append(db, clock, mom, f"child:{lan.child_id}", "policy.quota_updated", old={"m": 60}, new={"m": 90})
    await _append(db, clock, Actor.system(), f"device:{lan.device_id}", "device.clock_tamper_detected", None)
    # a parent id that does not own the child (an account that left, or a stray row): no name
    await _append(db, clock, Actor.parent(other.parent_id), f"child:{lan.child_id}", "policy.app_blocked")
    mom_entry, system_entry, stray_entry = reversed((await page_of(mom, lan.child_id)).entries)
    assert mom_entry.seq < system_entry.seq < stray_entry.seq
    assert mom_entry.ts == "2026-12-22T16:00:00+07:00"  # 09:00 UTC in the child's policy tz
    assert (mom_entry.actor_role, mom_entry.actor_display, mom_entry.target) == ("parent", "Mẹ", "An")
    assert (mom_entry.action_code, mom_entry.ip) == ("policy.quota_updated", "203.0.113.7")
    assert (mom_entry.old_summary, mom_entry.new_summary) == ({"m": 60}, {"m": 90})
    assert (system_entry.actor_role, system_entry.actor_display, system_entry.target) == ("system", None, "")
    assert (system_entry.old_summary, system_entry.new_summary, system_entry.ip) == ({}, {}, None)
    assert stray_entry.actor_display is None  # another account's id is never turned into a name
    assert stray_entry.target == "An"


async def test_f4_4_audit_page_uses_utc_without_a_policy(
    db: Database, clock: FixedClock, seed: Seed, page_of: GetAuditPage
) -> None:
    lan = await seed()
    await _append(db, clock, Actor.parent(lan.parent_id), f"child:{lan.child_id}", "child.created")
    (entry,) = (await page_of(Actor.parent(lan.parent_id), lan.child_id)).entries
    assert entry.ts == "2026-12-22T09:00:00+00:00"


async def test_f4_4_audit_page_not_owner_404(
    db: Database, clock: FixedClock, seed: Seed, page_of: GetAuditPage
) -> None:
    lan, other = await seed(), await seed()
    for actor, child in [
        (Actor.parent(other.parent_id), lan.child_id),
        (Actor.parent(lan.parent_id), uuid.uuid4()),
        (Actor.child_view(other.child_id), lan.child_id),
    ]:
        with pytest.raises(NotFound):
            await page_of(actor, child)


async def test_f4_4_audit_page_pagination(db: Database, clock: FixedClock, seed: Seed, page_of: GetAuditPage) -> None:
    lan = await seed()
    mom = Actor.parent(lan.parent_id)
    for _ in range(5):
        await _append(db, clock, mom, f"child:{lan.child_id}", "policy.quota_updated")
    first = await page_of(mom, lan.child_id, limit=2)
    assert len(first.entries) == 2 and first.next_before_seq == first.entries[-1].seq
    second = await page_of(mom, lan.child_id, before_seq=first.next_before_seq, limit=2)
    last = await page_of(mom, lan.child_id, before_seq=second.next_before_seq, limit=2)
    seen = [e.seq for page in (first, second, last) for e in page.entries]
    assert seen == sorted(seen, reverse=True) and len(set(seen)) == 5
    assert (len(last.entries), last.next_before_seq) == (1, None)


async def test_f4_4_audit_page_child_view_hides_ip(
    db: Database, clock: FixedClock, seed: Seed, page_of: GetAuditPage, field_cipher: AesGcmFieldCipher
) -> None:
    lan, other = await seed(), await seed()
    await _name(db, field_cipher, lan, "Mẹ", "An")
    await _append(db, clock, Actor.parent(lan.parent_id), f"child:{lan.child_id}", "policy.quota_updated")
    vm = await page_of(Actor.child_view(lan.child_id), lan.child_id)
    assert [(e.ip, e.actor_display) for e in vm.entries] == [(None, "Mẹ")]
    with pytest.raises(NotFound):
        await page_of(Actor.child_view(other.child_id), lan.child_id)


async def test_f4_4_audit_page_chain_invalid_after_edit(
    db: Database, clock: FixedClock, seed: Seed, page_of: GetAuditPage, tamper_audit: Tamper
) -> None:
    lan = await seed()
    mom = Actor.parent(lan.parent_id)
    await _append(db, clock, mom, f"child:{lan.child_id}", "policy.quota_updated")
    await _append(db, clock, mom, f"child:{lan.child_id}", "policy.quota_updated")
    assert (await page_of(mom, lan.child_id)).chain_valid
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == 1).values(ip="198.51.100.9"))
    assert not (await page_of(mom, lan.child_id)).chain_valid
    await tamper_audit(db, delete(AuditLog).where(AuditLog.seq == 1))
    assert not (await page_of(mom, lan.child_id)).chain_valid


async def test_f4_4_audit_page_read_only(db: Database, clock: FixedClock, seed: Seed, page_of: GetAuditPage) -> None:
    """Reading the audit writes nothing, not even an audit row."""
    lan = await seed()
    await _append(db, clock, Actor.parent(lan.parent_id), f"child:{lan.child_id}", "child.created")
    await page_of(Actor.parent(lan.parent_id), lan.child_id)
    async with db.sessions() as session:
        assert len((await session.scalars(select(AuditLog))).all()) == 1
