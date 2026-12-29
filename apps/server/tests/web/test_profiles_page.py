"""``GetChildProfiles`` → ``ProfilesPageVM`` and the ``/login?next=`` allowlist (spec T-095 §2).

Owner: SV-Server · Task: T-095, T-123
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.children import BirthYearOutOfRange, CreateChild, accepted_birth_years
from ogk_server.application.enroll import CONSENT_VERSION
from ogk_server.application.ports import Actor
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import Device
from ogk_server.infra.repositories import SqlDeviceRepo, SqlRemovalRepo
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web.nav import safe_page_after_login
from ogk_server.web.profiles_page import GetChildProfiles
from sqlalchemy import update

if TYPE_CHECKING:
    from conftest import AddSibling, Seed


@pytest.fixture
def profiles(db: Database, clock: FixedClock, field_cipher: AesGcmFieldCipher) -> GetChildProfiles:
    return GetChildProfiles(SqlUnitOfWork(db.read_sessions, clock, read_only=True), field_cipher, clock)


async def test_f4_1_shared_pc_is_listed_under_each_child(
    db: Database, seed: Seed, add_sibling: AddSibling, profiles: GetChildProfiles
) -> None:
    """2 children, 2 PCs, one shared: it is PC 1 of both, and only the unshared one has ``only_child``."""
    family = await seed()
    sibling = await add_sibling(family)
    async with db.sessions() as session, session.begin():
        own = await SqlDeviceRepo(session).add(family.parent_id, family.child_id, "e" * 64, b"k" * 32)
    vm = await profiles(Actor.parent(family.parent_id))
    listed = {(c.name, c.id): [(p.device_id, p.number, p.only_child) for p in c.pcs] for c in vm.children}
    assert listed == {
        ("enc", str(family.child_id)): [(str(family.device_id), 1, False), (str(own.id), 2, True)],
        ("sib", str(sibling)): [(str(family.device_id), 1, False)],
    }


async def test_f4_1_pc_online_and_last_seen(
    db: Database, clock: FixedClock, seed: Seed, profiles: GetChildProfiles
) -> None:
    family = await seed()
    parent = Actor.parent(family.parent_id)
    (pc,) = (await profiles(parent)).children[0].pcs
    assert (pc.online, pc.last_seen, pc.only_child) == (False, "", True)
    async with db.sessions() as session, session.begin():
        await session.execute(update(Device).values(last_seen=clock.wall()))
    (pc,) = (await profiles(parent)).children[0].pcs
    assert (pc.online, pc.last_seen) == (True, "2026-11-29T09:15:02+00:00")
    clock.advance(timedelta(minutes=3, seconds=1))
    assert not (await profiles(parent)).children[0].pcs[0].online


async def test_f4_1_cleanup_of_a_deleted_child_has_no_name(
    db: Database, clock: FixedClock, seed: Seed, profiles: GetChildProfiles
) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        await SqlRemovalRepo(session).upsert(family.device_id, uuid.uuid4(), clock.wall())
        await SqlRemovalRepo(session).upsert(family.device_id, family.child_id, clock.wall() + timedelta(seconds=1))
    cleanups = (await profiles(Actor.parent(family.parent_id))).cleanups
    assert [(c.child_name, c.removed_at) for c in cleanups] == [
        (None, "2026-11-29T09:15:02+00:00"),
        ("enc", "2026-11-29T09:15:03+00:00"),
    ]


async def test_f4_1_profiles_of_new_account_are_empty(profiles: GetChildProfiles) -> None:
    vm = await profiles(Actor.parent(uuid.uuid4()))
    assert (vm.children, vm.cleanups, vm.child_limit) == ([], [], 10)
    assert (vm.consent_version, vm.tz) == (CONSENT_VERSION, "Asia/Ho_Chi_Minh")


async def test_f4_1_birth_years_match_api_range(
    profiles: GetChildProfiles, db: Database, clock: FixedClock, field_cipher: AesGcmFieldCipher
) -> None:
    years = (await profiles(Actor.parent(uuid.uuid4()))).birth_years
    assert (years[0], years[-1], len(years)) == (2023, 2009, 15)  # ages 3 to 17 in 2026
    assert accepted_birth_years(date(2027, 1, 1))[0] == 2024
    assert (await profiles(Actor.parent(uuid.uuid4()))).child_consent_max_birth_year == 2019  # 7 in 2026
    create = CreateChild(SqlUnitOfWork(db.sessions, clock), None, field_cipher, clock, None)  # type: ignore[arg-type]
    for refused in (years[0] + 1, years[-1] - 1):
        with pytest.raises(BirthYearOutOfRange):
            await create(Actor.parent(uuid.uuid4()), "An", refused, None, child_consent=True)


def test_f5_login_next_accepts_profiles_only_exactly() -> None:
    assert safe_page_after_login("/children") == "/children"
    refused = ("/children/", "/children?x=1", "/childrenx", "/children/list-panel", "//children", "/children/../login")
    assert [safe_page_after_login(raw) for raw in refused] == ["/"] * len(refused)
