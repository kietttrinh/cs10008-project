"""``CreateChild`` (F4.1, T-084): a parent adds a child profile, which gets a signed policy v1.

Owner: SV-Server · Task: T-050, T-123
"""

from __future__ import annotations

import base64
import uuid
from datetime import date, timedelta
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import verify
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.protocol.messages import SignedEnvelope
from ogk_server.application.catalog import Catalog, CatalogEntry, Nt6List
from ogk_server.application.children import (
    MAX_CHILDREN,
    BirthYearOutOfRange,
    ChildConsentRequired,
    ChildLimitReached,
    CreateChild,
    age_preset,
    needs_child_consent,
)
from ogk_server.application.policy_builder import PolicyBuilder
from ogk_server.application.ports import Actor, EncryptedColumn, NotFound
from ogk_server.application.presets import PresetCatalog
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import AuditLog, Child, Policy
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import func, select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Seed

KID = "srv-2026-12"
IP = "198.51.100.40"
YEAR = 2026  # the clock fixture's year
PRESET = PresetCatalog(
    Catalog(
        (
            CatalogEntry("kids.example", "domain", "education", "allow"),
            CatalogEntry("chat.example", "domain", "social", "limit"),
            CatalogEntry("moet.gov.vn", "domain", "education", "limit"),  # NT6 and limit: skipped
            CatalogEntry("game.exe", "app", "games", "limit"),
        )
    ),
    Nt6List(frozenset({"moet.gov.vn"})),
)


@pytest.fixture
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def create(
    db: Database, clock: FixedClock, private_key: Ed25519PrivateKey, field_cipher: AesGcmFieldCipher
) -> CreateChild:
    builder = PolicyBuilder(Ed25519PolicySigner(SigningKey(KID, private_key)), clock)
    return CreateChild(SqlUnitOfWork(db.sessions, clock), builder, field_cipher, clock, PRESET)


async def _rows(db: Database, model: type) -> list:  # type: ignore[type-arg]
    async with db.sessions() as session:
        return list(await session.scalars(select(model)))


async def _count(db: Database, model: type) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(model)) or 0


@pytest.mark.parametrize(
    ("age", "preset"),
    [
        (3, "custom"),
        (5, "custom"),
        (6, "6-11"),
        (11, "6-11"),
        (12, "12-15"),
        (15, "12-15"),
        (16, "custom"),
        (17, "custom"),
    ],
)
def test_f4_1_age_preset_from_age(age: int, preset: str) -> None:
    assert age_preset(age) == preset


async def test_f4_1_create_child_stores_the_child_under_the_actor(
    create: CreateChild, seed: Seed, db: Database, field_cipher: AesGcmFieldCipher
) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 9, IP, child_consent=True)
    assert created.age_preset == "6-11"
    async with db.sessions() as session:
        child = await session.get(Child, created.child_id)
    assert child is not None
    assert (child.parent_id, child.age_preset) == (family.parent_id, "6-11")
    assert child.display_name_enc != "Bình" and str(YEAR - 9) not in child.birth_year_enc  # T-051: AES-256-GCM
    assert field_cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, child.id, child.display_name_enc) == "Bình"
    assert field_cipher.decrypt(EncryptedColumn.CHILD_BIRTH_YEAR, child.id, child.birth_year_enc) == str(YEAR - 9)


async def test_f4_1_create_child_signs_policy_v1_with_the_parents_name(
    create: CreateChild, seed: Seed, db: Database, private_key: Ed25519PrivateKey, clock: FixedClock
) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 13, IP, child_consent=True)
    (policy,) = [p for p in await _rows(db, Policy) if p.child_id == created.child_id]
    assert policy.version == 1
    assert policy.created_by == family.parent_id
    assert policy.body["set_by"]["display"] == "Mẹ"  # never the placeholder "-" of the default body
    assert policy.body["child_id"] == str(created.child_id)
    assert policy.issued_at == clock.wall().replace(microsecond=0)
    assert policy.expires_at == policy.issued_at + timedelta(days=7)
    envelope = SignedEnvelope(body=policy.body, sig=base64.b64encode(policy.signature).decode(), kid=KID)
    assert verify({KID: private_key.public_key()}, envelope) == policy.body  # the agent's check, pinned key
    parsed = parse_policy_body(policy.body)
    assert parsed.version == 1


async def test_f4_1_create_child_is_audited_without_name_or_year(create: CreateChild, seed: Seed, db: Database) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 9, IP, child_consent=True)
    (row,) = [r for r in await _rows(db, AuditLog) if r.action == "child.created"]
    assert (row.action, row.target, row.actor_id, row.ip) == (
        "child.created",
        f"child:{created.child_id}",
        family.parent_id,
        IP,
    )
    assert row.new_value == {"age_preset": "6-11", "policy_version": 1, "child_consent_confirmed": True}
    assert "Bình" not in repr(row.new_value) and str(YEAR - 9) not in repr(row.new_value)


@pytest.mark.parametrize("age", [7, 10, 17])
async def test_f4_1_child_of_7_or_older_needs_its_own_consent(
    create: CreateChild, seed: Seed, db: Database, age: int
) -> None:
    """OGK's own rule for a child of 7 or older, T-123: refused before anything is written."""
    family = await seed()
    with pytest.raises(ChildConsentRequired):
        await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - age, IP, child_consent=False)
    assert (await _count(db, Child), await _count(db, Policy), await _count(db, AuditLog)) == (1, 0, 0)


@pytest.mark.parametrize("sent", [False, True])
async def test_f4_1_younger_child_needs_no_consent_and_none_is_recorded(
    create: CreateChild, seed: Seed, db: Database, sent: bool
) -> None:
    family = await seed()
    await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 6, IP, child_consent=sent)
    (row,) = [r for r in await _rows(db, AuditLog) if r.action == "child.created"]
    assert row.new_value == {"age_preset": "6-11", "policy_version": 1}


def test_f4_1_consent_age_follows_the_servers_year() -> None:
    assert not needs_child_consent(2020, date(2026, 12, 31))
    assert needs_child_consent(2020, date(2027, 1, 1))


@pytest.mark.parametrize("age", [2, 18, 40, -1])
async def test_f4_1_birth_year_outside_3_to_17_is_refused(
    create: CreateChild, seed: Seed, db: Database, age: int
) -> None:
    family = await seed()
    with pytest.raises(BirthYearOutOfRange):
        await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - age, IP, child_consent=True)
    assert await _count(db, Child) == 1  # only the seeded child


async def test_f4_1_child_limit_409(create: CreateChild, seed: Seed, db: Database) -> None:
    family = await seed()  # one child already
    actor = Actor.parent(family.parent_id, display="Mẹ")
    for n in range(MAX_CHILDREN - 1):
        await create(actor, f"Con {n}", YEAR - 9, IP, child_consent=True)
    with pytest.raises(ChildLimitReached):
        await create(actor, "Một nữa", YEAR - 9, IP, child_consent=True)
    assert await _count(db, Child) == MAX_CHILDREN
    # the refused child left nothing: nine created children, each with child.created + policy.preset_applied
    assert await _count(db, AuditLog) == 2 * (MAX_CHILDREN - 1)


async def test_f4_1_limit_counts_only_the_actors_children(create: CreateChild, seed: Seed) -> None:
    for _ in range(MAX_CHILDREN):
        await seed()  # ten other families
    family = await seed()
    assert (
        await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 9, IP, child_consent=True)
    ).age_preset == "6-11"


@pytest.mark.parametrize("actor", [Actor.system(), Actor.child_view(uuid.uuid4())])
async def test_f4_1_only_a_parent_creates_children(create: CreateChild, db: Database, actor: Actor) -> None:
    with pytest.raises(NotFound):
        await create(actor, "Bình", YEAR - 9, IP, child_consent=True)
    assert await _count(db, Child) == 0


async def test_f4_1_parent_without_display_name_writes_nothing(create: CreateChild, seed: Seed, db: Database) -> None:
    """NT4: a policy always names who set it; a nameless actor is a bug, and nothing half-written remains."""
    family = await seed()
    with pytest.raises(ValueError, match="display name"):
        await create(Actor.parent(family.parent_id), "Bình", YEAR - 9, IP, child_consent=True)
    assert (await _count(db, Child), await _count(db, Policy), await _count(db, AuditLog)) == (1, 0, 0)


async def _v1(db: Database, child_id: uuid.UUID) -> Policy:
    (policy,) = [p for p in await _rows(db, Policy) if p.child_id == child_id]
    return policy


async def test_f4_1_create_child_6_11_gets_preset_v1(create: CreateChild, seed: Seed, db: Database) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 8, IP, child_consent=True)
    body = (await _v1(db, created.child_id)).body
    assert body["category_verdicts"]["social"] == "block" and body["category_verdicts"]["education"] == "allow"
    assert {b["category"]: b["minutes"] for b in body["budgets"]} == {"entertainment": 60, "games": 45}
    assert [r["suffix"] for r in body["domains"]] == ["kids.example", "chat.example"]  # the NT6 + limit row is skipped
    assert [r["name"] for r in body["apps"]] == ["game.exe"]
    assert body["quota_min"] == {"weekday": 1440, "weekend": 1440}  # the preset does not touch the time quota
    parsed = parse_policy_body(body)
    assert parsed.evaluate_domain("chat.example").reason_code == "category_blocked"  # limit follows the blocked group
    assert parsed.evaluate_domain("moet.gov.vn").verdict.value == "allow"  # NT6: no rule, never blocked


@pytest.mark.parametrize("age", [5, 12, 15, 16])
async def test_f4_1_create_child_12_15_and_custom_are_unchanged(
    create: CreateChild, seed: Seed, db: Database, age: int
) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - age, IP, child_consent=True)
    body = (await _v1(db, created.child_id)).body
    assert body["category_verdicts"] == {"uncategorized": "allow"}
    assert (body["budgets"], body["domains"], body["apps"]) == ([], [], [])
    assert [r.action for r in await _rows(db, AuditLog)] == ["child.created"]


async def test_f4_1_create_child_preset_audit_row_has_counts_only(
    create: CreateChild, seed: Seed, db: Database
) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 8, IP, child_consent=True)
    rows = {r.action: r for r in await _rows(db, AuditLog)}
    assert set(rows) == {"child.created", "policy.preset_applied"}
    row = rows["policy.preset_applied"]
    assert (row.target, row.actor_id, row.ip, row.old_value) == (
        f"child:{created.child_id}",
        family.parent_id,
        IP,
        None,
    )
    assert row.new_value == {
        "preset": "6-11",
        "domains_added": 2,
        "apps_added": 1,
        "skipped_nt6": 1,
        "policy_version": 1,
    }


async def test_f4_1_create_child_preset_v1_set_by_parent(create: CreateChild, seed: Seed, db: Database) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 8, IP, child_consent=True)
    policy = await _v1(db, created.child_id)
    assert policy.body["set_by"]["display"] == "Mẹ"
    assert parse_policy_body(policy.body).set_by_display == "Mẹ"  # what the child sees on a block (NT4)
