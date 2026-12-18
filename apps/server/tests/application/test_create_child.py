"""``CreateChild`` (F4.1, T-084): a parent adds a child profile, which gets a signed policy v1.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import base64
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import verify
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.protocol.messages import SignedEnvelope
from ogk_server.application.children import (
    MAX_CHILDREN,
    BirthYearOutOfRange,
    ChildLimitReached,
    CreateChild,
    age_preset,
)
from ogk_server.application.policy_builder import PolicyBuilder
from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import PlainFieldCipher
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


@pytest.fixture
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def create(db: Database, clock: FixedClock, private_key: Ed25519PrivateKey) -> CreateChild:
    builder = PolicyBuilder(Ed25519PolicySigner(SigningKey(KID, private_key)), clock)
    return CreateChild(SqlUnitOfWork(db.sessions, clock), builder, PlainFieldCipher(), clock)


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
    create: CreateChild, seed: Seed, db: Database
) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 9, IP)
    assert created.age_preset == "6-11"
    async with db.sessions() as session:
        child = await session.get(Child, created.child_id)
    assert child is not None
    assert (child.parent_id, child.display_name_enc, child.birth_year, child.age_preset) == (
        family.parent_id,
        "Bình",  # through FieldCipher: plain until T-051
        YEAR - 9,
        "6-11",
    )


async def test_f4_1_create_child_signs_policy_v1_with_the_parents_name(
    create: CreateChild, seed: Seed, db: Database, private_key: Ed25519PrivateKey, clock: FixedClock
) -> None:
    family = await seed()
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 13, IP)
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
    created = await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 9, IP)
    (row,) = await _rows(db, AuditLog)
    assert (row.action, row.target, row.actor_id, row.ip) == (
        "child.created",
        f"child:{created.child_id}",
        family.parent_id,
        IP,
    )
    assert row.new_value == {"age_preset": "6-11", "policy_version": 1}
    assert "Bình" not in repr(row.new_value) and str(YEAR - 9) not in repr(row.new_value)


@pytest.mark.parametrize("age", [2, 18, 40, -1])
async def test_f4_1_birth_year_outside_3_to_17_is_refused(
    create: CreateChild, seed: Seed, db: Database, age: int
) -> None:
    family = await seed()
    with pytest.raises(BirthYearOutOfRange):
        await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - age, IP)
    assert await _count(db, Child) == 1  # only the seeded child


async def test_f4_1_child_limit_409(create: CreateChild, seed: Seed, db: Database) -> None:
    family = await seed()  # one child already
    actor = Actor.parent(family.parent_id, display="Mẹ")
    for n in range(MAX_CHILDREN - 1):
        await create(actor, f"Con {n}", YEAR - 9, IP)
    with pytest.raises(ChildLimitReached):
        await create(actor, "Một nữa", YEAR - 9, IP)
    assert await _count(db, Child) == MAX_CHILDREN
    assert await _count(db, AuditLog) == MAX_CHILDREN - 1


async def test_f4_1_limit_counts_only_the_actors_children(create: CreateChild, seed: Seed) -> None:
    for _ in range(MAX_CHILDREN):
        await seed()  # ten other families
    family = await seed()
    assert (await create(Actor.parent(family.parent_id, display="Mẹ"), "Bình", YEAR - 9, IP)).age_preset == "6-11"


@pytest.mark.parametrize("actor", [Actor.system(), Actor.child_view(uuid.uuid4())])
async def test_f4_1_only_a_parent_creates_children(create: CreateChild, db: Database, actor: Actor) -> None:
    with pytest.raises(NotFound):
        await create(actor, "Bình", YEAR - 9, IP)
    assert await _count(db, Child) == 0


async def test_f4_1_parent_without_display_name_writes_nothing(create: CreateChild, seed: Seed, db: Database) -> None:
    """NT4: a policy always names who set it; a nameless actor is a bug, and nothing half-written remains."""
    family = await seed()
    with pytest.raises(ValueError, match="display name"):
        await create(Actor.parent(family.parent_id), "Bình", YEAR - 9, IP)
    assert (await _count(db, Child), await _count(db, Policy), await _count(db, AuditLog)) == (1, 0, 0)
