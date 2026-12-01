"""Pairing use cases: a parent issues a one-time code; the agent trades it for a device (F4.5).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_core.protocol.messages import CROCKFORD_ALPHABET, normalize_enroll_code
from ogk_server.application.enroll import IssueEnrollCode
from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import EnrollCode
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Seed

DISPLAY = re.compile(rf"^[{CROCKFORD_ALPHABET}]{{4}}-[{CROCKFORD_ALPHABET}]{{4}}$")


@pytest.fixture
def issue(db: Database, clock: FixedClock) -> IssueEnrollCode:
    return IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)


async def _codes(db: Database) -> list[EnrollCode]:
    async with db.sessions() as session:
        return list((await session.scalars(select(EnrollCode))).all())


# --- IssueEnrollCode -------------------------------------------------------------------------


async def test_f4_5_issue_code_format_and_hash_only(
    db: Database, clock: FixedClock, issue: IssueEnrollCode, seed: Seed
) -> None:
    """8 Crockford characters shown as XXXX-XXXX; only SHA256(canonical code) is stored, 10 minutes."""
    family = await seed()
    code = await issue(Actor.parent(family.parent_id), family.child_id)
    assert DISPLAY.match(code)
    (row,) = await _codes(db)
    assert row.code_hash == hashlib.sha256(normalize_enroll_code(code).encode()).hexdigest()
    assert code.replace("-", "") not in row.code_hash
    assert (row.child_id, row.created_at, row.used_at) == (family.child_id, clock.wall(), None)
    assert row.expires_at == clock.wall() + timedelta(minutes=10)


async def test_f4_5_issued_codes_are_random(issue: IssueEnrollCode, seed: Seed) -> None:
    family = await seed()
    codes = {await issue(Actor.parent(family.parent_id), family.child_id) for _ in range(20)}
    assert len(codes) == 20


async def test_f4_5_parent_cannot_issue_a_code_for_another_family(
    db: Database, issue: IssueEnrollCode, seed: Seed
) -> None:
    """404, not 403 (04 §5.5): attaching a PC to someone else's child must be impossible."""
    family, other = await seed(), await seed()
    with pytest.raises(NotFound):
        await issue(Actor.parent(other.parent_id), family.child_id)
    assert await _codes(db) == []


async def test_f4_5_only_a_parent_or_admin_can_consent_to_pairing(
    db: Database, issue: IssueEnrollCode, seed: Seed
) -> None:
    """A code is the parent's consent (Decree 13/2023): the child's own view may not create one."""
    family = await seed()
    for actor in (Actor.child_view(family.child_id), Actor.system()):
        with pytest.raises(NotFound):
            await issue(actor, family.child_id)
    assert await _codes(db) == []


async def test_f4_5_admin_can_issue_a_code(db: Database, issue: IssueEnrollCode, seed: Seed) -> None:
    """Used by the dev CLI (tools/dev_enroll_code.py) for the week-2 demo."""
    family = await seed()
    assert DISPLAY.match(await issue(Actor.admin(uuid.uuid4()), family.child_id))
    assert len(await _codes(db)) == 1
