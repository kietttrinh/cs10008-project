"""SQL adapters of T-085: signup and reset links, new parent rows, unused pairing codes.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import secrets
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, EmailTaken, NewParent
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import EnrollCode, PasswordReset, SignupRequest
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Seed

SIGNUP_TTL = timedelta(minutes=15)
RESET_TTL = timedelta(minutes=5)


def _h() -> str:
    return secrets.token_hex(32)


@pytest.fixture
def uow(db: Database, clock: FixedClock) -> SqlUnitOfWork:
    return SqlUnitOfWork(db.sessions, clock)


async def _add_signup(uow: SqlUnitOfWork, clock: FixedClock, email_hash: str, token_hash: str | None = None) -> str:
    token_hash = token_hash or _h()
    now = clock.wall()
    async with uow as u:
        await u.signup_requests.add(uuid.uuid4(), email_hash, "enc", "vi", token_hash, now, now + SIGNUP_TTL)
        await u.commit()
    return token_hash


async def _add_reset(uow: SqlUnitOfWork, clock: FixedClock, parent_id: uuid.UUID) -> str:
    token_hash, now = _h(), clock.wall()
    async with uow as u:
        await u.password_resets.add(parent_id, token_hash, now, now + RESET_TTL)
        await u.commit()
    return token_hash


# --- signup_request --------------------------------------------------------------------------


async def test_f5_signup_repo_live_link_and_counts(uow: SqlUnitOfWork, clock: FixedClock) -> None:
    email_hash = _h()
    await _add_signup(uow, clock, email_hash)
    async with uow as u:
        assert await u.signup_requests.has_live(email_hash, clock.wall()) is True
        assert await u.signup_requests.has_live(_h(), clock.wall()) is False
    clock.advance(SIGNUP_TTL)
    await _add_signup(uow, clock, email_hash)
    await _add_signup(uow, clock, _h())
    async with uow as u:
        since = clock.wall() - timedelta(hours=24)
        assert await u.signup_requests.count_for_email_since(email_hash, since) == 2
        assert await u.signup_requests.count_since(since) == 3
        assert await u.signup_requests.count_since(clock.wall()) == 2  # created at "now" counts


async def test_f5_signup_repo_expired_link_is_not_live(uow: SqlUnitOfWork, clock: FixedClock) -> None:
    email_hash = _h()
    token_hash = await _add_signup(uow, clock, email_hash)
    clock.advance(SIGNUP_TTL)
    async with uow as u:
        assert await u.signup_requests.has_live(email_hash, clock.wall()) is False
        assert await u.signup_requests.find_live(token_hash, clock.wall()) is None


async def test_f5_signup_repo_find_live_then_claim_once(db: Database, uow: SqlUnitOfWork, clock: FixedClock) -> None:
    email_hash = _h()
    token_hash = await _add_signup(uow, clock, email_hash)
    async with uow as u:
        link = await u.signup_requests.find_live(token_hash, clock.wall())
        assert link is not None and (link.email_hash, link.email_enc, link.locale) == (email_hash, "enc", "vi")
        assert await u.signup_requests.claim(token_hash, clock.wall()) is True
        assert await u.signup_requests.claim(token_hash, clock.wall()) is False
        await u.commit()
    async with db.sessions() as s:
        row = (await s.scalars(select(SignupRequest).where(SignupRequest.token_hash == token_hash))).one()
    assert row.used_at == clock.wall() and row.email_enc is None  # the email leaves with the claim
    async with uow as u:
        assert await u.signup_requests.find_live(token_hash, clock.wall()) is None
        assert await u.signup_requests.has_live(email_hash, clock.wall()) is False


async def test_f5_signup_repo_claim_refuses_an_expired_link(uow: SqlUnitOfWork, clock: FixedClock) -> None:
    token_hash = await _add_signup(uow, clock, _h())
    clock.advance(SIGNUP_TTL)
    async with uow as u:
        assert await u.signup_requests.claim(token_hash, clock.wall()) is False


async def test_f5_signup_repo_delete_spent_keeps_the_live_link(
    db: Database, uow: SqlUnitOfWork, clock: FixedClock
) -> None:
    email_hash = _h()
    used = await _add_signup(uow, clock, email_hash)
    async with uow as u:
        await u.signup_requests.claim(used, clock.wall())
        await u.commit()
    await _add_signup(uow, clock, email_hash)  # expires below
    clock.advance(SIGNUP_TTL)
    live = await _add_signup(uow, clock, email_hash)
    async with uow as u:
        assert await u.signup_requests.delete_spent_for_email(email_hash, clock.wall()) == 2
        await u.commit()
    async with db.sessions() as s:
        left = (await s.scalars(select(SignupRequest.token_hash))).all()
    assert left == [live]


# --- password_reset --------------------------------------------------------------------------


async def test_f5_reset_repo_live_link_counts_and_claim(seed: Seed, uow: SqlUnitOfWork, clock: FixedClock) -> None:
    family = await seed()
    token_hash = await _add_reset(uow, clock, family.parent_id)
    async with uow as u:
        assert await u.password_resets.has_live(family.parent_id, clock.wall()) is True
        link = await u.password_resets.find_live(token_hash, clock.wall())
        assert link is not None and link.parent_id == family.parent_id
        assert await u.password_resets.claim(token_hash, clock.wall()) is True
        assert await u.password_resets.claim(token_hash, clock.wall()) is False
        await u.commit()
    async with uow as u:
        assert await u.password_resets.has_live(family.parent_id, clock.wall()) is False
        since = clock.wall() - timedelta(hours=24)
        assert await u.password_resets.count_for_parent_since(family.parent_id, since) == 1
        assert await u.password_resets.count_since(since) == 1


async def test_f5_reset_repo_expiry_and_delete_spent(
    db: Database, seed: Seed, uow: SqlUnitOfWork, clock: FixedClock
) -> None:
    family = await seed()
    old = await _add_reset(uow, clock, family.parent_id)
    clock.advance(RESET_TTL)
    async with uow as u:
        assert await u.password_resets.find_live(old, clock.wall()) is None
        assert await u.password_resets.claim(old, clock.wall()) is False
    live = await _add_reset(uow, clock, family.parent_id)
    async with uow as u:
        assert await u.password_resets.delete_spent_for_parent(family.parent_id, clock.wall()) == 1
        await u.commit()
    async with db.sessions() as s:
        assert (await s.scalars(select(PasswordReset.token_hash))).all() == [live]


async def test_f5_mail_rows_older_than_a_day_are_deleted(
    db: Database, seed: Seed, uow: SqlUnitOfWork, clock: FixedClock
) -> None:
    family = await seed()
    await _add_signup(uow, clock, _h())
    await _add_reset(uow, clock, family.parent_id)
    clock.advance(timedelta(hours=24))
    keep_signup = await _add_signup(uow, clock, _h())
    keep_reset = await _add_reset(uow, clock, family.parent_id)
    cutoff = clock.wall() - timedelta(hours=24) + timedelta(seconds=1)
    async with uow as u:
        assert await u.signup_requests.delete_created_before(cutoff) == 1
        assert await u.password_resets.delete_created_before(cutoff) == 1
        await u.commit()
    async with db.sessions() as s:
        assert (await s.scalars(select(SignupRequest.token_hash))).all() == [keep_signup]
        assert (await s.scalars(select(PasswordReset.token_hash))).all() == [keep_reset]


# --- parents, pairing codes ------------------------------------------------------------------


async def test_f5_parent_repo_add_and_email_taken(seed: Seed, uow: SqlUnitOfWork) -> None:
    email_hash, pid = _h(), uuid.uuid4()
    new = NewParent(id=pid, email_enc="e", email_hash=email_hash, account_name_enc="n", pw_hash="h", locale="en")
    async with uow as u:
        await u.parents.add(new)
        await u.commit()
    async with uow as u:
        found = await u.parents.get_by_email_hash(email_hash)
        assert found is not None and (found.id, found.locale, found.role) == (pid, "en", "parent")
        assert await u.parents.get_email_enc(pid) == "e"
        assert await u.parents.get_email_enc(uuid.uuid4()) is None
    async with uow as u:
        with pytest.raises(EmailTaken):
            await u.parents.add(NewParent(uuid.uuid4(), "e2", email_hash, "n2", "h2", "vi"))


async def test_f5_enroll_codes_delete_unused_of_parent(
    db: Database, seed: Seed, uow: SqlUnitOfWork, clock: FixedClock
) -> None:
    mine, other = await seed(), await seed()
    now = clock.wall()
    async with uow as u:
        for child_id in (mine.child_id, mine.child_id, other.child_id):
            await u.enroll_codes.add(_h(), child_id, now, now + timedelta(minutes=10))
        used = _h()
        await u.enroll_codes.add(used, mine.child_id, now, now + timedelta(minutes=10))
        await u.enroll_codes.mark_used(used, now)
        await u.commit()
    async with uow as u:
        assert await u.enroll_codes.delete_unused_of_parent(mine.parent_id, Actor.system()) == 2
        await u.commit()
    async with db.sessions() as s:
        left = (await s.execute(select(EnrollCode.child_id, EnrollCode.used_at))).all()
        total = await s.scalar(select(func.count()).select_from(EnrollCode))
    assert total == 2
    assert {(c, u is not None) for c, u in left} == {(mine.child_id, True), (other.child_id, False)}
