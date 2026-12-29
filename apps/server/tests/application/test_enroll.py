"""Pairing use cases: a parent issues a one-time code; the agent trades it for a device (F4.5).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.protocol.messages import CROCKFORD_ALPHABET, EnrollRequest, EnrollResponse, normalize_enroll_code
from ogk_server.application.children import ChildConsentRequired
from ogk_server.application.enroll import (
    CONSENT_VERSION,
    ConsentOutdated,
    EnrollCodeExpired,
    EnrollCodeNotFound,
    EnrollCodeUsed,
    EnrollDevice,
    IssueEnrollCode,
    enroll_code_hash,
)
from ogk_server.application.ports import Actor, EnrollCodeRecord, NotFound
from ogk_server.application.tokens import InvalidRefresh, RefreshDeviceTokens
from ogk_server.auth.device_tokens import DeviceTokenService
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device, DeviceProfile, DeviceRemoval, EnrollCode, RefreshToken
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import func, select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddSibling, Family, Seed

DISPLAY = re.compile(rf"^[{CROCKFORD_ALPHABET}]{{4}}-[{CROCKFORD_ALPHABET}]{{4}}$")


Issue = Callable[[Actor, uuid.UUID], Awaitable[str]]


@pytest.fixture
def issue(db: Database, clock: FixedClock) -> Issue:
    """``await issue(actor, child_id)`` → the code, with the current consent version."""
    use_case = IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)

    async def _issue(actor: Actor, child_id: uuid.UUID) -> str:
        return (await use_case(actor, child_id, CONSENT_VERSION, IP, child_consent=True)).code

    return _issue


async def _codes(db: Database) -> list[EnrollCode]:
    async with db.sessions() as session:
        return list((await session.scalars(select(EnrollCode))).all())


# --- IssueEnrollCode -------------------------------------------------------------------------


async def test_f4_5_issue_code_format_and_hash_only(db: Database, clock: FixedClock, issue: Issue, seed: Seed) -> None:
    """8 Crockford characters shown as XXXX-XXXX; only SHA256(canonical code) is stored, 10 minutes."""
    family = await seed()
    code = await issue(Actor.parent(family.parent_id), family.child_id)
    assert DISPLAY.match(code)
    (row,) = await _codes(db)
    assert row.code_hash == hashlib.sha256(normalize_enroll_code(code).encode()).hexdigest()
    assert code.replace("-", "") not in row.code_hash
    assert (row.child_id, row.created_at, row.used_at) == (family.child_id, clock.wall(), None)
    assert row.expires_at == clock.wall() + timedelta(minutes=10)


async def test_f4_5_issued_codes_are_random(issue: Issue, seed: Seed) -> None:
    family = await seed()
    codes = {await issue(Actor.parent(family.parent_id), family.child_id) for _ in range(20)}
    assert len(codes) == 20


async def test_f4_5_parent_cannot_issue_a_code_for_another_family(db: Database, issue: Issue, seed: Seed) -> None:
    """404, not 403 (04 §5.5): attaching a PC to someone else's child must be impossible."""
    family, other = await seed(), await seed()
    with pytest.raises(NotFound):
        await issue(Actor.parent(other.parent_id), family.child_id)
    assert await _codes(db) == []


async def test_f4_5_only_a_parent_can_consent_to_pairing(db: Database, issue: Issue, seed: Seed) -> None:
    """A code is the parent's consent (Law 91/2025/QH15): the child's own view may not create one."""
    family = await seed()
    for actor in (Actor.child_view(family.child_id), Actor.system()):
        with pytest.raises(NotFound):
            await issue(actor, family.child_id)
    assert await _codes(db) == []


async def test_f4_5_enroll_code_issued_is_audited_with_actor_and_consent(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    """Repudiation (spec T-050 §5): who issued the code, from where, and which notice they accepted."""
    family = await seed()
    use_case = IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)
    issued = await use_case(Actor.parent(family.parent_id), family.child_id, CONSENT_VERSION, IP, child_consent=True)
    assert issued.expires_at == clock.wall() + timedelta(minutes=10)
    assert issued.code not in repr(issued)
    (row,) = await _audit(db)
    assert (row.action, row.actor_role, row.actor_id, row.ip, row.target) == (
        "device.enroll_code_issued",
        "parent",
        family.parent_id,
        IP,
        f"child:{family.child_id}",
    )
    assert row.new_value == {
        "expires_at": issued.expires_at.isoformat(),
        "consent_version": CONSENT_VERSION,
        "child_consent_confirmed": True,
    }
    code = issued.code.replace("-", "")
    assert all(code not in str(value) for value in (row.new_value, row.old_value, row.target))


@pytest.mark.parametrize("version", ["2026-01-01", "", "x" * 40])
async def test_f4_5_outdated_consent_gives_no_code(db: Database, clock: FixedClock, seed: Seed, version: str) -> None:
    family = await seed()
    use_case = IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)
    with pytest.raises(ConsentOutdated):
        await use_case(Actor.parent(family.parent_id), family.child_id, version, IP, child_consent=True)
    assert await _codes(db) == [] and await _audit(db) == []


async def test_f4_5_no_code_without_the_childs_consent(db: Database, clock: FixedClock, seed: Seed) -> None:
    """T-123: refused for a child of any age, but another family's child stays "not found"."""
    family, other = await seed(), await seed()
    use_case = IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)
    with pytest.raises(ChildConsentRequired):
        await use_case(Actor.parent(family.parent_id), family.child_id, CONSENT_VERSION, IP, child_consent=False)
    with pytest.raises(NotFound):
        await use_case(Actor.parent(other.parent_id), family.child_id, CONSENT_VERSION, IP, child_consent=False)
    with pytest.raises(ConsentOutdated):
        await use_case(Actor.parent(family.parent_id), family.child_id, "old", IP, child_consent=False)
    assert await _codes(db) == [] and await _audit(db) == []


async def test_f4_5_code_for_another_family_writes_no_audit(db: Database, issue: Issue, seed: Seed) -> None:
    family, other = await seed(), await seed()
    with pytest.raises(NotFound):
        await issue(Actor.parent(other.parent_id), family.child_id)
    assert await _audit(db) == []


# --- EnrollDevice ----------------------------------------------------------------------------

SERVER_PUBKEY = base64.b64encode(os.urandom(32)).decode()
SERVER_KID = "srv-2026-11"
IP = "203.0.113.7"


@pytest.fixture
def tokens(clock: FixedClock) -> DeviceTokenService:
    return DeviceTokenService(SigningKey("tok-2026-11", Ed25519PrivateKey.generate()), clock)


def _enroll(db: Database, clock: FixedClock, tokens: DeviceTokenService) -> EnrollDevice:
    """A fresh use case (and unit of work) per call, as each HTTP request gets."""
    return EnrollDevice(SqlUnitOfWork(db.sessions, clock), tokens, clock, server_pubkey=SERVER_PUBKEY, kid=SERVER_KID)


def _request(code: str, fingerprint: str = "f" * 64) -> EnrollRequest:
    return EnrollRequest(
        code=code, fingerprint_hash=fingerprint, agent_pubkey=base64.b64encode(os.urandom(32)).decode()
    )


async def _devices(db: Database, parent_id: uuid.UUID) -> list[Device]:
    """Every device the parent owns (T-094: a device belongs to the family, not to one child)."""
    async with db.sessions() as session:
        return list((await session.scalars(select(Device).where(Device.parent_id == parent_id))).all())


async def _bindings(db: Database) -> set[tuple[uuid.UUID, uuid.UUID]]:
    async with db.sessions() as session:
        return {(r.device_id, r.child_id) for r in (await session.execute(select(DeviceProfile))).scalars()}


async def _audit(db: Database) -> list[AuditLog]:
    async with db.sessions() as session:
        return list((await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all())


@pytest.fixture
async def family(seed: Seed) -> Family:
    return await seed()


@pytest.fixture
async def code(issue: Issue, family: Family) -> str:
    return await issue(Actor.parent(family.parent_id), family.child_id)


async def test_f4_5_enroll_happy_path(
    db: Database, clock: FixedClock, tokens: DeviceTokenService, family: Family, code: str
) -> None:
    clock.advance(timedelta(minutes=9, seconds=59))
    response = await _enroll(db, clock, tokens)(_request(code), IP)
    assert isinstance(response, EnrollResponse)
    assert response.child_id == family.child_id
    assert (response.server_pubkey, response.kid, response.server_time) == (SERVER_PUBKEY, SERVER_KID, clock.wall())
    assert tokens.verify_access(response.access_token) == response.device_id
    assert (response.access_expires_in, response.refresh_expires_in) == (900, 30 * 24 * 3600)
    new = {d.id: d for d in await _devices(db, family.parent_id)}[response.device_id]
    assert (new.status, new.fingerprint_hash) == ("active", "f" * 64)
    assert (response.device_id, family.child_id) in await _bindings(db)  # test_f4_5_enroll_writes_first_binding
    (row,) = await _codes(db)
    assert row.used_at == clock.wall()


async def test_f4_5_enrolled_device_can_refresh_its_tokens(
    db: Database, clock: FixedClock, tokens: DeviceTokenService, code: str
) -> None:
    """The pair from /enroll starts a new token family that /token/refresh accepts."""
    response = await _enroll(db, clock, tokens)(_request(code), IP)
    refresh = RefreshDeviceTokens(
        SqlUnitOfWork(db.sessions, clock), tokens, clock, reader=SqlUnitOfWork(db.read_sessions, clock, read_only=True)
    )
    assert tokens.verify_access((await refresh(response.refresh_token, IP)).access_token) == response.device_id


async def test_enroll_code_expiry_and_single_use(
    db: Database, clock: FixedClock, tokens: DeviceTokenService, issue: Issue, family: Family, code: str
) -> None:
    """Name from docs/06. Expired at exactly 10 minutes (410); a second use is always 409."""
    clock.advance(timedelta(minutes=10))
    with pytest.raises(EnrollCodeExpired):
        await _enroll(db, clock, tokens)(_request(code), IP)
    fresh = await issue(Actor.parent(family.parent_id), family.child_id)
    await _enroll(db, clock, tokens)(_request(fresh), IP)
    with pytest.raises(EnrollCodeUsed):
        await _enroll(db, clock, tokens)(_request(fresh, fingerprint="e" * 64), IP)  # anyone, any PC
    clock.advance(timedelta(minutes=10))
    with pytest.raises(EnrollCodeUsed):  # used and expired: still 409
        await _enroll(db, clock, tokens)(_request(fresh), IP)
    assert len(await _devices(db, family.parent_id)) == 2  # the seeded one + the single success


async def test_f4_5_unknown_code(db: Database, clock: FixedClock, tokens: DeviceTokenService) -> None:
    with pytest.raises(EnrollCodeNotFound):
        await _enroll(db, clock, tokens)(_request("K7QM-2XPA"), IP)


async def test_f4_5_failed_enroll_writes_nothing(
    db: Database, clock: FixedClock, tokens: DeviceTokenService, family: Family, code: str
) -> None:
    """An expired attempt leaves no device, token or audit row, and does not consume the code."""
    clock.advance(timedelta(minutes=10))
    with pytest.raises(EnrollCodeExpired):
        await _enroll(db, clock, tokens)(_request(code), IP)
    assert len(await _devices(db, family.parent_id)) == 1
    assert [e.action for e in await _audit(db)] == ["device.enroll_code_issued"]  # issuing only, no consent
    async with db.sessions() as session:
        assert (await session.scalars(select(RefreshToken))).all() == []
    (row,) = await _codes(db)
    assert row.used_at is None


@pytest.mark.parametrize("typed", ["10qm-2xpa", "10QM2XPA", " lOqm-2XPA ", "IOQM-2xpa"])
async def test_f4_5_code_matches_however_it_is_typed(
    db: Database, clock: FixedClock, tokens: DeviceTokenService, family: Family, typed: str
) -> None:
    """Lower case, no hyphen, spaces, and Crockford look-alikes (O→0, I/L→1) all find `10QM-2XPA`."""
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        now = clock.wall()
        await uow.enroll_codes.add(enroll_code_hash("10QM2XPA"), family.child_id, now, now + timedelta(minutes=10))
        await uow.commit()
    response = await _enroll(db, clock, tokens)(_request(typed), IP)
    assert response.child_id == family.child_id


async def test_f4_5_concurrent_enroll_only_one_wins(
    db: Database, clock: FixedClock, tokens: DeviceTokenService, family: Family, code: str
) -> None:
    """Two PCs race with one code: exactly one device is created, the other request gets 409."""

    async def attempt(fingerprint: str) -> EnrollResponse | EnrollCodeUsed:
        try:
            return await _enroll(db, clock, tokens)(_request(code, fingerprint), IP)
        except EnrollCodeUsed as error:
            return error

    results = await asyncio.gather(attempt("a" * 64), attempt("b" * 64))
    assert sorted(type(r).__name__ for r in results) == ["EnrollCodeUsed", "EnrollResponse"]
    assert len(await _devices(db, family.parent_id)) == 2  # seeded + one
    assert [e.action for e in await _audit(db)] == ["device.enroll_code_issued", "consent_recorded"]


async def test_f4_5_reenroll_same_fingerprint_revokes_old_device(
    db: Database, clock: FixedClock, tokens: DeviceTokenService, issue: Issue, family: Family, code: str
) -> None:
    """Reinstall on the same PC: the old device and its tokens stop working, a new device takes over."""
    old = await _enroll(db, clock, tokens)(_request(code), IP)
    second = await issue(Actor.parent(family.parent_id), family.child_id)
    new = await _enroll(db, clock, tokens)(_request(second), IP)
    status = {d.id: d.status for d in await _devices(db, family.parent_id)}
    assert (status[old.device_id], status[new.device_id]) == ("revoked", "active")
    with pytest.raises(InvalidRefresh):
        await RefreshDeviceTokens(
            SqlUnitOfWork(db.sessions, clock),
            tokens,
            clock,
            reader=SqlUnitOfWork(db.read_sessions, clock, read_only=True),
        )(old.refresh_token, IP)
    assert (await _audit(db))[-1].new_value == {
        "device_id": str(new.device_id),
        "replaces_device_id": str(old.device_id),
    }


async def test_f4_5_consent_recorded_in_audit_chain(
    db: Database, clock: FixedClock, tokens: DeviceTokenService, family: Family, code: str
) -> None:
    """Decree 356/2025 Art. 6(2): whose consent, from which IP, when, for which child — linked into the chain."""
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        await uow.audit.append(Actor.system(), None, "earlier_event", "test")
        await uow.commit()
    response = await _enroll(db, clock, tokens)(_request(code), IP)
    issued, earlier, consent = await _audit(db)
    assert issued.action == "device.enroll_code_issued"
    assert consent.prev_hash == earlier.hash
    assert (consent.action, consent.actor_role, consent.actor_id) == ("consent_recorded", "parent", family.parent_id)
    assert (consent.ip, consent.target, consent.ts) == (IP, f"child:{family.child_id}", clock.wall())
    assert consent.new_value == {"device_id": str(response.device_id), "replaces_device_id": None}


def test_f4_5_enroll_errors_carry_stable_codes() -> None:
    """The route maps these to 404 / 409 / 410 with the same `code` in problem+json (step 9)."""
    assert [str(e()) for e in (EnrollCodeNotFound, EnrollCodeUsed, EnrollCodeExpired)] == [
        "enroll_code_not_found",
        "enroll_code_used",
        "enroll_code_expired",
    ]


def _uow_that_loses_the_race() -> MagicMock:
    """A unit of work whose read saw the row unused, but whose conditional UPDATE then lost (rowcount 0).

    With SQLite + BEGIN IMMEDIATE this cannot be produced with a real database (the second request
    waits before it reads), so the defence-in-depth branch is tested through the port instead.
    """
    uow = MagicMock()
    uow.__aenter__ = AsyncMock(return_value=uow)
    uow.__aexit__ = AsyncMock(return_value=None)
    uow.commit = AsyncMock()
    return uow


async def test_f4_5_enroll_losing_the_claim_race_is_409(clock: FixedClock, tokens: DeviceTokenService) -> None:
    uow = _uow_that_loses_the_race()
    unused = EnrollCodeRecord("c" * 64, uuid.uuid4(), uuid.uuid4(), clock.wall() + timedelta(minutes=5), None)
    uow.enroll_codes.get = AsyncMock(return_value=unused)
    uow.enroll_codes.mark_used = AsyncMock(return_value=False)
    uow.devices.add = AsyncMock()
    enroll = EnrollDevice(uow, tokens, clock, server_pubkey=SERVER_PUBKEY, kid=SERVER_KID)
    with pytest.raises(EnrollCodeUsed):
        await enroll(_request("K7QM-2XPA"), IP)
    uow.devices.add.assert_not_awaited()
    uow.commit.assert_not_awaited()


async def test_f4_5_reinstall_drops_sibling_bindings(
    db: Database,
    clock: FixedClock,
    tokens: DeviceTokenService,
    issue: Issue,
    family: Family,
    code: str,
    add_sibling: AddSibling,
) -> None:
    """T-084 D10.1: the reinstalled PC gets only the code's child; the sibling is re-added with a code."""
    old = await _enroll(db, clock, tokens)(_request(code), IP)
    sibling = await add_sibling(family, old.device_id)
    async with db.sessions() as session, session.begin():
        session.add(DeviceRemoval(device_id=old.device_id, child_id=uuid.uuid4(), created_at=clock.wall()))
    new = await _enroll(db, clock, tokens)(_request(await issue(Actor.parent(family.parent_id), sibling)), IP)
    bound = {pair for pair in await _bindings(db) if family.device_id not in pair}
    assert bound == {(new.device_id, sibling)}  # nothing left on the old device, the new one has the code's child
    async with db.sessions() as session:
        assert await session.scalar(select(func.count()).select_from(DeviceRemoval)) == 0
