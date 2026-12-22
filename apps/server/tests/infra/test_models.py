"""Behaviour of the SQLAlchemy models on SQLite (time zones, idempotency keys, cascades).

Owner: SV-Server · Task: T-006
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone

import pytest
from ogk_core.protocol.canonical import jcs
from ogk_server.infra.models import (
    Base,
    Child,
    ChildRequest,
    Command,
    DailyRollup,
    Device,
    EnrollCode,
    Parent,
    Policy,
    RefreshToken,
    UsageEvent,
    enable_sqlite_foreign_keys,
)
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session

ICT = timezone(timedelta(hours=7))  # Asia/Ho_Chi_Minh


@pytest.fixture
def engine() -> Iterator[Engine]:
    eng = create_engine("sqlite://")
    enable_sqlite_foreign_keys(eng)
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


def _parent() -> Parent:
    return Parent(email_enc="enc", email_hash="a" * 64, pw_hash="argon2id$x", account_name_enc="enc")


def _device(s: Session) -> Device:
    parent = _parent()
    s.add(parent)
    s.flush()
    child = Child(parent_id=parent.id, display_name_enc="enc", birth_year_enc="enc")
    s.add(child)
    s.flush()
    dev = Device(child_id=child.id, fingerprint_hash="f" * 64, agent_pubkey=b"k" * 32)
    s.add(dev)
    s.flush()
    return dev


def _request(dev: Device, eid: uuid.UUID | None = None) -> ChildRequest:
    return ChildRequest(
        eid=eid or uuid.uuid4(),
        child_id=dev.child_id,
        device_id=dev.id,
        kind="more_time",
        minutes=15,
        reason="homework",
    )


def _report(dev: Device) -> ChildRequest:
    return ChildRequest(eid=uuid.uuid4(), child_id=dev.child_id, device_id=dev.id, kind="wrong_block", subject="a.test")


# --- UTCDateTime ----------------------------------------------------------------------------


def test_datetime_round_trip_keeps_the_instant_and_returns_utc(engine: Engine) -> None:
    written = datetime(2026, 11, 23, 10, 0, tzinfo=ICT)  # = 03:00 UTC
    with Session(engine) as s:
        p = _parent()
        p.locked_until = written
        s.add(p)
        s.commit()
        pid = p.id
    with Session(engine) as s:
        got = s.scalars(select(Parent.locked_until).where(Parent.id == pid)).one()
    assert got == written
    assert got is not None and got.tzinfo == UTC
    assert got.hour == 3


def test_read_back_datetime_is_comparable_with_aware_now(engine: Engine) -> None:
    with Session(engine) as s:
        p = _parent()
        p.locked_until = datetime(2000, 1, 1, tzinfo=UTC)
        s.add(p)
        s.commit()
        s.expire_all()
        assert p.locked_until is not None and p.locked_until < datetime.now(UTC)


def test_naive_datetime_is_rejected(engine: Engine) -> None:
    with Session(engine) as s:
        p = _parent()
        p.locked_until = datetime(2026, 11, 23, 10, 0)
        s.add(p)
        with pytest.raises(StatementError, match="naive"):
            s.commit()


# --- ChildRequest ---------------------------------------------------------------------------


@pytest.mark.filterwarnings("ignore:Column 'child_request.eid' is marked as a member of the primary key")
def test_child_request_eid_is_supplied_by_the_agent(engine: Engine) -> None:
    with Session(engine) as s:
        req = _request(_device(s))
        req.eid = None  # type: ignore[assignment]
        s.add(req)
        with pytest.raises(IntegrityError):
            s.commit()


def test_resending_the_same_child_request_eid_is_rejected(engine: Engine) -> None:
    eid = uuid.uuid4()
    with Session(engine) as s:
        dev = _device(s)
        s.add(_request(dev, eid))
        s.commit()
        s.add(_request(dev, eid))
        with pytest.raises(IntegrityError):
            s.commit()


def test_child_request_requires_a_device(engine: Engine) -> None:
    with Session(engine) as s:
        req = _request(_device(s))
        req.device_id = uuid.uuid4()  # device that does not exist
        s.add(req)
        with pytest.raises(IntegrityError):
            s.commit()


def test_deleting_a_device_deletes_its_child_requests(engine: Engine) -> None:
    with Session(engine) as s:
        dev = _device(s)
        s.add(_request(dev))
        s.commit()
        s.delete(dev)
        s.commit()
        assert s.scalars(select(ChildRequest)).all() == []


# --- F4.1: 1 parent : n children : m devices -----------------------------------------------


def _fill_child(s: Session, parent: Parent, tag: str) -> Child:
    """One child with 2 devices, and one row in every table that hangs off a child or device."""
    now = datetime.now(UTC)
    child = Child(parent_id=parent.id, display_name_enc=f"enc-{tag}", birth_year_enc="enc")
    s.add(child)
    s.flush()
    policy = Policy(
        child_id=child.id, version=1, body={}, signature=b"s" * 64, kid="srv-test",
        issued_at=now, expires_at=now + timedelta(days=7), created_by=parent.id,
    )  # fmt: skip
    s.add_all([
        policy,
        EnrollCode(code_hash=(tag + "c" * 64)[:64], child_id=child.id, expires_at=now + timedelta(minutes=10)),
        DailyRollup(child_id=child.id, day=now.date(), type="app_start", subject="notepad.exe", total_sec=60, count=1),
    ])  # fmt: skip
    s.flush()
    for n in range(2):
        dev = Device(child_id=child.id, fingerprint_hash=(f"{tag}{n}" + "f" * 64)[:64], agent_pubkey=b"k" * 32)
        s.add(dev)
        s.flush()
        s.add_all([
            UsageEvent(eid=uuid.uuid4(), ts=now, device_id=dev.id, child_id=child.id, type="app_start",
                       subject="notepad.exe", policy_id=policy.id),
            Command(device_id=dev.id, child_id=child.id, kind="lock", not_after=now + timedelta(minutes=5)),
            RefreshToken(token_hash=(f"{tag}{n}" + "t" * 64)[:64], device_id=dev.id, family_id=uuid.uuid4(),
                         expires_at=now + timedelta(days=30)),
            _request(dev) if n == 0 else _report(dev),  # one pending `more_time` per child (T-048 D4)
        ])  # fmt: skip
    s.flush()
    return child


def _rows_of(s: Session, child_id: uuid.UUID) -> dict[str, int]:
    """Number of rows per table that belong to one child (directly or through its devices)."""
    device_ids = select(Device.id).where(Device.child_id == child_id)
    counts = {
        "device": s.scalar(select(func.count()).where(Device.child_id == child_id)),
        "policy": s.scalar(select(func.count()).where(Policy.child_id == child_id)),
        "enroll_code": s.scalar(select(func.count()).where(EnrollCode.child_id == child_id)),
        "daily_rollup": s.scalar(select(func.count()).where(DailyRollup.child_id == child_id)),
        "usage_event": s.scalar(select(func.count()).where(UsageEvent.device_id.in_(device_ids))),
        "command": s.scalar(select(func.count()).where(Command.device_id.in_(device_ids))),
        "refresh_token": s.scalar(select(func.count()).where(RefreshToken.device_id.in_(device_ids))),
        "child_request": s.scalar(select(func.count()).where(ChildRequest.device_id.in_(device_ids))),
    }
    return {table: n or 0 for table, n in counts.items()}


FULL_CHILD = {
    "device": 2, "policy": 1, "enroll_code": 1, "daily_rollup": 1,
    "usage_event": 2, "command": 2, "refresh_token": 2, "child_request": 2,
}  # fmt: skip


def test_f4_1_two_children_two_devices_each(engine: Engine) -> None:
    with Session(engine) as s:
        parent = _parent()
        s.add(parent)
        s.flush()
        a, b = _fill_child(s, parent, "a"), _fill_child(s, parent, "b")
        s.commit()

        assert s.scalar(select(func.count()).where(Child.parent_id == parent.id)) == 2
        assert _rows_of(s, a.id) == FULL_CHILD
        assert _rows_of(s, b.id) == FULL_CHILD

        a_id = a.id
        s.delete(a)
        s.commit()

        assert s.get(Child, a_id) is None
        assert set(_rows_of(s, a_id).values()) == {0}  # nothing of child A is left (F3.4)
        assert _rows_of(s, b.id) == FULL_CHILD  # child B is untouched


# --- Command issuer (NT4: who set the rule / sent the command) -------------------------------


def test_nt4_command_records_its_issuer_and_survives_issuer_deletion(engine: Engine) -> None:
    """An admin outside the family sends 'lock'; deleting that admin keeps the command (issuer = NULL)."""
    with Session(engine) as s:
        dev = _device(s)
        admin = Parent(email_enc="enc", email_hash="b" * 64, pw_hash="argon2id$x", account_name_enc="enc", role="admin")
        s.add(admin)
        s.flush()
        cmd = Command(
            device_id=dev.id, child_id=dev.child_id, kind="lock", created_by=admin.id,
            not_after=datetime(2026, 1, 1, tzinfo=UTC),
        )  # fmt: skip
        s.add(cmd)
        s.commit()
        assert cmd.created_by == admin.id

        s.delete(admin)
        s.commit()
        s.refresh(cmd)
        assert cmd.created_by is None


# --- Signed policy body survives storage byte-for-byte ----------------------------------------


def test_f4_3_policy_body_round_trip_keeps_the_signed_jcs_bytes(engine: Engine) -> None:
    """The signature covers JCS(body); reading the JSON column back must give the same bytes."""
    body = {
        "version": 42, "tz": "Asia/Ho_Chi_Minh", "quota_min": {"weekday": 90, "weekend": 150},
        "apps": [{"name": "notepad.exe", "verdict": "allow", "sha256": "ab" * 32}],
        "category_verdicts": {"social": "block", "uncategorized": "allow"},
        "set_by": {"display": "Mẹ", "at": "2026-10-12T20:31:00Z"}, "budgets": [], "safesearch": "strict",
        "flags": {"degraded": False}, "note": None,
    }  # fmt: skip
    now = datetime.now(UTC)
    with Session(engine) as s:
        dev = _device(s)
        pol = Policy(
            child_id=dev.child_id, version=1, body=body, signature=b"s" * 64, kid="srv-test",
            issued_at=now, expires_at=now + timedelta(days=7), created_by=uuid.uuid4(),
        )  # fmt: skip
        s.add(pol)
        s.commit()
        pid = pol.id
    with Session(engine) as s:
        stored = s.scalars(select(Policy.body).where(Policy.id == pid)).one()
    assert jcs(stored) == jcs(body)
