"""Behaviour of the SQLAlchemy models on SQLite (time zones, idempotency keys, cascades).

Owner: SV-Server · Task: T-006
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone

import pytest
from ogk_server.infra.models import Base, Child, ChildRequest, Device, Parent, enable_sqlite_foreign_keys
from sqlalchemy import Engine, create_engine, select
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
    return Parent(email_enc="enc", email_hash="a" * 64, pw_hash="argon2id$x")


def _device(s: Session) -> Device:
    parent = _parent()
    s.add(parent)
    s.flush()
    child = Child(parent_id=parent.id, display_name_enc="enc", birth_year=2016)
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
