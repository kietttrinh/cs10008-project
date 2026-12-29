"""``GET /children/{cid}/export`` over HTTP (F3.4, spec T-125 §2 B).

Owner: SV-Server · Task: T-125
"""

from __future__ import annotations

import asyncio
import json
import tracemalloc
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import httpx
import pytest
from ogk_server.api.v1 import export as export_route
from ogk_server.application.export_child import ExportChild
from ogk_server.application.ports import Actor, EncryptedColumn, NotFound
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Child, Command, DailyRollup, Device, UsageEvent
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import delete, func, insert, select, text, update
from starlette.requests import ClientDisconnect

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, MutableMapping

    from conftest import AddHistory, AddPolicy, AddSibling, Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI

    Call = Callable[..., Awaitable[httpx.Response]]

NAME = 'Bé "An" \\ </script> 😀'
KEYS = [
    "format", "exported_at", "child", "devices", "policy", "policy_versions", "requests", "commands",
    "daily_totals", "events", "audit", "complete",
]  # fmt: skip


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


def _path(child_id: uuid.UUID) -> str:
    return f"/api/v1/children/{child_id}/export"


async def _audit_count(db: Database) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(AuditLog)) or 0


def _export(app: FastAPI, db: Database, page: int = 1_000) -> ExportChild:
    clock = app.state.clock
    reader = SqlUnitOfWork(db.read_sessions, clock, read_only=True)
    return ExportChild(SqlUnitOfWork(db.sessions, clock), reader, app.state.field_cipher, clock, page)


async def test_f3_4_export_has_only_the_listed_fields(
    app: FastAPI, call: Call, db: Database, family: Family, login: ParentLogin, seed: Seed,
    add_sibling: AddSibling, add_history: AddHistory, add_policy: AddPolicy,
) -> None:  # fmt: skip
    now = app.state.clock.wall()
    sibling, other = await add_sibling(family), await seed()
    await add_policy(family.child_id, 1)
    await add_policy(family.child_id, 2, body={"version": 2, "tz": "Asia/Ho_Chi_Minh"})
    await add_history(family, at=now, events=2)
    await add_history(family, at=now, child_id=sibling)
    await add_history(other, at=now)
    async with db.sessions() as session, session.begin():
        name = app.state.field_cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, family.child_id, NAME)
        await session.execute(update(Child).where(Child.id == family.child_id).values(display_name_enc=name))
        await session.execute(update(Device).values(hostname_enc="HOST-SEALED", agent_version="0.3.1", last_seen=now))
        session.add(
            Command(
                device_id=family.device_id, child_id=family.child_id, kind="lock", args={}, created_by=family.parent_id,
                actor_display_enc="SENDER-SEALED", created_at=now - timedelta(minutes=9),
                not_after=now - timedelta(minutes=4),
            )
        )  # fmt: skip
        fingerprint = await session.scalar(select(Device.fingerprint_hash).where(Device.id == family.device_id))
        sibling_subject = await session.scalar(select(UsageEvent.subject).where(UsageEvent.child_id == sibling))
        other_subject = await session.scalar(select(UsageEvent.subject).where(UsageEvent.child_id == other.child_id))
    response = await call("GET", _path(family.child_id), headers=login.headers())
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-disposition"] == 'attachment; filename="ogk-export-2026-11-29.json"'
    data = response.json()
    assert list(data) == KEYS and data["complete"] is True
    assert (data["format"], data["exported_at"]) == ("ogk-child-export/1", "2026-11-29T09:15:02Z")
    assert data["child"] == {"name": NAME, "birth_year": 2016, "age_group": "6-11"}
    (device,) = data["devices"]
    assert set(device) == {"pc", "bound_since", "last_seen", "agent_version", "warnings"}
    assert data["policy"] == {"version": 2, "tz": "Asia/Ho_Chi_Minh"}
    assert [set(v) for v in data["policy_versions"]] == [{"version", "issued_at"}] * 2
    (asked,) = data["requests"]
    assert set(asked) == {"kind", "subject", "minutes", "reason", "created_at", "status", "decided_at", "decision"}
    (command,) = data["commands"]
    assert set(command) == {"kind", "created_at", "status", "result", "code"} and command["status"] == "expired"
    (total,) = data["daily_totals"]
    assert set(total) == {"day", "type", "subject", "seconds", "count"}
    assert [set(e) for e in data["events"]] == [{"ts", "type", "subject", "duration_sec", "policy_id", "pc"}] * 2
    assert {e["pc"] for e in data["events"]} == {1}
    (row,) = data["audit"]
    assert set(row) == {"ts", "by", "ip", "action", "about", "old", "new"}
    assert (row["action"], row["by"], row["about"]) == ("child.data_exported", "parent", "child")
    hidden = [sibling_subject, other_subject, fingerprint, "SEALED", str(sibling), str(family.device_id), "signature"]
    assert [value for value in hidden if str(value) in response.text] == []


async def test_f3_4_export_of_an_empty_child(call: Call, family: Family, login: ParentLogin) -> None:
    data = (await call("GET", _path(family.child_id), headers=login.headers())).json()
    assert (data["policy"], data["events"], data["daily_totals"], data["complete"]) == (None, [], [], True)


async def test_f3_4_export_of_other_family_is_404(
    app: FastAPI, call: Call, db: Database, family: Family, login: ParentLogin, seed: Seed
) -> None:
    other = await seed()
    for child_id in (other.child_id, uuid.uuid4()):
        response = await call("GET", _path(child_id), headers=login.headers())
        assert (response.status_code, response.json()["code"]) == (404, "not_found")
    assert (await call("GET", _path(family.child_id))).status_code == 401
    for actor in (Actor.child_view(family.child_id), Actor.system(), Actor.parent(other.parent_id)):
        with pytest.raises(NotFound):
            await _export(app, db)(actor, family.child_id, None)
        async with SqlUnitOfWork(db.read_sessions, app.state.clock, read_only=True) as r:
            for read in (r.exports.profile, r.exports.devices, r.exports.requests, r.exports.commands):
                with pytest.raises(NotFound):
                    await read(family.child_id, actor)
            for page in (r.exports.totals_page, r.exports.events_page):
                with pytest.raises(NotFound):
                    await page(family.child_id, None, 10, actor)
    assert await _audit_count(db) == 0
    assert (await call("GET", _path(family.child_id), headers=login.headers())).status_code == 200  # none was used up


async def test_f3_4_export_is_rate_limited(
    app: FastAPI, call: Call, db: Database, family: Family, login: ParentLogin
) -> None:
    app.state.running_exports.add(str(family.parent_id))  # another download is running
    busy = await call("GET", _path(family.child_id), headers=login.headers())
    assert (busy.status_code, busy.headers["retry-after"]) == (429, "60")
    app.state.running_exports.clear()
    for _ in range(5):
        assert (await call("GET", _path(family.child_id), headers=login.headers())).status_code == 200
    sixth = await call("GET", _path(family.child_id), headers=login.headers())
    assert (sixth.status_code, sixth.json()["code"]) == (429, "rate_limited")
    assert int(sixth.headers["retry-after"]) > 0
    assert await _audit_count(db) == 5
    assert app.state.running_exports == set()


async def test_f3_4_export_error_before_the_first_byte_is_a_500(
    app: FastAPI, call: Call, db: Database, family: Family, login: ParentLogin
) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(update(Child).values(birth_year_enc="not sealed"))
    response = await call("GET", _path(family.child_id), headers=login.headers())
    assert response.status_code == 500
    assert await _audit_count(db) == 0
    assert app.state.running_exports == set()


async def test_f3_4_export_pages_lose_and_repeat_nothing(app: FastAPI, db: Database, family: Family) -> None:
    """Many events share one second, so a page must go on by ``(ts, eid)``, not by time alone."""
    now = app.state.clock.wall()
    events = [
        {
            "eid": uuid.uuid4(), "ts": now - timedelta(minutes=i // 7), "device_id": family.device_id,
            "child_id": family.child_id, "type": "app_stop", "subject": "a.exe", "duration_sec": 1,
            "policy_id": uuid.uuid4(),
        }
        for i in range(35)
    ]  # fmt: skip
    totals = [
        {"child_id": family.child_id, "day": now.date() - timedelta(days=i // 4), "type": kind, "subject": f"{i}.exe"}
        for i in range(8)
        for kind in ("app_start", "app_stop")
    ]
    async with db.sessions() as session, session.begin():
        await session.execute(insert(UsageEvent), events)
        await session.execute(insert(DailyRollup), totals)
    pieces = await _export(app, db, page=3)(Actor.parent(family.parent_id), family.child_id, None)
    data = json.loads("".join([piece async for piece in pieces]))
    assert sorted(e["policy_id"] for e in data["events"]) == sorted(str(e["policy_id"]) for e in events)
    assert [e["ts"] for e in data["events"]] == sorted(e["ts"] for e in data["events"])
    keys = [(t["day"], t["type"], t["subject"]) for t in data["daily_totals"]]
    assert keys == sorted((t["day"].isoformat(), t["type"], t["subject"]) for t in totals)


async def test_f3_4_export_stops_without_complete_when_the_child_is_deleted(
    app: FastAPI, db: Database, family: Family, add_history: AddHistory
) -> None:
    await add_history(family, at=app.state.clock.wall(), events=9)
    seen = ""
    with pytest.raises(NotFound):
        async for piece in await _export(app, db, page=3)(Actor.parent(family.parent_id), family.child_id, None):
            seen += piece
            if '"events": [' in seen:
                async with db.sessions() as session, session.begin():
                    await session.execute(delete(Child))
    with pytest.raises(json.JSONDecodeError):
        json.loads(seen)


async def test_f3_4_export_of_200_000_events_keeps_memory_flat(app: FastAPI, db: Database, family: Family) -> None:
    seed_rows = text(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200000) "
        "INSERT INTO usage_event (eid, ts, device_id, child_id, type, subject, duration_sec, policy_id) "
        "SELECT printf('%032x', i), strftime('%Y-%m-%d %H:%M:%S.000000', '2026-09-01', i || ' seconds'), "
        ":device, :child, 'app_stop', 'game.exe', 60, :child FROM n"
    )
    async with db.sessions() as session, session.begin():
        await session.execute(seed_rows, {"device": family.device_id.hex, "child": family.child_id.hex})
    pieces = await _export(app, db)(Actor.parent(family.parent_id), family.child_id, None)
    tracemalloc.start()
    size, lines, tail = 0, 0, ""
    async for piece in pieces:
        size, lines, tail = size + len(piece), lines + piece.count('"game.exe"'), piece
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert (lines, tail) == (200_000, ',\n"complete": true}\n')
    assert size > 20_000_000 and peak < 8_000_000, (size, peak)


async def test_f3_4_export_cut_off_frees_the_slot(
    app: FastAPI, base_url: str, db: Database, family: Family, login: ParentLogin
) -> None:
    """The browser closes a running download on a real connection: the next one is not refused as "busy"."""
    rows = [
        {
            "eid": uuid.uuid4(), "ts": app.state.clock.wall() - timedelta(seconds=i), "device_id": family.device_id,
            "child_id": family.child_id, "type": "app_stop", "subject": "x" * 250, "duration_sec": 60,
            "policy_id": family.child_id,
        }
        for i in range(30_000)
    ]  # fmt: skip
    async with db.sessions() as session, session.begin():
        await session.execute(insert(UsageEvent), rows)
    origin = base_url.split("/api/")[0].replace("ws://", "http://")
    async with httpx.AsyncClient(base_url=origin) as client:
        async with client.stream("GET", _path(family.child_id), headers=login.headers()) as response:
            assert response.status_code == 200
            assert app.state.running_exports == {str(family.parent_id)}
        for _ in range(100):
            if not app.state.running_exports:
                break
            await asyncio.sleep(0.05)
    assert app.state.running_exports == set()


async def test_f3_4_export_to_a_stalled_client_frees_the_slot(
    app: FastAPI, family: Family, login: ParentLogin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A client that stops reading (paused, lost network) is cut off instead of holding the slot for good."""
    monkeypatch.setattr(export_route, "STALL_SEC", 0.2)
    held: list[set[str]] = []

    async def receive() -> dict[str, object]:
        if held:
            await asyncio.Event().wait()  # connected, says nothing
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: MutableMapping[str, object]) -> None:
        if message["type"] == "http.response.body":
            held.append(set(app.state.running_exports))
            await asyncio.Event().wait()  # the socket buffers are full and never drain

    path = _path(family.child_id)
    headers = [(k.lower().encode(), v.encode()) for k, v in {"host": "test", **login.headers()}.items()]
    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}, "http_version": "1.1", "method": "GET",
        "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
        "headers": headers, "client": ("127.0.0.1", 50_000), "server": ("test", 80),
    }  # fmt: skip
    with pytest.raises(ClientDisconnect):  # Starlette treats the timeout like a closed connection
        await asyncio.wait_for(app(scope, receive, send), timeout=10)
    assert held == [{str(family.parent_id)}]
    assert app.state.running_exports == set()


@pytest.mark.parametrize(("broken", "left"), [(1, 250), (100, None)])
async def test_f3_4_export_audit_goes_on_after_an_unreadable_row(
    app: FastAPI, db: Database, family: Family, broken: int, left: int | None
) -> None:
    """A damaged row shortens its page; the older rows still follow and the file does not claim to be whole."""
    actor = Actor.parent(family.parent_id)
    async with SqlUnitOfWork(db.sessions, app.state.clock) as u:
        for n in range(250):
            await u.audit.append(actor, None, "policy.updated", f"child:{family.child_id}", new={"n": n})
        await u.commit()
    pieces = await _export(app, db)(actor, family.child_id, None)  # its own audit row is the 251st
    async with db.sessions() as session, session.begin():
        await session.execute(text("DROP TRIGGER audit_log_no_update"))
        newest = await session.scalar(select(func.max(AuditLog.seq))) or 0
        await session.execute(
            update(AuditLog).where(AuditLog.seq > newest - broken).values(new_value=text("'{broken'"))
        )
    if left is None:  # a whole page is unreadable: the text stops unfinished
        with pytest.raises(RuntimeError):
            [piece async for piece in pieces]
        return
    data = json.loads("".join([piece async for piece in pieces]))
    assert (len(data["audit"]), data["complete"]) == (left, False)
