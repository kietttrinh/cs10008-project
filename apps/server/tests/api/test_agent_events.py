"""POST /api/v1/events:batch end to end: token → device, idempotent receipt, limits, gzip (F3.1, T-040).

Owner: SV-Server · Task: T-040
"""

from __future__ import annotations

import gzip
import json
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import FastAPI
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import EventBatch, EventBatchReceipt
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.event_quota import DailyEventQuota
from ogk_server.infra.models import UsageEvent as UsageEventRow
from sqlalchemy import func, select
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, Seed

    Call = Callable[..., Awaitable[httpx.Response]]

PATH = "/api/v1/events:batch"
JSON_HEADERS = {"Content-Type": "application/json"}


def _event(family: Family, clock: FixedClock, **overrides: Any) -> dict[str, Any]:
    return {
        "eid": str(uuid.uuid4()),
        "ts": (clock.wall() - timedelta(minutes=1)).isoformat(),
        "device_id": str(family.device_id),
        "child_id": str(family.child_id),
        "type": "app_start",
        "subject": "notepad.exe",
        "duration_sec": 0,
        "policy_id": str(uuid.uuid4()),
    } | overrides


def _bearer(app: FastAPI, device_id: uuid.UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {app.state.tokens.issue_access(device_id)}"}


async def _send(
    call: Call, app: FastAPI, family: Family, events: list[dict[str, Any]], *, headers: dict[str, str] | None = None
) -> httpx.Response:
    return await call(
        "POST",
        PATH,
        content=json.dumps({"events": events}),
        headers=JSON_HEADERS | _bearer(app, family.device_id) | (headers or {}),
    )


async def _count(db: Database) -> int:
    async with db.sessions() as session:
        return (await session.execute(select(func.count()).select_from(UsageEventRow))).scalar_one()


def _problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.json()["code"] == code


async def test_f3_1_batch_stores_new_events(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family
) -> None:
    events = [_event(family, clock) for _ in range(3)]
    response = await _send(call, app, family, events)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.json() == {"accepted": [e["eid"] for e in events], "duplicate": [], "rejected": []}
    assert await _count(db) == 3


async def test_f3_1_resend_is_duplicate_not_double_counted(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family
) -> None:
    events = [_event(family, clock) for _ in range(3)]
    await _send(call, app, family, events)
    again = await _send(call, app, family, events)
    assert again.json() == {"accepted": [], "duplicate": [e["eid"] for e in events], "rejected": []}
    assert await _count(db) == 3


async def test_f3_1_empty_batch(app: FastAPI, call: Call, db: Database, family: Family) -> None:
    response = await _send(call, app, family, [])
    assert (response.status_code, response.json()) == (200, {"accepted": [], "duplicate": [], "rejected": []})
    assert await _count(db) == 0


async def test_f3_1_device_id_comes_from_the_token(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family
) -> None:
    response = await _send(call, app, family, [_event(family, clock, device_id=str(uuid.uuid4()))])
    assert len(response.json()["accepted"]) == 1
    async with db.sessions() as session:
        assert (await session.execute(select(UsageEventRow.device_id))).scalar_one() == family.device_id


async def test_ingest_rejects_unbound_child_rows_only(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family, seed: Seed
) -> None:
    other = await seed()
    mine = _event(family, clock)
    foreign = _event(family, clock, child_id=str(other.child_id))
    unknown = _event(family, clock, child_id=str(uuid.uuid4()))
    response = await _send(call, app, family, [mine, foreign, unknown])
    assert response.status_code == 200
    assert response.json() == {
        "accepted": [mine["eid"]],
        "duplicate": [],
        "rejected": [foreign["eid"], unknown["eid"]],
    }
    assert await _count(db) == 1


async def test_f3_1_ts_outside_window_rejected(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family
) -> None:
    now = clock.wall()
    ahead = _event(family, clock, ts=(now + timedelta(minutes=10, seconds=1)).isoformat())
    stale = _event(family, clock, ts=(now - timedelta(days=90, seconds=1)).isoformat())
    good = _event(family, clock)
    response = await _send(call, app, family, [ahead, stale, good])
    assert response.json() == {"accepted": [good["eid"]], "duplicate": [], "rejected": [ahead["eid"], stale["eid"]]}
    assert await _count(db) == 1


async def test_f3_1_naive_ts_rejected_not_500(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family
) -> None:
    naive = _event(family, clock, ts="2026-11-29T09:00:00")
    response = await _send(call, app, family, [naive])
    assert (response.status_code, response.json()["rejected"]) == (200, [naive["eid"]])
    assert await _count(db) == 0


# --- authentication: before the body --------------------------------------------------------


async def test_f3_1_401_before_the_body(call: Call, app: FastAPI, family: Family, clock: FixedClock) -> None:
    """A bad token is refused before the body is read: 200 KB (under the wire limit) gets 401."""
    big = b'{"events": [], "pad": "' + b"x" * 200_000 + b'"}'
    for headers in ({}, {"Authorization": "Bearer forged"}):
        response = await call("POST", PATH, content=big, headers=JSON_HEADERS | headers)
        _problem(response, 401, "invalid_token")
        assert response.headers["WWW-Authenticate"].startswith("Bearer")


async def test_f3_1_2_mb_body_is_refused_before_authentication(call: Call) -> None:
    """Past 256 KiB on the wire T-050's BodySizeLimit answers first, from Content-Length alone."""
    huge = b'{"events": [], "pad": "' + b"x" * 2_000_000 + b'"}'
    response = await call("POST", PATH, content=huge, headers=JSON_HEADERS | {"Authorization": "Bearer forged"})
    _problem(response, 413, "payload_too_large")


async def test_f3_1_revoked_device_is_401(call: Call, app: FastAPI, seed: Seed, clock: FixedClock) -> None:
    revoked = await seed(device_status="revoked")
    response = await _send(call, app, revoked, [_event(revoked, clock)])
    assert response.status_code == 401


# --- input limits ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"window_title": "secret"},
        {"subject": "a/b"},
        {"subject": "https://x.example/p?q=1"},
        {"duration_sec": 86_401},
        {"type": "keylog"},
        {"eid": "not-a-uuid"},
    ],
)
async def test_f3_1_bad_row_is_422_for_the_whole_batch(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family, overrides: dict[str, Any]
) -> None:
    response = await _send(call, app, family, [_event(family, clock), _event(family, clock, **overrides)])
    _problem(response, 422, "invalid_request")
    assert "secret" not in response.text and "keylog" not in response.text and "x.example" not in response.text
    assert await _count(db) == 0


async def test_f3_1_501_events_is_413(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family
) -> None:
    response = await _send(call, app, family, [_event(family, clock) for _ in range(501)])
    _problem(response, 413, "batch_too_large")
    assert await _count(db) == 0


async def test_f3_1_500_events_is_accepted(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family
) -> None:
    response = await _send(call, app, family, [_event(family, clock) for _ in range(500)])
    assert response.status_code == 200 and len(response.json()["accepted"]) == 500
    assert await _count(db) == 500


async def test_f3_1_not_json_is_422(app: FastAPI, call: Call, family: Family) -> None:
    response = await call("POST", PATH, content=b"{not json", headers=JSON_HEADERS | _bearer(app, family.device_id))
    _problem(response, 422, "invalid_request")


async def test_f3_1_body_over_limit_is_413(app: FastAPI, call: Call, family: Family) -> None:
    """Over 256 KiB on the wire: the app-wide BodySizeLimit (T-050) refuses it, whatever the route."""
    body = b'{"events": [], "pad": "' + b"x" * 300_000 + b'"}'
    response = await call("POST", PATH, content=body, headers=JSON_HEADERS | _bearer(app, family.device_id))
    _problem(response, 413, "payload_too_large")


async def test_f3_1_gzip_body_accepted(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family
) -> None:
    events = [_event(family, clock) for _ in range(20)]
    body = gzip.compress(json.dumps({"events": events}).encode())
    response = await call(
        "POST",
        PATH,
        content=body,
        headers=JSON_HEADERS | _bearer(app, family.device_id) | {"Content-Encoding": "gzip"},
    )
    assert response.status_code == 200
    assert response.json()["accepted"] == [e["eid"] for e in events]
    assert await _count(db) == 20


async def test_f3_1_gzip_bomb_is_413(app: FastAPI, call: Call, family: Family) -> None:
    bomb = gzip.compress(b'{"events": [], "pad": "' + b"\0" * 5_000_000 + b'"}')
    response = await call(
        "POST",
        PATH,
        content=bomb,
        headers=JSON_HEADERS | _bearer(app, family.device_id) | {"Content-Encoding": "gzip"},
    )
    _problem(response, 413, "batch_too_large")


async def test_f3_1_unknown_encoding_is_415(app: FastAPI, call: Call, family: Family) -> None:
    response = await call(
        "POST",
        PATH,
        content=b"{}",
        headers=JSON_HEADERS | _bearer(app, family.device_id) | {"Content-Encoding": "br"},
    )
    _problem(response, 415, "unsupported_encoding")


async def test_f3_1_broken_gzip_is_400(app: FastAPI, call: Call, family: Family) -> None:
    response = await call(
        "POST",
        PATH,
        content=gzip.compress(b'{"events": []}')[:-6],
        headers=JSON_HEADERS | _bearer(app, family.device_id) | {"Content-Encoding": "gzip"},
    )
    _problem(response, 400, "invalid_gzip")


async def test_f3_1_wrong_media_type_is_415(app: FastAPI, call: Call, family: Family) -> None:
    response = await call(
        "POST", PATH, content=b"{}", headers={"Content-Type": "text/plain"} | _bearer(app, family.device_id)
    )
    _problem(response, 415, "unsupported_media_type")


# --- rate limit -----------------------------------------------------------------------------


async def test_f3_1_rate_limited_per_device(
    app: FastAPI, call: Call, clock: FixedClock, family: Family, seed: Seed
) -> None:
    """Bucket of 10, one token every 6 s (04 §5: events 10/minute), per device and not per IP."""
    for _ in range(10):
        assert (await _send(call, app, family, [])).status_code == 200
    limited = await _send(call, app, family, [])
    _problem(limited, 429, "rate_limited")
    assert limited.headers["Retry-After"] == "6"
    other = await seed()
    assert (await _send(call, app, other, [])).status_code == 200  # same IP, another device
    clock.advance(timedelta(seconds=6))
    assert (await _send(call, app, family, [])).status_code == 200


async def test_f3_1_malformed_body_uses_up_a_token(app: FastAPI, call: Call, family: Family) -> None:
    headers = JSON_HEADERS | _bearer(app, family.device_id)
    for _ in range(10):
        assert (await call("POST", PATH, content=b"{not json", headers=headers)).status_code == 422
    assert (await _send(call, app, family, [])).status_code == 429


# --- contract with the agent ----------------------------------------------------------------


async def test_f3_1_receipt_matches_the_agent_reader(
    app: FastAPI, call: Call, clock: FixedClock, family: Family
) -> None:
    """A batch built as the agent builds it; the receipt parsed as the agent reads it (eid as str(uuid))."""
    events = [
        UsageEvent(
            eid=uuid.uuid4(),
            ts=clock.wall(),
            device_id=family.device_id,
            child_id=family.child_id,
            type="blocked_app",
            subject="game.exe",
            duration_sec=0,
            policy_id=uuid.uuid4(),
        )
        for _ in range(3)
    ]
    body = EventBatch(events=events).model_dump_json().encode("utf-8")
    response = await call(
        "POST",
        PATH,
        content=body,
        headers=JSON_HEADERS | _bearer(app, family.device_id) | {"Accept-Encoding": "identity"},
    )
    assert response.status_code == 200
    assert "content-encoding" not in response.headers
    receipt = EventBatchReceipt.model_validate_json(response.content)
    assert [str(e.eid) for e in events] == [str(eid) for eid in receipt.accepted]
    assert response.json()["accepted"] == [str(e.eid) for e in events]  # lower-case, hyphenated


# --- logs -----------------------------------------------------------------------------------


async def test_f3_1_logs_counts_only(app: FastAPI, call: Call, clock: FixedClock, family: Family) -> None:
    stranger = _event(family, clock, child_id=str(uuid.uuid4()), subject="secret.exe")
    with capture_logs() as logs:
        await _send(call, app, family, [_event(family, clock), stranger])
    text = repr(logs)
    assert any(e["event"] == "events_rejected" and e["child_not_bound"] == 1 for e in logs)
    for value in (stranger["eid"], stranger["child_id"], stranger["ts"], "secret.exe"):
        assert value not in text


# --- daily quota (security review M1) ---------------------------------------------------------


async def test_f3_1_event_flood_hits_the_daily_quota(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family, seed: Seed
) -> None:
    """A device sending fresh eids past its daily cap gets 429 until midnight; others are unaffected."""
    app.state.event_quota = DailyEventQuota(limit=4)
    assert (await _send(call, app, family, [_event(family, clock) for _ in range(4)])).status_code == 200
    refused = await _send(call, app, family, [_event(family, clock)])
    _problem(refused, 429, "event_quota_exceeded")
    assert refused.headers["Retry-After"] == "53098"
    assert await _count(db) == 4
    other = await seed()
    assert (await _send(call, app, other, [_event(other, clock)])).status_code == 200


# --- review PR #115 -----------------------------------------------------------------------------


async def test_f3_1_422_points_at_the_bad_row_without_client_data(
    app: FastAPI, call: Call, clock: FixedClock, family: Family
) -> None:
    """The agent drops exactly the row named by ``loc[2]``: a position the server counted, not client text."""
    rows = [_event(family, clock), _event(family, clock), _event(family, clock, secret_key="x")]
    response = await _send(call, app, family, rows)
    _problem(response, 422, "invalid_request")
    assert response.json()["errors"] == [{"loc": ["body", "events", 2], "type": "extra_forbidden"}]
    rows = [_event(family, clock), _event(family, clock, duration_sec=-1)]
    errors = (await _send(call, app, family, rows)).json()["errors"]
    assert errors == [{"loc": ["body", "events", 1], "type": "greater_than_equal"}]


async def test_f3_1_501_events_with_an_invalid_row_is_413(
    app: FastAPI, call: Call, clock: FixedClock, family: Family
) -> None:
    rows = [_event(family, clock) for _ in range(500)] + [_event(family, clock, type="keylog")]
    _problem(await _send(call, app, family, rows), 413, "batch_too_large")
