"""GET /api/v1/children/{child_id}/report/today and /report/week (spec T-041 §2).

Most tests override ``current_parent``; the session itself is covered by ``test_parent_session.py``,
except the 401 test here, which goes through the real dependency.

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import dataclasses
import uuid
from datetime import date
from typing import TYPE_CHECKING

import pytest
from fastapi import FastAPI
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.ports import Actor
from ogk_server.auth.deps import current_parent
from ogk_server.infra.db import Database
from ogk_server.infra.models import DailyRollup
from ogk_server.web.viewmodels import load_child_today, load_week

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, Seed

    Call = Callable[..., Awaitable[httpx.Response]]

TODAY = date(2026, 11, 29)  # the api conftest's clock: 2026-11-29 09:15 UTC = 16:15 in Ho Chi Minh
PARENT_IP = "198.51.100.20"
KINDS = ("today", "week")


def _path(child_id: uuid.UUID | str, kind: str) -> str:
    return f"/api/v1/children/{child_id}/report/{kind}"


def _login(app: FastAPI, actor: Actor) -> None:
    app.dependency_overrides[current_parent] = lambda: actor


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.headers["cache-control"] == "no-store"  # an error is not cached either (review #121)
    assert response.json()["code"] == code


async def _row(db: Database, child_id: uuid.UUID, subject: str, sec: int, type_: str = "app_stop") -> None:
    async with db.sessions() as session, session.begin():
        session.add(DailyRollup(child_id=child_id, day=TODAY, type=type_, subject=subject, total_sec=sec, count=1))


@pytest.fixture
async def mother(app: FastAPI, family: Family) -> Family:
    _login(app, Actor.parent(family.parent_id))
    return family


async def test_f3_2_report_today_json_matches_the_view_model(call: Call, mother: Family, db: Database) -> None:
    await _row(db, mother.child_id, "minecraft.exe", 600)
    await _row(db, mother.child_id, "x.example", 120, "domain_query")
    response = await call("GET", _path(mother.child_id, "today"), peer=PARENT_IP)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert set(body) == {f.name for f in dataclasses.fields(load_child_today())}  # exactly contract B
    assert body["child_id"] == str(mother.child_id)
    assert body["used_sec"] == 600
    assert body["top_apps"] == [{"subject": "minecraft.exe", "category": "uncategorized", "seconds": 600}]
    assert body["top_domains"] == [{"subject": "x.example", "category": "uncategorized", "seconds": 120}]
    assert (body["has_app_data"], body["has_web_data"]) == (True, True)
    assert [d["id"] for d in body["devices"]] == [str(mother.device_id)]


async def test_f3_2_report_week_json_matches_the_view_model(call: Call, mother: Family, db: Database) -> None:
    await _row(db, mother.child_id, "minecraft.exe", 600)
    response = await call("GET", _path(mother.child_id, "week"))
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert set(body) == {f.name for f in dataclasses.fields(load_week())}
    assert len(body["days"]) == 7 and body["days"][-1] == TODAY.isoformat()
    assert body["seconds_per_day"][-1] == 600
    assert set(body["seconds_per_category"]) == set(load_week().seconds_per_category)
    assert body["has_app_data"] is True


@pytest.mark.parametrize("kind", KINDS)
async def test_f3_2_report_empty_child_says_no_data(call: Call, mother: Family, kind: str) -> None:
    body = (await call("GET", _path(mother.child_id, kind))).json()
    assert body["has_app_data"] is False


@pytest.mark.parametrize("kind", KINDS)
async def test_f3_2_report_other_parent_404(call: Call, app: FastAPI, seed: Seed, mother: Family, kind: str) -> None:
    intruder = await seed()
    _login(app, Actor.parent(intruder.parent_id))
    _assert_problem(await call("GET", _path(mother.child_id, kind)), 404, "not_found")


@pytest.mark.parametrize("kind", KINDS)
async def test_f3_2_report_unknown_child_404_same_body(
    call: Call, app: FastAPI, seed: Seed, mother: Family, kind: str
) -> None:
    intruder = await seed()
    _login(app, Actor.parent(intruder.parent_id))
    foreign = await call("GET", _path(mother.child_id, kind))
    unknown = await call("GET", _path(uuid.uuid4(), kind))
    _assert_problem(unknown, 404, "not_found")
    assert foreign.json() == unknown.json()  # the two cases cannot be told apart (anti-IDOR)


@pytest.mark.parametrize("kind", KINDS)
async def test_f3_2_report_bad_child_id_is_422(call: Call, mother: Family, kind: str) -> None:
    assert (await call("GET", _path("not-a-uuid", kind))).status_code == 422


@pytest.mark.parametrize("kind", KINDS)
async def test_f3_2_report_without_a_session_401(call: Call, family: Family, kind: str) -> None:
    response = await call("GET", _path(family.child_id, kind), peer=PARENT_IP)
    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("kind", KINDS)
async def test_f3_2_report_rate_limited_per_ip(call: Call, family: Family, kind: str) -> None:
    for _ in range(300):
        assert (await call("GET", _path(family.child_id, kind), peer=PARENT_IP)).status_code == 401
    _assert_problem(await call("GET", _path(family.child_id, kind), peer=PARENT_IP), 429, "rate_limited")
