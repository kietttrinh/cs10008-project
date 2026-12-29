"""``POST /api/v1/children`` over HTTP (F4.1, T-084; spec T-050 §2 "Create a child").

Owner: SV-Server · Task: T-050, T-123
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.children import MAX_CHILDREN
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Child, Policy
from sqlalchemy import func, select

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin

    Call = Callable[..., Awaitable[httpx.Response]]

PATH = "/api/v1/children"
PARENT_IP = "198.51.100.50"
YEAR = 2026  # the clock fixture's year


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


async def _create(call: Call, login: ParentLogin, body: dict[str, Any], **headers: Any) -> httpx.Response:
    """Sends the child's consent unless ``body`` says otherwise."""
    sent = {"child_consent_confirmed": True, **body}
    return await call("POST", PATH, json=sent, headers=login.headers(**headers), peer=PARENT_IP)


async def _count(db: Database, model: type) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(model)) or 0


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def test_f4_1_create_child_201(call: Call, family: Family, login: ParentLogin, db: Database) -> None:
    response = await _create(call, login, {"display_name": "Bình", "birth_year": YEAR - 9})
    assert response.status_code == 201, response.text
    body = response.json()
    assert set(body) == {"child_id", "age_preset"} and body["age_preset"] == "6-11"
    async with db.sessions() as session:
        child = await session.get(Child, uuid.UUID(body["child_id"]))
        policy = await session.scalar(select(Policy).where(Policy.child_id == uuid.UUID(body["child_id"])))
        audit = await session.scalar(select(AuditLog).where(AuditLog.action == "child.created"))
    assert child is not None and child.parent_id == family.parent_id
    assert policy is not None and policy.version == 1 and policy.body["set_by"]["display"] == "enc"
    assert audit is not None and audit.ip == PARENT_IP


async def test_f4_1_create_child_ignores_body_parent(
    call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    """``parent_id`` only from the session: a body field is refused, not used (anti-IDOR)."""
    body = {"display_name": "Bình", "birth_year": YEAR - 9, "parent_id": str(uuid.uuid4())}
    _assert_problem(await _create(call, login, body), 422, "invalid_request")
    assert await _count(db, Child) == 1  # the seeded child only


@pytest.mark.parametrize(
    "body",
    [
        {"display_name": "", "birth_year": YEAR - 9},
        {"display_name": "   ", "birth_year": YEAR - 9},
        {"display_name": "x" * 33, "birth_year": YEAR - 9},
        {"display_name": "Bi\u0000nh", "birth_year": YEAR - 9},
        {"display_name": "Bi\u200bnh", "birth_year": YEAR - 9},
        {"display_name": "Bình", "birth_year": YEAR - 2},
        {"display_name": "Bình", "birth_year": YEAR - 18},
        {"display_name": "Bình", "birth_year": "2017"},
        {"display_name": "Bình", "birth_year": 2017.0},
        {"display_name": "Bình"},
    ],
)
async def test_f4_1_create_child_bad_input_is_422(
    call: Call, login: ParentLogin, db: Database, body: dict[str, Any]
) -> None:
    response = await _create(call, login, body)
    _assert_problem(response, 422, "invalid_request")
    assert all(set(error) == {"loc", "type"} for error in response.json()["errors"])
    assert "Bi" not in response.text  # the input is never echoed
    assert await _count(db, Child) == 1


async def test_f4_1_child_consent_is_checked_by_the_server(call: Call, login: ParentLogin, db: Database) -> None:
    """T-123: missing and ``false`` give one clear code; only a real ``true`` counts; under 7 none is needed."""
    child = {"display_name": "Bình", "birth_year": YEAR - 7}
    missing = await call("POST", PATH, json=child, headers=login.headers(), peer=PARENT_IP)
    _assert_problem(missing, 422, "child_consent_required")
    _assert_problem(
        await _create(call, login, {**child, "child_consent_confirmed": False}), 422, missing.json()["code"]
    )
    for odd in ("true", 1, None):
        _assert_problem(await _create(call, login, {**child, "child_consent_confirmed": odd}), 422, "invalid_request")
    assert await _count(db, Child) == 1 and await _count(db, AuditLog) == 0
    young = {"display_name": "Bình", "birth_year": YEAR - 6}
    assert (await call("POST", PATH, json=young, headers=login.headers(), peer=PARENT_IP)).status_code == 201


async def test_f4_1_birth_year_out_of_range_names_the_field(call: Call, login: ParentLogin) -> None:
    response = await _create(call, login, {"display_name": "Bình", "birth_year": YEAR - 40})
    assert response.json()["errors"] == [{"loc": ["body", "birth_year"], "type": "age_out_of_range"}]


async def test_f4_1_32_characters_after_nfc_are_accepted(call: Call, login: ParentLogin) -> None:
    decomposed = "e\u0301" * 32  # 64 code points, 32 after NFC
    assert (await _create(call, login, {"display_name": decomposed, "birth_year": YEAR - 9})).status_code == 201


async def test_f4_1_child_limit_409(call: Call, login: ParentLogin, db: Database) -> None:
    for n in range(MAX_CHILDREN - 1):
        assert (await _create(call, login, {"display_name": f"Con {n}", "birth_year": YEAR - 9})).status_code == 201
    response = await _create(call, login, {"display_name": "Một nữa", "birth_year": YEAR - 9})
    _assert_problem(response, 409, "child_limit")
    assert response.json()["limit"] == MAX_CHILDREN
    assert await _count(db, Child) == MAX_CHILDREN


async def test_f4_1_create_child_needs_a_session_and_csrf(call: Call, login: ParentLogin, db: Database) -> None:
    body = {"display_name": "Bình", "birth_year": YEAR - 9}
    _assert_problem(await call("POST", PATH, json=body, peer=PARENT_IP), 401, "not_authenticated")
    _assert_problem(await _create(call, login, body, csrf=None), 403, "csrf_failed")
    _assert_problem(await _create(call, login, body, origin="https://evil.example"), 403, "csrf_failed")
    assert await _count(db, Child) == 1
