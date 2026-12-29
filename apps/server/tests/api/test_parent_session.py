"""``current_parent`` over HTTP: session cookie, CSRF token, ``Origin``, the per-session bucket (spec T-050 §2).

The target is ``PUT /children/{cid}/policy`` (T-020), the first cookie-authenticated write.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_core.domain.schedule import Schedule
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.enroll import CONSENT_VERSION
from ogk_server.auth.sessions import hash_session_id
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Parent, ParentSession, Policy
from sqlalchemy import func, select, update

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.20"
NIGHT = Schedule.night_lock().to_b64()


def _path(child_id: uuid.UUID) -> str:
    return f"/api/v1/children/{child_id}/policy"


def _body(weekday: int = 90) -> dict[str, Any]:
    return {
        "base_version": 0,
        "quota_min": {"weekday": weekday, "weekend": 150},
        "schedule": {"weekday": NIGHT, "weekend": NIGHT},
    }


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def _written(db: Database) -> tuple[int, int]:
    """(policy rows, audit rows)."""
    async with db.sessions() as session:
        policies = await session.scalar(select(func.count()).select_from(Policy))
        audits = await session.scalar(select(func.count()).select_from(AuditLog))
    return policies or 0, audits or 0


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


async def _put(call: Call, family: Family, headers: dict[str, str], peer: str = PARENT_IP) -> httpx.Response:
    return await call("PUT", _path(family.child_id), json=_body(), headers=headers, peer=peer)


# --- the session gives the actor ---------------------------------------------------------------


async def test_f5_session_cookie_makes_the_parent_the_actor(
    call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    response = await _put(call, family, login.headers())
    assert response.status_code == 200, response.text
    async with db.sessions() as session:
        policy = await session.scalar(select(Policy))
        actors = set(await session.scalars(select(AuditLog.actor_id)))
    assert policy is not None
    assert policy.body["set_by"]["display"] == "enc"  # the account name, decrypted through FieldCipher (T-051)
    assert actors == {family.parent_id}


async def test_f5_no_cookie_or_unknown_cookie_is_401(call: Call, family: Family, db: Database) -> None:
    _assert_problem(await _put(call, family, {}), 401, "not_authenticated")
    _assert_problem(await _put(call, family, {"Cookie": "__Host-ogk_sid=not-a-session"}), 401, "not_authenticated")
    assert await _written(db) == (0, 0)


async def test_f5_parent_routes_accept_no_bearer(call: Call, family: Family) -> None:
    """04 §6: never both kinds of credential on one route; a Bearer token is no parent session."""
    _assert_problem(await _put(call, family, {"Authorization": "Bearer abc.def.ghi"}), 401, "not_authenticated")


async def test_f5_session_expires_after_12h(
    call: Call, family: Family, login: ParentLogin, clock: FixedClock, db: Database
) -> None:
    clock.advance(timedelta(hours=12))
    _assert_problem(await _put(call, family, login.headers()), 401, "not_authenticated")
    async with db.sessions() as session:
        assert await session.get(ParentSession, hash_session_id(login.sid)) is None  # the row is deleted


async def test_f5_admin_role_row_with_a_session_is_401(
    call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).where(Parent.id == family.parent_id).values(role="admin"))
    _assert_problem(await _put(call, family, login.headers()), 401, "not_authenticated")


async def test_f5_session_of_another_parent_cannot_reach_this_child(
    call: Call, family: Family, seed: Any, open_session: OpenSession, db: Database
) -> None:
    stranger = await seed()
    login = await open_session(stranger.parent_id)
    _assert_problem(await _put(call, family, login.headers()), 404, "not_found")
    assert await _written(db) == (0, 0)


# --- CSRF: synchronizer token + Origin ----------------------------------------------------------


@pytest.mark.parametrize("csrf", [None, "", "wrong-token", "x" * 43])
async def test_f1_1_put_policy_requires_csrf(
    call: Call, family: Family, login: ParentLogin, db: Database, csrf: str | None
) -> None:
    _assert_problem(await _put(call, family, login.headers(csrf=csrf)), 403, "csrf_failed")
    assert await _written(db) == (0, 0)


async def test_f5_csrf_token_of_another_session_is_refused(
    call: Call, family: Family, login: ParentLogin, open_session: OpenSession
) -> None:
    other = await open_session(family.parent_id)  # the same parent on a second phone
    _assert_problem(await _put(call, family, login.headers(csrf=other.csrf)), 403, "csrf_failed")


@pytest.mark.parametrize(
    "origin", ["https://evil.example", "null", "http://ogk.test", "https://ogk.test:8443", "https://OGK.test.evil"]
)
async def test_f5_cross_origin_write_is_403(
    call: Call, family: Family, login: ParentLogin, db: Database, origin: str
) -> None:
    _assert_problem(await _put(call, family, login.headers(origin=origin)), 403, "csrf_failed")
    assert await _written(db) == (0, 0)


async def test_f5_write_without_origin_or_referer_is_403(call: Call, family: Family, login: ParentLogin) -> None:
    _assert_problem(await _put(call, family, login.headers(origin=None)), 403, "csrf_failed")


async def test_f5_referer_of_the_dashboard_stands_in_for_a_missing_origin(
    call: Call, family: Family, login: ParentLogin
) -> None:
    headers = login.headers(origin=None) | {"Referer": "https://ogk.test/children/1?tab=time"}
    assert (await _put(call, family, headers)).status_code == 200


async def test_f5_origin_wins_over_a_matching_referer(call: Call, family: Family, login: ParentLogin) -> None:
    headers = login.headers(origin="https://evil.example") | {"Referer": "https://ogk.test/"}
    _assert_problem(await _put(call, family, headers), 403, "csrf_failed")


# --- rate limits: per IP before the body, per session after it -----------------------------------


async def test_f5_authenticated_request_not_blocked_by_unauthenticated_traffic_from_its_ip(
    call: Call, family: Family, login: ParentLogin
) -> None:
    """A child behind the family NAT sending junk does not lock the parent out (spec T-050 §2)."""
    for _ in range(60):
        assert (await _put(call, family, {})).status_code == 401
    assert (await _put(call, family, login.headers())).status_code == 200


async def test_f5_parent_api_is_limited_per_session_after_60(
    call: Call, family: Family, login: ParentLogin, open_session: OpenSession
) -> None:
    """60 per minute per session, counted even when the CSRF check then fails."""
    for _ in range(60):
        assert (await _put(call, family, login.headers(csrf="wrong"))).status_code == 403
    limited = await _put(call, family, login.headers())
    _assert_problem(limited, 429, "rate_limited")
    assert int(limited.headers["Retry-After"]) >= 1
    other = await open_session(family.parent_id)  # another session from the same IP has its own bucket
    assert (await _put(call, family, other.headers())).status_code == 200


async def test_f5_parent_api_is_limited_per_ip_after_300_before_the_body(call: Call, family: Family) -> None:
    for _ in range(300):
        assert (await call("PUT", _path(family.child_id), content=b"{not json", peer=PARENT_IP)).status_code in (
            401,
            422,
        )
    _assert_problem(await call("PUT", _path(family.child_id), json={}, peer=PARENT_IP), 429, "rate_limited")
    assert (await call("PUT", _path(family.child_id), json={}, peer="198.51.100.21")).status_code == 401


# --- the CSRF matrix: every unsafe parent route --------------------------------------------------


def _unsafe_routes(family: Family) -> list[tuple[str, str, dict[str, Any] | None]]:
    return [
        ("PUT", _path(family.child_id), _body()),
        ("POST", "/api/v1/children", {"display_name": "Bình", "birth_year": 2017}),
        ("POST", "/api/v1/enroll-codes", {"child_id": str(family.child_id), "consent_version": CONSENT_VERSION}),
        ("POST", "/api/v1/auth/logout", None),
    ]


async def test_f5_write_without_csrf_is_403(call: Call, family: Family, login: ParentLogin, db: Database) -> None:
    for method, path, body in _unsafe_routes(family):
        for csrf in (None, "wrong"):
            response = await call(method, path, json=body, headers=login.headers(csrf=csrf), peer=PARENT_IP)
            _assert_problem(response, 403, "csrf_failed")
    assert await _written(db) == (0, 0)


async def test_f5_cross_origin_post_is_403(call: Call, family: Family, login: ParentLogin, db: Database) -> None:
    for method, path, body in _unsafe_routes(family):
        for origin in ("https://evil.example", None):
            response = await call(method, path, json=body, headers=login.headers(origin=origin), peer=PARENT_IP)
            _assert_problem(response, 403, "csrf_failed")
    assert await _written(db) == (0, 0)
