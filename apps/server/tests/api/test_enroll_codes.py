"""``POST /api/v1/enroll-codes`` over HTTP (F4.5; spec T-050 §2 "Pairing code").

Owner: SV-Server · Task: T-050, T-123
"""

from __future__ import annotations

import base64
import re
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.enroll import CONSENT_VERSION
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, EnrollCode
from sqlalchemy import func, select
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin, Seed
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]

PATH = "/api/v1/enroll-codes"
PARENT_IP = "198.51.100.60"
CODE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$")  # Crockford base32, no I L O U


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


async def _issue(call: Call, login: ParentLogin, body: dict[str, Any], **headers: Any) -> httpx.Response:
    """Sends the child's consent unless ``body`` says otherwise."""
    sent = {"child_consent_confirmed": True, **body}
    return await call("POST", PATH, json=sent, headers=login.headers(**headers), peer=PARENT_IP)


async def _codes(db: Database) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(EnrollCode)) or 0


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def test_f4_5_enroll_code_201_works_at_enroll(
    call: Call, family: Family, login: ParentLogin, clock: FixedClock
) -> None:
    response = await _issue(call, login, {"child_id": str(family.child_id), "consent_version": CONSENT_VERSION})
    assert response.status_code == 201, response.text
    body = response.json()
    assert set(body) == {"code", "expires_at"} and CODE.fullmatch(body["code"])
    assert body["expires_at"] == (clock.wall() + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert response.headers["cache-control"] == "no-store"
    enroll = {"code": body["code"], "fingerprint_hash": "f" * 64, "agent_pubkey": base64.b64encode(b"k" * 32).decode()}
    assert (await call("POST", "/api/v1/enroll", json=enroll)).status_code == 201  # T-011 accepts it


async def test_f4_5_enroll_code_issued_is_audited_with_actor_and_consent(
    call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    with capture_logs() as events:
        response = await _issue(call, login, {"child_id": str(family.child_id), "consent_version": CONSENT_VERSION})
    async with db.sessions() as session:
        row = await session.scalar(select(AuditLog).where(AuditLog.action == "device.enroll_code_issued"))
    assert row is not None
    assert (row.actor_id, row.ip, row.target) == (family.parent_id, PARENT_IP, f"child:{family.child_id}")
    assert row.new_value is not None and row.new_value["consent_version"] == CONSENT_VERSION
    code = response.json()["code"]
    assert code not in repr(row.new_value) and code.replace("-", "") not in repr(events)


async def test_f4_5_enroll_code_for_other_parents_child_is_404(
    call: Call, login: ParentLogin, seed: Seed, db: Database
) -> None:
    stranger = await seed()
    for child_id in (stranger.child_id, uuid.uuid4()):
        response = await _issue(call, login, {"child_id": str(child_id), "consent_version": CONSENT_VERSION})
        _assert_problem(response, 404, "not_found")
    assert await _codes(db) == 0


# Computed label of the T-040 text, before the daily_rollup row (T-041): a parent who saw only that
# text must see the new one first.
T040_CONSENT_LABEL = "e5d02703a95bd879"  # pragma: allowlist secret (public PRIVACY.md label)


@pytest.mark.parametrize("version", ["2026-01-01", "2026-12-20", T040_CONSENT_LABEL])  # old date labels too
async def test_f4_5_outdated_consent_is_409(
    call: Call, family: Family, login: ParentLogin, db: Database, version: str
) -> None:
    response = await _issue(call, login, {"child_id": str(family.child_id), "consent_version": version})
    _assert_problem(response, 409, "consent_outdated")
    assert await _codes(db) == 0


@pytest.mark.parametrize(
    "body",
    [
        {"child_id": "not-a-uuid", "consent_version": CONSENT_VERSION},
        {"consent_version": CONSENT_VERSION},
        {"child_id": str(uuid.uuid4())},
        {"child_id": str(uuid.uuid4()), "consent_version": "x" * 33},
        {"child_id": str(uuid.uuid4()), "consent_version": CONSENT_VERSION, "parent_id": str(uuid.uuid4())},
    ],
)
async def test_f4_5_enroll_code_bad_input_is_422(call: Call, login: ParentLogin, body: dict[str, Any]) -> None:
    _assert_problem(await _issue(call, login, body), 422, "invalid_request")


async def test_f4_5_child_consent_is_checked_by_the_server(
    call: Call, family: Family, login: ParentLogin, seed: Seed, db: Database
) -> None:
    """T-123: no code without a real ``true``; another family's child is still 404 (no ownership leak)."""
    body = {"child_id": str(family.child_id), "consent_version": CONSENT_VERSION}
    missing = await call("POST", PATH, json=body, headers=login.headers(), peer=PARENT_IP)
    _assert_problem(missing, 422, "child_consent_required")
    _assert_problem(
        await _issue(call, login, {**body, "child_consent_confirmed": False}), 422, "child_consent_required"
    )
    for odd in ("true", 1, None):
        _assert_problem(await _issue(call, login, {**body, "child_consent_confirmed": odd}), 422, "invalid_request")
    foreign = {**body, "child_id": str((await seed()).child_id)}
    _assert_problem(await call("POST", PATH, json=foreign, headers=login.headers(), peer=PARENT_IP), 404, "not_found")
    assert await _codes(db) == 0


async def test_f4_5_enroll_code_needs_a_session_and_csrf(
    call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    body = {"child_id": str(family.child_id), "consent_version": CONSENT_VERSION}
    _assert_problem(await call("POST", PATH, json=body, peer=PARENT_IP), 401, "not_authenticated")
    _assert_problem(await _issue(call, login, body, csrf="wrong"), 403, "csrf_failed")
    assert await _codes(db) == 0
