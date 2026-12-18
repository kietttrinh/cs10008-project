"""PUT /api/v1/children/{child_id}/policy end to end: validation, ownership, conflict, rate limit, delivery.

Most tests override ``current_parent`` with an actor; the session, CSRF and ``Origin`` checks it
does since T-050 are tested in ``test_parent_session.py``.

Owner: SV-Server · Task: T-020, T-050
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI
from ogk_core.crypto.signing import SignatureRejected, verify
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import EnrollResponse, SignedEnvelope
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.policy_edit import PolicyEdit, default_policy_body, next_body
from ogk_server.application.ports import Actor
from ogk_server.auth.deps import current_parent
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Policy
from ogk_server.settings import Settings, load_server_keys
from sqlalchemy import func, select
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddPolicy, Family, Seed

    Call = Callable[..., Awaitable[httpx.Response]]

OPEN = Schedule.all_open()
NIGHT = Schedule.night_lock()
PARENT_IP = "198.51.100.20"


def _path(child_id: uuid.UUID | str) -> str:
    return f"/api/v1/children/{child_id}/policy"


def _body(base_version: int = 41, weekday: int = 90, weekend: int = 150, **overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "base_version": base_version,
        "quota_min": {"weekday": weekday, "weekend": weekend},
        "schedule": {"weekday": NIGHT.to_b64(), "weekend": NIGHT.to_b64()},
    }
    return body | overrides


def _login(app: FastAPI, actor: Actor) -> None:
    app.dependency_overrides[current_parent] = lambda: actor


async def _seed_v41(family: Family, add_policy: AddPolicy) -> None:
    body = next_body(
        default_policy_body(family.child_id),
        PolicyEdit(60, 120, OPEN, OPEN),
        policy_id=uuid.uuid4(),
        version=41,
        issued_at=datetime(2026, 12, 8, 9, 0, tzinfo=UTC),
        display="Bố",
    )
    await add_policy(family.child_id, 41, body=body, signature=b"s" * 64, kid="srv-2026-11")


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def _stored(db: Database) -> tuple[int, int]:
    """(policy rows, audit rows)."""
    async with db.sessions() as session:
        policies = await session.scalar(select(func.count()).select_from(Policy))
        audits = await session.scalar(select(func.count()).select_from(AuditLog))
    return policies or 0, audits or 0


@pytest.fixture
async def mother(app: FastAPI, family: Family) -> Family:
    """The family's parent is logged in, named "Mẹ"."""
    _login(app, Actor.parent(family.parent_id, display="Mẹ"))
    return family


# --- 200 -------------------------------------------------------------------------------------


async def test_f1_1_put_policy_publishes_the_next_version(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    response = await call("PUT", _path(mother.child_id), json=_body(), peer=PARENT_IP)
    assert response.status_code == 200, response.text
    assert response.json() == {"version": 42, "changed": True}
    async with db.sessions() as session:
        audits = list(await session.scalars(select(AuditLog).order_by(AuditLog.seq)))
    assert [a.action for a in audits] == ["policy.quota_updated", "policy.schedule_updated"]
    assert {a.ip for a in audits} == {PARENT_IP}  # the client address the server saw, not a body field


async def test_f1_1_put_policy_first_policy_with_base_version_0(call: Call, mother: Family) -> None:
    response = await call("PUT", _path(mother.child_id), json=_body(base_version=0))
    assert response.json() == {"version": 1, "changed": True}


async def test_f1_1_put_policy_same_settings_is_a_noop(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    same = _body(weekday=60, weekend=120, schedule={"weekday": OPEN.to_b64(), "weekend": OPEN.to_b64()})
    response = await call("PUT", _path(mother.child_id), json=same)
    assert response.status_code == 200 and response.json() == {"version": 41, "changed": False}
    assert await _stored(db) == (1, 0)


async def test_f1_1_put_policy_retry_after_a_lost_200_is_200_unchanged(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    """The browser never got the first 200 and sends the same body again, still with base_version 41."""
    await _seed_v41(mother, add_policy)
    first = await call("PUT", _path(mother.child_id), json=_body())
    retry = await call("PUT", _path(mother.child_id), json=_body())
    assert first.json() == {"version": 42, "changed": True}
    assert retry.status_code == 200 and retry.json() == {"version": 42, "changed": False}
    assert await _stored(db) == (2, 2)  # v41 + v42, and only the first save's two audit rows


# --- 401 / 404 / 409 -------------------------------------------------------------------------


async def test_f1_1_put_policy_without_session_is_401(call: Call, family: Family, db: Database) -> None:
    """Until T-050 the route is closed in every environment: no session can exist, so it is always 401."""
    response = await call("PUT", _path(family.child_id), json=_body(base_version=0))
    _assert_problem(response, 401, "not_authenticated")
    assert await _stored(db) == (0, 0)


async def test_f1_1_put_policy_unauthenticated_beats_invalid_body(call: Call, family: Family) -> None:
    _assert_problem(await call("PUT", _path(family.child_id), json={"junk": 1}), 401, "not_authenticated")


async def test_f1_1_publish_unknown_child_is_404(call: Call, mother: Family) -> None:
    _assert_problem(await call("PUT", _path(uuid.uuid4()), json=_body(base_version=0)), 404, "not_found")


async def test_f1_1_publish_other_parents_child_is_404(
    app: FastAPI, call: Call, family: Family, seed: Seed, add_policy: AddPolicy, db: Database
) -> None:
    stranger = await seed()
    await _seed_v41(family, add_policy)
    _login(app, Actor.parent(stranger.parent_id, display="Cô"))
    not_yours = await call("PUT", _path(family.child_id), json=_body())
    _assert_problem(not_yours, 404, "not_found")
    unknown = await call("PUT", _path(uuid.uuid4()), json=_body())
    assert not_yours.json() == unknown.json()  # indistinguishable (04 §5.5)
    assert await _stored(db) == (1, 0)


async def test_f1_1_publish_stale_base_version_is_409(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    response = await call("PUT", _path(mother.child_id), json=_body(base_version=40))
    _assert_problem(response, 409, "policy_conflict")
    assert response.json()["current_version"] == 41
    assert await _stored(db) == (1, 0)


# --- 422 -------------------------------------------------------------------------------------

BAD_BODIES = {
    "unknown field": _body() | {"note": "hi"},
    "unknown quota field": _body(quota_min={"weekday": 1, "weekend": 1, "holiday": 1}),
    "float base_version": _body(base_version=41.0),
    "string base_version": _body(base_version="41"),
    "bool base_version": _body(base_version=True),
    "negative base_version": _body(base_version=-1),
    "base_version over int32": _body(base_version=2**31),
    "float quota": _body(quota_min={"weekday": 90.5, "weekend": 150}),
    "string quota": _body(quota_min={"weekday": "90", "weekend": 150}),
    "quota over a day": _body(weekday=1441),
    "negative quota": _body(weekend=-1),
    "missing quota": _body(quota_min={"weekday": 90}),
    "missing schedule": {k: v for k, v in _body().items() if k != "schedule"},
    "short grid": _body(schedule={"weekday": NIGHT.to_b64()[:-1], "weekend": NIGHT.to_b64()}),
    "long grid": _body(schedule={"weekday": NIGHT.to_b64() + "A", "weekend": NIGHT.to_b64()}),
    "not base64": _body(schedule={"weekday": "!" * 56, "weekend": NIGHT.to_b64()}),
    "url-safe alphabet": _body(schedule={"weekday": "A" * 55 + "_", "weekend": NIGHT.to_b64()}),
    "grid is a number": _body(schedule={"weekday": 5, "weekend": NIGHT.to_b64()}),
    "not an object": ["base_version"],
}


@pytest.mark.parametrize("body", BAD_BODIES.values(), ids=BAD_BODIES.keys())
async def test_f1_2_put_policy_rejects_bad_input(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database, body: Any
) -> None:
    await _seed_v41(mother, add_policy)
    _assert_problem(await call("PUT", _path(mother.child_id), json=body), 422, "invalid_request")
    assert await _stored(db) == (1, 0)


async def test_f1_2_put_policy_422_does_not_echo_the_input(call: Call, mother: Family) -> None:
    junk = "do-not-echo-" + "x" * 44
    response = await call("PUT", _path(mother.child_id), json=_body(schedule={"weekday": junk, "weekend": junk}))
    assert response.status_code == 422
    assert "do-not-echo" not in response.text


async def test_f1_1_put_policy_rejects_a_child_id_that_is_not_a_uuid(call: Call, mother: Family, db: Database) -> None:
    _assert_problem(await call("PUT", _path("not-a-uuid"), json=_body(base_version=0)), 422, "invalid_request")
    assert await _stored(db) == (0, 0)


async def test_f1_1_put_policy_rejects_a_body_that_is_not_json(call: Call, mother: Family) -> None:
    response = await call(
        "PUT", _path(mother.child_id), content=b"{not json", headers={"content-type": "application/json"}
    )
    _assert_problem(response, 422, "invalid_request")


# --- 429 -------------------------------------------------------------------------------------


async def test_f1_1_put_policy_rate_limited(call: Call, family: Family) -> None:
    """300 parent-API requests per minute per IP before the session is checked (spec T-050 Q6); a
    logged-in parent then has their own 60/min per session (``test_parent_session.py``)."""
    statuses = [(await call("PUT", _path(family.child_id), json={}, peer=PARENT_IP)).status_code for _ in range(300)]
    assert set(statuses) == {401}
    limited = await call("PUT", _path(family.child_id), json={}, peer=PARENT_IP)
    _assert_problem(limited, 429, "rate_limited")
    assert int(limited.headers["Retry-After"]) >= 1
    assert (await call("PUT", _path(family.child_id), json={}, peer="198.51.100.21")).status_code == 401  # other IP


# --- end to end: parent → server → the child's PC --------------------------------------------


async def test_f4_3_contract_published_policy_verifies_and_parses(
    app: FastAPI, call: Call, mother: Family, add_policy: AddPolicy, issue_code: Callable[[Family], Awaitable[str]]
) -> None:
    """PUT → pair a device of the child → heartbeat shows v42 → GET /policy → verify with the pinned key → parse."""
    await _seed_v41(mother, add_policy)
    assert (await call("PUT", _path(mother.child_id), json=_body())).json()["version"] == 42

    enrolled = await call(
        "POST",
        "/api/v1/enroll",
        json={
            "code": await issue_code(mother),
            "fingerprint_hash": "ab" * 32,
            "agent_pubkey": base64.b64encode(b"k" * 32).decode(),
        },
    )
    assert enrolled.status_code == 201, enrolled.text
    enroll = EnrollResponse.model_validate_json(enrolled.content)
    headers = {"Authorization": f"Bearer {enroll.access_token}"}

    heartbeat = await call(
        "POST",
        "/api/v1/heartbeat",
        headers=headers,
        json={
            "device_id": str(enroll.device_id),
            "agent_version": "0.3.1",
            "policy_version": 0,
            "state": "IDLE",
            "used_today_sec": 0,
            "outbox_len": 0,
            "mono_uptime_sec": 5,
            "wall_clock_skew_sec": 0,
        },
    )
    assert heartbeat.json()["latest_policy_version"] == 42

    response = await call("GET", "/api/v1/policy", headers=headers)
    assert response.status_code == 200 and response.headers["ETag"] == '"v42"'
    envelope = SignedEnvelope.model_validate_json(response.content)
    pinned = {enroll.kid: Ed25519PublicKey.from_public_bytes(base64.b64decode(enroll.server_pubkey))}
    policy = parse_policy_body(verify(pinned, envelope))  # what the agent does with the key pinned at /enroll
    assert (policy.version, policy.child_id) == (42, str(enroll.child_id))
    assert (policy.quota_min_weekday, policy.quota_min_weekend) == (90, 150)
    assert policy.schedule_weekday == NIGHT and policy.schedule_weekend == NIGHT
    assert policy.set_by_display == "Mẹ"  # NT4: the child sees who set the rule


async def test_f1_1_concurrent_puts_one_wins_one_conflicts(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    first, second = await asyncio.gather(
        call("PUT", _path(mother.child_id), json=_body(weekday=90)),
        call("PUT", _path(mother.child_id), json=_body(weekday=95)),
    )
    assert sorted([first.status_code, second.status_code]) == [200, 409]
    async with db.sessions() as session:
        versions = sorted((await session.scalars(select(Policy.version))).all())
    assert versions == [41, 42]


# --- review T-020: gaps found by /sec-review ----------------------------------------------------


async def test_f4_2_nudge_failure_still_returns_200(
    app: FastAPI, call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    """Through the real route: a broken hub cannot turn a saved policy into an error."""

    class BrokenHub:
        async def policy_published(self, child_id: uuid.UUID, version: int) -> None:
            raise ConnectionError("hub is down")

    app.state.policy_nudger = BrokenHub()
    await _seed_v41(mother, add_policy)
    response = await call("PUT", _path(mother.child_id), json=_body())
    assert response.status_code == 200 and response.json() == {"version": 42, "changed": True}
    assert await _stored(db) == (2, 2)


async def test_f1_1_put_policy_logs_ids_only(call: Call, app: FastAPI, family: Family, add_policy: AddPolicy) -> None:
    """The route's own INFO line and the use case's lines: ids and outcome only (never rules, name or IP)."""
    _login(app, Actor.parent(family.parent_id, display="Mẹ Lan Private"))
    await _seed_v41(family, add_policy)
    with capture_logs() as logs:
        response = await call("PUT", _path(family.child_id), json=_body(), peer=PARENT_IP)
    assert response.status_code == 200
    published = [entry for entry in logs if entry["event"] == "policy_published"]
    assert published == [
        {
            "event": "policy_published",
            "log_level": "info",
            "child_id": str(family.child_id),
            "version": 42,
            "changed": True,
        }
    ]
    for hidden in ("Private", NIGHT.to_b64(), PARENT_IP, "quota"):
        assert hidden not in repr(logs)


async def test_f4_3_published_policy_is_signed_with_the_policy_key_not_the_token_key(
    app: FastAPI, call: Call, mother: Family, add_policy: AddPolicy, db: Database, settings: Settings
) -> None:
    """The wiring in main._wire, both ways: verifies with the pinned policy key, fails with the token key."""
    await _seed_v41(mother, add_policy)
    assert (await call("PUT", _path(mother.child_id), json=_body())).status_code == 200
    async with db.sessions() as session:
        row = (await session.scalars(select(Policy).where(Policy.version == 42))).one()
    envelope = SignedEnvelope(body=row.body, kid=row.kid, sig=base64.b64encode(row.signature).decode())
    keys = load_server_keys(settings)
    pinned = Ed25519PublicKey.from_public_bytes(base64.b64decode(app.state.server_pubkey))
    assert row.kid == keys.policy.kid == app.state.policy_kid
    assert verify({row.kid: pinned}, envelope) == row.body
    with pytest.raises(SignatureRejected, match="bad_signature"):
        verify({row.kid: keys.token.private.public_key()}, envelope)
