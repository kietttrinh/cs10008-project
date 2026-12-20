"""GET /api/v1/policy end to end: signed envelope, ETag/If-None-Match/304, scoped to the token's child.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI
from ogk_core.crypto.signing import sign, verify
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import PolicyBody, SignedEnvelope
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.clock import FixedClock
from ogk_server.settings import Settings, load_server_keys
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddPolicy, Family, HoldWriteLock, Seed

    Call = Callable[..., Awaitable[httpx.Response]]


def _bearer(app: FastAPI, device_id: uuid.UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {app.state.tokens.issue_access(device_id)}"}


async def _get(call: Call, app: FastAPI, device_id: uuid.UUID, if_none_match: str | None = None) -> httpx.Response:
    headers = _bearer(app, device_id)
    if if_none_match is not None:
        headers["If-None-Match"] = if_none_match
    return await call("GET", "/api/v1/policy", headers=headers)


def _policy_body(child_id: uuid.UUID, version: int) -> dict[str, Any]:
    """A body the way T-020 will build it: through the shared ``PolicyBody`` model."""
    body = {
        "policy_id": str(uuid.uuid4()),
        "child_id": str(child_id),  # = str(EnrollResponse.child_id): lower-case, hyphenated
        "version": version,
        "issued_at": "2026-12-08T09:00:00Z",
        "expires_at": "2026-12-15T09:00:00Z",
        "tz": "Asia/Ho_Chi_Minh",
        "quota_min": {"weekday": 90, "weekend": 150},
        "schedule": {"weekday": Schedule.all_open().to_b64(), "weekend": Schedule.all_open().to_b64()},
        "budgets": [{"category": "games", "minutes": 45}],
        "apps": [{"sha256": "ab" * 32, "name": "game.exe", "category": "games", "verdict": "limit"}],
        "domains": [{"suffix": "game.example", "category": "games", "verdict": "limit"}],
        "category_verdicts": {"uncategorized": "allow"},
        "safesearch": "strict",
        "set_by": {"display": "Mẹ", "at": "2026-12-08T08:59:00Z"},  # non-ASCII on purpose: JCS is UTF-8
    }
    return PolicyBody.model_validate(body).model_dump(mode="json")


async def _publish(settings: Settings, add_policy: AddPolicy, child_id: uuid.UUID, version: int) -> None:
    """Sign with the server's real policy key and store the row, as T-020's PublishPolicy will."""
    key = load_server_keys(settings).policy
    envelope = sign(key.private, _policy_body(child_id, version), key.kid)
    await add_policy(child_id, version, body=envelope.body, signature=base64.b64decode(envelope.sig), kid=key.kid)


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


# --- 200 -------------------------------------------------------------------------------------


async def test_f4_6_policy_200_with_etag(
    app: FastAPI, call: Call, settings: Settings, family: Family, add_policy: AddPolicy
) -> None:
    for version in (1, 2):
        await _publish(settings, add_policy, family.child_id, version)
    response = await _get(call, app, family.device_id)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/json"
    assert response.headers["ETag"] == '"v2"'
    assert response.headers["Cache-Control"] == "no-cache"
    assert set(response.json()) == {"body", "alg", "kid", "sig"}
    envelope = SignedEnvelope.model_validate_json(response.content)
    assert (envelope.alg, envelope.kid, envelope.body["version"]) == ("Ed25519", app.state.policy_kid, 2)


async def test_f4_3_contract_served_policy_verifies_and_parses(
    app: FastAPI, call: Call, settings: Settings, family: Family, add_policy: AddPolicy
) -> None:
    """PolicyBody → sign → SQLite JSON column → HTTP → what the agent does: verify, then parse."""
    await _publish(settings, add_policy, family.child_id, 1)
    envelope = SignedEnvelope.model_validate_json((await _get(call, app, family.device_id)).content)
    pinned = {app.state.policy_kid: Ed25519PublicKey.from_public_bytes(base64.b64decode(app.state.server_pubkey))}
    policy = parse_policy_body(verify(pinned, envelope))  # the key the agent pinned at /enroll
    assert (policy.version, policy.child_id) == (1, str(family.child_id))


@pytest.mark.parametrize("header", ['"v1"', 'W/"v1"', '"v0", "v1"'], ids=["older", "older weak", "older list"])
async def test_f4_6_policy_newer_than_the_agent_copy_is_200(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy, header: str
) -> None:
    await add_policy(family.child_id, 1)
    await add_policy(family.child_id, 2)
    response = await _get(call, app, family.device_id, header)
    assert response.status_code == 200 and response.headers["ETag"] == '"v2"'


# --- 304 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("header", ['"v2"', 'W/"v2"', '"v1", "v2"', "*"], ids=["strong", "weak", "list", "star"])
async def test_f4_6_policy_304_when_the_agent_is_up_to_date(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy, header: str
) -> None:
    await add_policy(family.child_id, 1)
    await add_policy(family.child_id, 2)
    response = await _get(call, app, family.device_id, header)
    assert response.status_code == 304
    assert response.content == b""
    assert response.headers["ETag"] == '"v2"'
    assert response.headers["Cache-Control"] == "no-cache"


# --- 401 / 404 -------------------------------------------------------------------------------


async def test_f4_6_policy_404_when_the_child_has_none(app: FastAPI, call: Call, family: Family) -> None:
    _assert_problem(await _get(call, app, family.device_id), 404, "no_policy")


async def test_f4_6_policy_404_even_for_star(app: FastAPI, call: Call, family: Family) -> None:
    """``*`` matches only an existing representation (RFC 9110 §13.1.2): no policy is still 404."""
    _assert_problem(await _get(call, app, family.device_id, "*"), 404, "no_policy")


async def test_f4_6_policy_without_a_token_is_401(call: Call) -> None:
    _assert_problem(await call("GET", "/api/v1/policy"), 401, "invalid_token")


async def test_f4_6_policy_of_a_revoked_device_is_401(
    app: FastAPI, call: Call, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed(device_status="revoked")
    await add_policy(family.child_id, 1)
    _assert_problem(await _get(call, app, family.device_id), 401, "invalid_token")


async def test_f4_6_policy_unbound_child_404(
    app: FastAPI, call: Call, family: Family, seed: Seed, add_policy: AddPolicy
) -> None:
    """``child_id`` selects only among the device's own children; another family's child is a plain 404.

    The device and header hints are not read at all, and the answer is the one for "no policy".
    """
    other = await seed()
    await add_policy(family.child_id, 1)
    await add_policy(other.child_id, 5)
    response = await call(
        "GET",
        f"/api/v1/policy?child_id={other.child_id}&device_id={other.device_id}",
        headers=_bearer(app, family.device_id) | {"X-Child-Id": str(other.child_id)},
    )
    _assert_problem(response, 404, "no_policy")
    _assert_problem(
        await call("GET", f"/api/v1/policy?child_id={uuid.uuid4()}", headers=_bearer(app, family.device_id)),
        404,
        "no_policy",
    )


async def test_f4_6_policy_without_child_id_keeps_bare_etag(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy
) -> None:
    """The agent on main sends ``If-None-Match: "v<n>"`` and no ``child_id``: byte for byte revision 1."""
    await add_policy(family.child_id, 3)
    first = await _get(call, app, family.device_id)
    assert first.headers["ETag"] == '"v3"'
    assert (await _get(call, app, family.device_id, '"v3"')).status_code == 304


async def test_f4_6_policy_per_child_etag(app: FastAPI, call: Call, family: Family, add_policy: AddPolicy) -> None:
    await add_policy(family.child_id, 1)
    await add_policy(family.child_id, 2)
    ok = await call("GET", f"/api/v1/policy?child_id={family.child_id}", headers=_bearer(app, family.device_id))
    assert ok.status_code == 200 and ok.headers["ETag"] == f'"{family.child_id}:v2"'


@pytest.mark.parametrize("variant", ["{tag}", "W/{tag}", "*"], ids=["strong", "weak", "star"])
async def test_f4_6_policy_per_child_304(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy, variant: str
) -> None:
    await add_policy(family.child_id, 2)
    tag = f'"{family.child_id}:v2"'
    headers = _bearer(app, family.device_id) | {"If-None-Match": variant.format(tag=tag)}
    hit = await call("GET", f"/api/v1/policy?child_id={family.child_id}", headers=headers)
    assert hit.status_code == 304 and hit.headers["ETag"] == tag and hit.content == b""


async def test_f4_6_etag_forms_do_not_cross(app: FastAPI, call: Call, family: Family, add_policy: AddPolicy) -> None:
    await add_policy(family.child_id, 5)
    named = f"/api/v1/policy?child_id={family.child_id}"
    assert (
        await call("GET", named, headers=_bearer(app, family.device_id) | {"If-None-Match": '"v5"'})
    ).status_code == 200
    bare = await _get(call, app, family.device_id, f'"{family.child_id}:v5"')
    assert bare.status_code == 200 and bare.headers["ETag"] == '"v5"'


async def test_f4_6_policy_304_requires_binding(
    app: FastAPI, call: Call, family: Family, seed: Seed, add_policy: AddPolicy
) -> None:
    """An unbound child with a matching ``If-None-Match`` (even ``*``) is 404, never 304."""
    other = await seed()
    await add_policy(other.child_id, 5)
    url = f"/api/v1/policy?child_id={other.child_id}"
    for header in (f'"{other.child_id}:v5"', "*"):
        response = await call("GET", url, headers=_bearer(app, family.device_id) | {"If-None-Match": header})
        _assert_problem(response, 404, "no_policy")


@pytest.mark.parametrize("query", ["child_id=not-a-uuid", "child_id=", "child_id={cid}&child_id={cid}"])
async def test_f4_6_policy_child_id_malformed(app: FastAPI, call: Call, family: Family, query: str) -> None:
    response = await call(
        "GET", f"/api/v1/policy?{query.format(cid=family.child_id)}", headers=_bearer(app, family.device_id)
    )
    assert response.status_code == 422 and response.headers["content-type"] == PROBLEM_JSON


async def test_f4_6_policy_child_id_required_for_several_children(
    app: FastAPI, call: Call, family: Family, seed: Seed, add_policy: AddPolicy
) -> None:
    """Several bindings and no ``child_id``: 400. ``device_profile`` waits for T-094, so swap the shim."""
    from ogk_server.application.profiles import SingleChildBindings

    other = await seed()
    await add_policy(family.child_id, 1)

    class Two(SingleChildBindings):
        async def bound_children(self, device: Any) -> tuple[uuid.UUID, ...]:
            return (family.child_id, other.child_id)

    app.state.bindings = Two()
    _assert_problem(await _get(call, app, family.device_id), 400, "child_id_required")
    named = await call("GET", f"/api/v1/policy?child_id={family.child_id}", headers=_bearer(app, family.device_id))
    assert named.status_code == 200


# --- 429 -------------------------------------------------------------------------------------


async def test_f4_6_policy_rate_limited_per_device(
    app: FastAPI, call: Call, clock: FixedClock, family: Family, seed: Seed, add_policy: AddPolicy
) -> None:
    """Burst 3, 6/min (review T-012 sec #1): an agent only downloads after a heartbeat says "newer"."""
    other = await seed()
    for child_id in (family.child_id, other.child_id):
        await add_policy(child_id, 1)
    for _ in range(3):
        assert (await _get(call, app, family.device_id)).status_code == 200
    limited = await _get(call, app, family.device_id)
    _assert_problem(limited, 429, "rate_limited")
    assert limited.headers["Retry-After"] == "10"
    assert (await _get(call, app, other.device_id)).status_code == 200  # another device: its own bucket
    beat = {
        "device_id": str(family.device_id),
        "agent_version": "0.3.1",
        "policy_version": 1,
        "state": "ACTIVE",
        "used_today_sec": 0,
        "outbox_len": 0,
        "mono_uptime_sec": 1,
        "wall_clock_skew_sec": 0,
    }
    heartbeat = await call("POST", "/api/v1/heartbeat", json=beat, headers=_bearer(app, family.device_id))
    assert heartbeat.status_code == 200  # downloads never starve the heartbeat
    clock.advance(timedelta(seconds=10))
    assert (await _get(call, app, family.device_id, '"v1"')).status_code == 304


# --- Performance / logs ----------------------------------------------------------------------


async def test_f4_6_policy_does_not_wait_for_the_write_lock(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy, hold_write_lock: HoldWriteLock
) -> None:
    """Authentication (cache miss) and the policy read both use the read-only unit of work."""
    await add_policy(family.child_id, 1)
    async with hold_write_lock():
        response = await asyncio.wait_for(_get(call, app, family.device_id), 2.0)
    assert response.status_code == 200


@pytest.mark.parametrize("log_level", ["DEBUG"])
async def test_f4_6_policy_logs_ids_only(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy, caplog: pytest.LogCaptureFixture
) -> None:
    await add_policy(family.child_id, 1, body={"set_by": {"display": "secret-parent-name"}})
    with capture_logs() as events:
        await _get(call, app, family.device_id)
        await _get(call, app, family.device_id, '"v1"')
    assert [(e["event"], e["log_level"], e["status"], e["version"]) for e in events] == [
        ("policy_served", "debug", 200, 1),
        ("policy_served", "debug", 304, 1),
    ]
    assert "secret-parent-name" not in repr(events) + caplog.text
