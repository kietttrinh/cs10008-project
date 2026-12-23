"""``POST /api/v1/requests``: 201 on create, 200 with the stored state on a repeat, refusals as problem bodies.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import json
import uuid
from typing import TYPE_CHECKING, Any

from ogk_server.api.problems import PROBLEM_JSON

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, Seed
    from fastapi import FastAPI

    Call = Callable[..., Awaitable[httpx.Response]]


def _more_time(family: Family, **changes: Any) -> dict[str, Any]:
    body = {"eid": str(uuid.uuid4()), "child_id": str(family.child_id), "kind": "more_time", "minutes": 15}
    return {**body, "reason": "homework", **changes}


async def _post(call: Call, app: FastAPI, device_id: uuid.UUID, body: dict[str, Any] | bytes) -> httpx.Response:
    headers = {"Authorization": f"Bearer {app.state.tokens.issue_access(device_id)}"}
    if isinstance(body, bytes):
        headers["Content-Type"] = "application/json"
        return await call("POST", "/api/v1/requests", content=body, headers=headers)
    return await call("POST", "/api/v1/requests", json=body, headers=headers)


async def test_nt3_post_request_201_then_200(app: FastAPI, call: Call, family: Family) -> None:
    body = _more_time(family)
    first = await _post(call, app, family.device_id, body)
    assert (first.status_code, first.json()) == (201, {"status": "pending"})
    again = await _post(call, app, family.device_id, body)
    assert (again.status_code, again.json()) == (200, {"status": "pending"})


async def test_nt3_post_request_takes_the_agents_exact_bytes(app: FastAPI, call: Call, family: Family) -> None:
    """T-100 ``request_body``: compact JSON, the unused fields left out."""
    raw = json.dumps(
        {"eid": str(uuid.uuid4()), "child_id": str(family.child_id), "kind": "wrong_block", "subject": "a.example"},
        separators=(",", ":"),
    ).encode()
    assert (await _post(call, app, family.device_id, raw)).status_code == 201


async def test_nt3_refusals_are_problem_json(app: FastAPI, call: Call, family: Family, seed: Seed) -> None:
    other = await seed()
    cases = [
        (_more_time(other), 404, "child_not_bound"),
        (_more_time(family, minutes=None), 422, "invalid_request"),
        (_more_time(family, subject="a.example"), 422, "invalid_request"),
    ]
    taken = _more_time(family)
    await _post(call, app, family.device_id, taken)
    cases += [
        ({**taken, "minutes": 30}, 409, "eid_conflict"),
        (_more_time(family), 409, "request_pending"),
    ]
    for body, status, code in cases:
        response = await _post(call, app, family.device_id, body)
        assert (response.status_code, response.json()["code"]) == (status, code), body
        assert response.headers["content-type"].startswith(PROBLEM_JSON)


async def test_nt3_post_request_needs_a_device_token(call: Call, family: Family) -> None:
    response = await call("POST", "/api/v1/requests", json=_more_time(family))
    assert response.status_code == 401


async def test_nt3_post_request_rate_limited(app: FastAPI, call: Call, family: Family) -> None:
    """Burst 6, then 1 every 10 s, per device; counted before the body is read (malformed bodies count)."""
    statuses = [(await _post(call, app, family.device_id, b"{")).status_code for _ in range(6)]
    assert statuses == [422] * 6
    limited = await _post(call, app, family.device_id, _more_time(family))
    assert limited.status_code == 429 and limited.json()["code"] == "rate_limited"
    assert int(limited.headers["Retry-After"]) == 10
