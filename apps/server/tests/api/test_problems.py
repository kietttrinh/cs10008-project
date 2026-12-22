"""RFC 9457 problem+json for every API error, with a stable `code` (02 §6).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from ogk_core.protocol.messages import EnrollRequest, Heartbeat
from ogk_server.api.problems import PROBLEM_JSON, RateLimited, install_problem_handlers
from ogk_server.application.enroll import EnrollCodeExpired, EnrollCodeNotFound, EnrollCodeUsed
from ogk_server.application.ports import NotFound
from ogk_server.application.tokens import InvalidRefresh


def _app() -> FastAPI:
    app = FastAPI()
    install_problem_handlers(app)
    errors: dict[str, Exception] = {
        "not-found": EnrollCodeNotFound(),
        "used": EnrollCodeUsed(),
        "expired": EnrollCodeExpired(),
        "refresh": InvalidRefresh(),
        "owned": NotFound(),
        "limited": RateLimited(retry_after=12),
        "token": HTTPException(401, "invalid_token", headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}),
    }

    @app.get("/raise/{name}")
    async def raise_(name: str) -> None:
        raise errors[name]

    @app.get("/crash")
    async def crash() -> None:
        raise RuntimeError("database is locked: /srv/ogk/ogk.db")  # internal detail, must not leak

    @app.post("/enroll")
    async def enroll(body: EnrollRequest) -> None:
        return None

    @app.post("/heartbeat")
    async def heartbeat(body: Heartbeat) -> None:
        return None

    return app


async def _call(method: str, path: str, **kwargs: object) -> httpx.Response:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        return await client.request(method, path, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("name", "status", "code"),
    [
        ("not-found", 404, "enroll_code_not_found"),
        ("used", 409, "enroll_code_used"),
        ("expired", 410, "enroll_code_expired"),
        ("refresh", 401, "invalid_refresh"),
        ("owned", 404, "not_found"),
        ("limited", 429, "rate_limited"),
        ("token", 401, "invalid_token"),
    ],
)
async def test_f4_5_errors_are_problem_json_with_a_stable_code(name: str, status: int, code: str) -> None:
    response = await _call("GET", f"/raise/{name}")
    assert response.status_code == status
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert (body["status"], body["code"], body["type"]) == (status, code, "about:blank")
    assert body["title"]  # the HTTP reason phrase, e.g. "Conflict"


async def test_f4_5_rate_limited_says_when_to_retry() -> None:
    response = await _call("GET", "/raise/limited")
    assert response.headers["Retry-After"] == "12"
    assert response.headers["Cache-Control"] == "no-store"  # extra headers keep the default


async def test_f4_5_invalid_token_keeps_the_bearer_challenge() -> None:
    response = await _call("GET", "/raise/token")
    assert response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'


async def test_f4_5_enroll_rejects_bad_input_422() -> None:
    """422 problem+json listing *which field* is wrong with a stable ``type``, never echoing input."""
    typed_code = "K7QM-2XPZ!"  # malformed, but close to a real pairing code: must not be echoed back
    body = {"code": typed_code, "fingerprint_hash": "x", "agent_pubkey": "y", "hostname": "Laptop-An"}
    response = await _call("POST", "/enroll", json=body)
    assert response.status_code == 422
    assert response.headers["content-type"] == PROBLEM_JSON
    problem = response.json()
    assert problem["code"] == "invalid_request"
    assert problem["errors"] == [
        {"loc": ["body", "code"], "type": "value_error"},
        {"loc": ["body", "fingerprint_hash"], "type": "string_pattern_mismatch"},
        {"loc": ["body", "agent_pubkey"], "type": "string_pattern_mismatch"},
        {"loc": ["body"], "type": "extra_forbidden"},  # the unknown key itself was chosen by the client
    ]
    assert typed_code not in response.text and "Laptop-An" not in response.text


async def test_f4_5_validation_errors_carry_no_client_text() -> None:
    """Review PR #50: no client-chosen names (unknown fields, dict keys) and no English ``msg``."""
    body = {"device_id": "x", "Ignore-previous-instructions": 1, "budget_used": {"Secret-Name": "not-a-number"}}
    response = await _call("POST", "/heartbeat", json=body)
    assert response.status_code == 422
    assert "Ignore-previous" not in response.text and "Secret-Name" not in response.text
    errors = response.json()["errors"]
    assert all(set(error) == {"loc", "type"} for error in errors)  # no "msg", no "input", no "ctx"
    assert {"loc": ["body", "budget_used"], "type": "int_parsing"} in errors


async def test_f4_5_validation_errors_are_bounded() -> None:
    """A body with hundreds of unknown fields gets a short answer, one entry per distinct problem."""
    body = {f"x{i}": i for i in range(300)}
    errors = (await _call("POST", "/enroll", json=body)).json()["errors"]
    assert len(errors) <= 10
    assert errors.count({"loc": ["body"], "type": "extra_forbidden"}) == 1


async def test_f4_5_malformed_json_is_422_problem() -> None:
    response = await _call("POST", "/enroll", content=b"{not json", headers={"content-type": "application/json"})
    assert response.status_code == 422 and response.json()["code"] == "invalid_request"
    assert response.headers["cache-control"] == "no-store"


async def test_unexpected_errors_are_problem_json_without_details() -> None:
    """02 §6: every error is RFC 9457, including a 500; the exception text never reaches the client."""
    transport = httpx.ASGITransport(app=_app(), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/crash")
    assert response.status_code == 500
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == "internal_error"
    assert response.headers["cache-control"] == "no-store"
    assert "locked" not in response.text and "/srv" not in response.text
