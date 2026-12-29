"""POST /api/v1/enroll end to end: real app, real lifespan, SQLite file, problem+json (F4.5).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import uuid
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from fastapi import FastAPI
from ogk_core.protocol.messages import EnrollResponse
from ogk_server.api.client_ip import client_ip
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.api.v1.agent import enroll_rate_limit, refresh_rate_limit
from ogk_server.application.enroll import CONSENT_VERSION, IssueEnrollCode
from ogk_server.application.ports import Actor
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.main import create_app
from ogk_server.settings import Settings, load_signing_key
from sqlalchemy import select, text
from structlog.testing import capture_logs

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family

AGENT_IP = "203.0.113.7"


# `settings`, `app` and `family` fixtures: tests/api/conftest.py.


async def _issue(db: Database, clock: FixedClock, family: Family) -> str:
    issued = await IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)(
        Actor.parent(family.parent_id), family.child_id, CONSENT_VERSION, None, child_consent=True
    )
    return issued.code


def _body(code: str, fingerprint: str = "f" * 64, **extra: Any) -> dict[str, Any]:
    return {"code": code, "fingerprint_hash": fingerprint, "agent_pubkey": base64.b64encode(b"k" * 32).decode()} | extra


async def _post(
    app: FastAPI, body: dict[str, Any], peer: str = AGENT_IP, headers: dict[str, str] | None = None
) -> httpx.Response:
    transport = httpx.ASGITransport(app=app, client=(peer, 50123))
    async with httpx.AsyncClient(transport=transport, base_url="http://ogk.test") as client:
        return await client.post("/api/v1/enroll", json=body, headers=headers)


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


# --- 201 -------------------------------------------------------------------------------------


async def test_f4_5_enroll_201_happy_path(
    app: FastAPI, db: Database, clock: FixedClock, settings: Settings, family: Family
) -> None:
    code = await _issue(db, clock, family)
    response = await _post(app, _body(code))
    assert response.status_code == 201 and response.headers["content-type"] == "application/json"
    body = response.json()
    assert set(body) == {
        "device_id", "child_id", "access_token", "access_expires_in", "refresh_token",
        "refresh_expires_in", "server_pubkey", "kid", "server_time",
    }  # fmt: skip
    assert body["child_id"] == str(family.child_id)
    assert body["server_time"] == "2026-11-29T09:15:02Z"  # UTC with Z: seeds the agent's trusted clock
    EnrollResponse.model_validate_json(response.content)  # the agent's strict parse accepts what we send
    policy_public = load_signing_key(settings.policy_key_file).public_key().public_bytes_raw()
    assert (body["server_pubkey"], body["kid"]) == (base64.b64encode(policy_public).decode(), "srv-2026-11")
    assert app.state.tokens.verify_access(body["access_token"]) == uuid.UUID(body["device_id"])


async def test_f4_5_enroll_pins_the_policy_key_not_the_token_key(
    app: FastAPI, db: Database, clock: FixedClock, settings: Settings, family: Family
) -> None:
    """The agent pins `server_pubkey` to verify policies: handing it the JWT key would break F4.3."""
    body = (await _post(app, _body(await _issue(db, clock, family)))).json()
    token_public = load_signing_key(settings.token_key_file).public_key().public_bytes_raw()
    assert body["server_pubkey"] != base64.b64encode(token_public).decode()


# --- 4xx problem+json ------------------------------------------------------------------------


async def test_f4_5_enroll_unknown_used_and_expired_codes(
    app: FastAPI, db: Database, clock: FixedClock, family: Family
) -> None:
    _assert_problem(await _post(app, _body("K7QM-2XPA")), 404, "enroll_code_not_found")
    code = await _issue(db, clock, family)
    assert (await _post(app, _body(code))).status_code == 201
    _assert_problem(await _post(app, _body(code, fingerprint="e" * 64)), 409, "enroll_code_used")
    stale = await _issue(db, clock, family)
    clock.advance(timedelta(minutes=10))
    _assert_problem(await _post(app, _body(stale, fingerprint="d" * 64)), 410, "enroll_code_expired")


async def test_f4_5_enroll_rejects_bad_input_and_writes_nothing(
    app: FastAPI, db: Database, clock: FixedClock, family: Family
) -> None:
    code = await _issue(db, clock, family)
    for body in (
        _body(code, hostname="Laptop-An"),  # unknown field (NT2: no hostname)
        _body(code, fingerprint="F" * 64),  # not lowercase hex
        _body(code) | {"agent_pubkey": base64.b64encode(b"k" * 31).decode()},  # not 32 bytes
    ):
        _assert_problem(await _post(app, body), 422, "invalid_request")
    async with db.sessions() as session:
        assert len((await session.scalars(select(Device))).all()) == 1  # only the seeded device
    assert (await _post(app, _body(code))).status_code == 201  # the code was not consumed


# --- 429 rate limit --------------------------------------------------------------------------


async def test_f4_5_enroll_rate_limited_after_5_per_minute(app: FastAPI, clock: FixedClock) -> None:
    """Brute force: 40-bit codes, 10 minutes, and at most 5 guesses per minute per IP."""
    for _ in range(5):
        _assert_problem(await _post(app, _body("K7QM-2XPA")), 404, "enroll_code_not_found")
    limited = await _post(app, _body("K7QM-2XPA"))
    _assert_problem(limited, 429, "rate_limited")
    assert limited.headers["Retry-After"] == "12"
    _assert_problem(await _post(app, _body("K7QM-2XPA"), peer="198.51.100.9"), 404, "enroll_code_not_found")
    clock.advance(timedelta(seconds=12))
    _assert_problem(await _post(app, _body("K7QM-2XPA")), 404, "enroll_code_not_found")


async def test_f4_5_malformed_requests_count_towards_the_limit(app: FastAPI) -> None:
    for _ in range(5):
        await _post(app, {"code": "!"})
    _assert_problem(await _post(app, _body("K7QM-2XPA")), 429, "rate_limited")


@pytest.mark.parametrize(
    ("content", "content_type"),
    [("{not json", "application/json"), ("", "application/json"), ("code=K7QM-2XPA", "text/plain")],
    ids=["invalid json", "empty body", "not json at all"],
)
async def test_f4_5_unparsable_bodies_count_towards_the_limit(app: FastAPI, content: str, content_type: str) -> None:
    """FastAPI rejects a body it cannot parse before any route dependency runs: the limit must come first."""
    transport = httpx.ASGITransport(app=app, client=(AGENT_IP, 50123))
    async with httpx.AsyncClient(transport=transport, base_url="http://ogk.test") as client:
        for _ in range(5):
            response = await client.post("/api/v1/enroll", content=content, headers={"content-type": content_type})
            assert response.status_code == 422, response.text
        limited = await client.post("/api/v1/enroll", content=content, headers={"content-type": content_type})
    _assert_problem(limited, 429, "rate_limited")
    assert limited.headers["Retry-After"] == "12"


async def test_f4_5_xff_ignored_from_untrusted_peer(app: FastAPI) -> None:
    """An untrusted client cannot choose a fresh 'IP' per request through X-Forwarded-For."""
    for i in range(5):
        await _post(app, _body("K7QM-2XPA"), headers={"X-Forwarded-For": f"10.0.0.{i}"})
    limited = await _post(app, _body("K7QM-2XPA"), headers={"X-Forwarded-For": "10.0.0.99"})
    _assert_problem(limited, 429, "rate_limited")


async def test_f4_5_behind_caddy_each_client_has_its_own_limit(
    app: FastAPI, db: Database, clock: FixedClock, family: Family
) -> None:
    """Through the trusted proxy (127.0.0.1) the real address counts and is the one audited."""
    for i in range(6):
        response = await _post(app, _body("K7QM-2XPA"), peer="127.0.0.1", headers={"X-Forwarded-For": f"10.0.0.{i}"})
        _assert_problem(response, 404, "enroll_code_not_found")
    code = await _issue(db, clock, family)
    assert (await _post(app, _body(code), peer="127.0.0.1", headers={"X-Forwarded-For": AGENT_IP})).status_code == 201
    async with db.sessions() as session:
        (consent,) = (await session.scalars(select(AuditLog).where(AuditLog.action == "consent_recorded"))).all()
    assert consent.ip == AGENT_IP


# --- secrets ---------------------------------------------------------------------------------


async def test_f4_5_no_plaintext_secrets_in_db(app: FastAPI, db: Database, clock: FixedClock, family: Family) -> None:
    """Scan every column of every table: the code and both tokens appear nowhere (only hashes)."""
    code = await _issue(db, clock, family)
    body = (await _post(app, _body(code))).json()
    secrets_ = {code, code.replace("-", ""), body["refresh_token"], body["access_token"]}
    rows: list[str] = []
    async with db.engine.connect() as conn:
        tables = (await conn.execute(text("SELECT name FROM sqlite_master WHERE type = 'table'"))).scalars().all()
        for table in tables:
            rows += [str(row) for row in await conn.execute(text(f'SELECT * FROM "{table}"'))]
    dump = " ".join(rows)
    assert "refresh_token" in tables and len(rows) > 5  # the scan really looked at the data
    assert all(secret not in dump for secret in secrets_)


async def test_f4_5_no_secret_in_logs(
    app: FastAPI, db: Database, clock: FixedClock, family: Family, caplog: pytest.LogCaptureFixture
) -> None:
    code = await _issue(db, clock, family)
    with capture_logs() as events:
        body = (await _post(app, _body(code))).json()
    assert [e["event"] for e in events] == ["device_enrolled"]
    assert events[0]["device_id"] == body["device_id"]
    logged = repr(events) + caplog.text
    assert all(s not in logged for s in (code, code.replace("-", ""), body["refresh_token"], body["access_token"]))


# --- health ----------------------------------------------------------------------------------


async def _get(app: FastAPI, path: str) -> httpx.Response:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://ogk.test") as client:
        return await client.get(path)


async def test_readyz_when_keys_and_database_are_up(app: FastAPI) -> None:
    response = await _get(app, "/readyz")
    assert response.status_code == 200 and response.json() == {"status": "ready"}


async def test_readyz_is_503_on_a_database_that_was_never_migrated(settings: Settings, tmp_path: Path) -> None:
    """Review PR #50: keys loaded and "SELECT 1" works on an empty file, yet every request would 500."""
    empty = settings.model_copy(update={"database_url": f"sqlite+aiosqlite:///{tmp_path / 'empty.db'}"})
    app = create_app(empty)
    async with app.router.lifespan_context(app):
        _assert_problem(await _get(app, "/readyz"), 503, "not_ready")


async def test_readyz_is_503_on_an_older_schema(app: FastAPI, db: Database) -> None:
    """The code was deployed but ``alembic upgrade head`` was forgotten."""
    async with db.sessions() as session, session.begin():
        await session.execute(text("UPDATE alembic_version SET version_num = '1d0761795a15'"))
    _assert_problem(await _get(app, "/readyz"), 503, "not_ready")


async def test_f6_readyz_body_is_fixed_when_a_worker_has_stopped(app: FastAPI) -> None:
    """The answer is public: it never says which part failed (T-124)."""
    app.state.workers["rollup"].cancel()
    await asyncio.wait({app.state.workers["rollup"]})
    response = await _get(app, "/readyz")
    _assert_problem(response, 503, "not_ready")
    assert "rollup" not in response.text


async def test_f6_readyz_when_optional_workers_are_off(settings: Settings, clock: FixedClock) -> None:
    names = ("policy_renewal_sec", "rollup_sec", "request_sweep_sec", "idle_sweep_sec", "retention_sec")
    app = create_app(settings.model_copy(update=dict.fromkeys(names, 0)), clock=clock)
    async with app.router.lifespan_context(app):
        assert set(app.state.workers) == {"socket_sweeper", "mail_jobs", "mail_rows"}
        assert (await _get(app, "/readyz")).status_code == 200


async def test_readyz_is_503_before_startup(settings: Settings) -> None:
    """02 §9: not ready until the keys are loaded and the database answers."""
    _assert_problem(await _get(create_app(settings), "/readyz"), 503, "not_ready")
    assert (await _get(create_app(settings), "/healthz")).status_code == 200  # alive anyway


async def test_f4_5_parallel_burst_cannot_exceed_the_limit(app: FastAPI) -> None:
    """20 requests at once from one IP: exactly 5 get through (the bucket is never raced)."""
    responses = await asyncio.gather(*(_post(app, _body("K7QM-2XPA")) for _ in range(20)))
    assert sorted(r.status_code for r in responses) == [404] * 5 + [429] * 15


def test_f4_5_rate_limit_dependencies_run_on_the_event_loop() -> None:
    """A sync dependency would run in FastAPI's threadpool, where the token bucket's dict is not safe."""
    assert inspect.iscoroutinefunction(enroll_rate_limit)
    assert inspect.iscoroutinefunction(refresh_rate_limit)
    assert inspect.iscoroutinefunction(client_ip)


@pytest.mark.parametrize("env", [None, "", "prod", "production", "staging", "DEV"])
@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"])
async def test_api_docs_are_off_unless_ogk_env_is_dev(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, path: str, env: str | None
) -> None:
    """05 §3.1: no route/schema listing of the agent API by default; a forgotten OGK_ENV must not open it."""
    if env is None:
        monkeypatch.delenv("OGK_ENV", raising=False)
    else:
        monkeypatch.setenv("OGK_ENV", env)
    assert (await _get(create_app(settings), path)).status_code == 404


async def test_api_schema_only_in_dev_and_no_swagger_page(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    """Swagger UI / ReDoc load scripts and fonts from a public CDN (forbidden list #3): never served."""
    monkeypatch.setenv("OGK_ENV", "dev")
    app = create_app(settings)
    assert (await _get(app, "/openapi.json")).status_code == 200
    for page in ("/docs", "/redoc"):
        response = await _get(app, page)
        assert response.status_code == 404
        assert "cdn" not in response.text.lower() and "https://" not in response.text
