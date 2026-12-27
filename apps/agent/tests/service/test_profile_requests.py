"""The running service adds a child that setup asked for (T-109 stage 2, F4.1).

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import time
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.profile_requests import (
    REQUEST_FILENAME,
    RESULT_FILENAME,
    ProfileHooks,
    ProfileRequests,
    write_request,
)
from ogk_agent.service.sync_api import SyncApi
from ogk_agent.store.profiles import ProfileStore
from ogk_agent.store.tokens import TokenStore
from ogk_core.domain.clock import TrustedTime
from structlog.testing import capture_logs

from apps.agent.tests.setup.test_pair import _server

_SID = "S-1-5-21-1-2-3-1002"
_CODE = "K7QM2XPA"
_DEVICE = str(uuid4())
_CHILD = str(uuid4())
_ID = "a" * 32


class _Service:
    """The module with a scripted server and recorded hooks."""

    def __init__(self, root: Path, reply: Callable[[httpx.Request], httpx.Response], **options: object) -> None:
        self.data = root
        self.posts: list[httpx.Request] = []
        self.order: list[str] = []
        self.on_disk_during_post: list[bool] = []
        self.profiles = ProfileStore(root / "profiles.json")
        self.pending: set[str] = set()

        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/token/refresh"):
                tokens = {"access_token": "a.b.c", "access_expires_in": 900, "refresh_token": "r" * 43}
                return httpx.Response(200, json={**tokens, "refresh_expires_in": 2592000})
            self.posts.append(request)
            self.on_disk_during_post.append((root / REQUEST_FILENAME).exists())
            return reply(request)

        secrets = FakeSecretStore()
        secrets.save("refresh_token", b"r" * 43)
        client = httpx.AsyncClient(transport=httpx.MockTransport(handle), base_url="https://ogk.test/api/v1/")
        hooks = ProfileHooks(
            add_child=lambda child: self.order.append(f"add:{self.profiles.child_of(_SID) == child}"),
            removal_pending=lambda: self.pending,
            refresh=lambda: self.order.append("refresh"),
            expect_more=self._expect_more,
        )
        clock = FakeClock()
        self.module = ProfileRequests(
            EventBus(),
            AgentContext(clock=clock, trusted_time=TrustedTime(clock), data_dir=root),
            api=SyncApi(client, TokenStore(secrets)),
            device_id=_DEVICE,
            profiles=self.profiles,
            hooks=hooks,
            **options,  # type: ignore[arg-type]
        )

    def _expect_more(self) -> Callable[[], None]:
        self.order.append("expect")
        return lambda: self.order.append("undo")

    async def handle(self) -> dict[str, object] | None:
        await self.module.poll_once()
        result = self.data / RESULT_FILENAME
        return json.loads(result.read_bytes()) if result.exists() else None

    async def ask(self) -> str:
        write_request(self.data, _ID, _SID, _CODE)
        answer = await self.handle()
        assert answer is not None and answer["id"] == _ID
        return str(answer["result"])


def _created(_: httpx.Request) -> httpx.Response:
    return httpx.Response(201, json={"child_id": _CHILD})


def _problem(status: int, code: str, **headers: str) -> Callable[[httpx.Request], httpx.Response]:
    return lambda _: httpx.Response(
        status, content=json.dumps({"code": code}), headers={"Content-Type": "application/problem+json", **headers}
    )


@pytest.mark.parametrize("status", [200, 201])
async def test_a_request_binds_the_account_and_opens_the_child(tmp_path: Path, status: int) -> None:
    service = _Service(tmp_path, lambda _: httpx.Response(status, json={"child_id": _CHILD}))
    with capture_logs() as logs:
        assert await service.ask() == "ok"
    (post,) = service.posts
    assert post.url.path == f"/api/v1/devices/{_DEVICE}/profiles"
    assert json.loads(post.content) == {"code": _CODE}
    assert service.on_disk_during_post == [False]
    assert service.profiles.child_of(_SID) == _CHILD
    assert service.order == ["expect", "add:True", "refresh"]
    assert not (tmp_path / REQUEST_FILENAME).exists()
    assert _CODE not in str(logs) and _SID not in str(logs) and _CHILD not in str(logs)
    assert _CODE not in (tmp_path / RESULT_FILENAME).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("reply", "result", "undone"),
    [
        (lambda _: httpx.Response(404, json={"detail": "Not Found"}), "not_supported", True),
        (lambda _: httpx.Response(404), "not_supported", True),
        (_problem(404, "enroll_code_not_found"), "code_not_found", True),
        (_problem(404, "device_not_found"), "server_error", False),
        (_problem(409, "enroll_code_used"), "code_used", True),
        (_problem(410, "enroll_code_expired"), "code_expired", True),
        (_problem(422, "invalid_request"), "code_malformed", True),
        (_problem(409, "device_idle"), "pair_first", True),
        (_problem(409, "profile_limit"), "profile_limit", False),  # three children exist there
        (_problem(429, "rate_limited", **{"Retry-After": "9"}), "too_many_tries", True),
        (lambda _: httpx.Response(429, content=b"x" * 40_000), "too_many_tries", True),
        (lambda _: httpx.Response(500, content=b"x" * 40_000), "server_error", False),
        (lambda _: httpx.Response(302, headers={"Location": "https://evil.test/"}), "server_error", False),
        (lambda _: httpx.Response(201, content=b"{}"), "outcome_unknown", False),
    ],
)
async def test_each_answer_has_its_code_and_one_post(
    tmp_path: Path, reply: Callable[[httpx.Request], httpx.Response], result: str, undone: bool
) -> None:
    service = _Service(tmp_path, reply)
    assert await service.ask() == result
    assert len(service.posts) == 1 and service.profiles.load() == {}
    assert ("undo" in service.order) is undone
    if result == "too_many_tries":
        seconds = json.loads((tmp_path / RESULT_FILENAME).read_bytes())["seconds"]
        assert seconds in (9, 60)


async def test_a_server_older_than_the_route_reads_as_not_supported(tmp_path: Path) -> None:
    """The real server answers an unknown route with a problem body too, so its code decides."""
    db, app, _clock = _server(tmp_path)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="https://ogk.test") as client:
                answer = await client.post(f"/api/v1/devices/{_DEVICE}/no-such-route", json={"code": _CODE})
    finally:
        await db.dispose()
    service = _Service(tmp_path, lambda _: answer)
    assert await service.ask() == "not_supported"


@pytest.mark.parametrize(
    ("error", "result"),
    [
        (httpx.ConnectError("x"), "unreachable"),
        (httpx.ReadError("x"), "outcome_unknown"),
        (ssl.SSLCertVerificationError("x"), "untrusted"),
    ],
)
async def test_a_lost_connection_is_never_posted_again(tmp_path: Path, error: Exception, result: str) -> None:
    def fail(_: httpx.Request) -> httpx.Response:
        if isinstance(error, ssl.SSLError):
            raise httpx.ConnectError("private") from error
        raise error

    service = _Service(tmp_path, fail)
    assert await service.ask() == result
    assert len(service.posts) == 1


async def test_a_slow_server_ends_as_outcome_unknown(tmp_path: Path) -> None:
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        return _created(request)

    service = _Service(tmp_path, slow, timeout_sec=0.2)  # type: ignore[arg-type]
    assert await service.ask() == "outcome_unknown"
    assert len(service.posts) == 1


async def test_a_rejected_access_token_is_replaced_and_one_401_means_pair_again(tmp_path: Path) -> None:
    service = _Service(tmp_path, lambda _: httpx.Response(401))
    assert await service.ask() == "pair_first"
    assert len(service.posts) == 2  # the server refused the token before reading the code


async def test_a_bound_account_is_refused_without_a_call(tmp_path: Path) -> None:
    service = _Service(tmp_path, _created)
    service.profiles.bind(_SID, uuid4())
    assert await service.ask() == "account_mapped"
    assert service.posts == []


async def test_a_child_that_is_being_removed_is_not_bound(tmp_path: Path) -> None:
    service = _Service(tmp_path, _created)
    service.pending.add(_CHILD)
    assert await service.ask() == "server_error"
    assert service.profiles.load() == {}


async def test_the_local_cap_of_three_is_reported(tmp_path: Path) -> None:
    service = _Service(tmp_path, _created)
    for number in range(3):
        service.profiles.bind(f"S-1-5-21-1-2-3-{2000 + number}", uuid4())
    assert await service.ask() == "profile_limit"
    assert len(service.profiles.children()) == 3
    assert "undo" not in service.order  # the server did bind him, so its map is still needed


@pytest.mark.parametrize("age", [121, -121], ids=["old", "from-the-future"])
async def test_a_stale_request_is_deleted_unused(tmp_path: Path, age: int) -> None:
    service = _Service(tmp_path, _created)
    write_request(tmp_path, _ID, _SID, _CODE)
    stamp = time.time() - age
    os.utime(tmp_path / REQUEST_FILENAME, (stamp, stamp))
    assert await service.handle() is None
    assert service.posts == [] and not (tmp_path / REQUEST_FILENAME).exists()


_BAD_SID = json.dumps({"id": _ID, "sid": "not-a-sid", "code": _CODE}).encode()


@pytest.mark.parametrize("raw", [b"{", b"[]", b'{"id": "x"}', b"x" * 9000, _BAD_SID])
async def test_a_damaged_request_is_deleted_without_a_call(tmp_path: Path, raw: bytes) -> None:
    service = _Service(tmp_path, _created)
    (tmp_path / REQUEST_FILENAME).write_bytes(raw)
    assert await service.handle() is None
    assert service.posts == [] and not (tmp_path / REQUEST_FILENAME).exists()


async def test_an_abandoned_temporary_request_is_removed(tmp_path: Path) -> None:
    service = _Service(tmp_path, _created)
    temporary = tmp_path / f"{REQUEST_FILENAME}.{'b' * 32}.tmp"
    temporary.write_text(_CODE, encoding="utf-8")
    stamp = time.time() - 121
    os.utime(temporary, (stamp, stamp))
    await service.module.poll_once()
    assert not temporary.exists()


async def test_no_request_means_no_network_and_the_loop_survives_a_fault(tmp_path: Path) -> None:
    turns: list[float] = []

    async def sleep(seconds: float) -> None:
        turns.append(seconds)
        if len(turns) == 1:
            (tmp_path / REQUEST_FILENAME).mkdir()  # reading a folder raises
        await asyncio.sleep(0.01)

    service = _Service(tmp_path, _created, sleep=sleep)
    await service.module.start()
    try:
        async with asyncio.timeout(2):
            while len(turns) < 3:  # noqa: ASYNC110 - waiting for the loop's own turns
                await asyncio.sleep(0.01)
        assert (await service.module.health()).ok
    finally:
        await service.module.stop()
        await service.module.stop()
    assert turns[0] == 2.0 and service.posts == []


async def test_an_old_result_file_is_removed(tmp_path: Path) -> None:
    service = _Service(tmp_path, _created)
    result = tmp_path / RESULT_FILENAME
    result.write_text("{}", encoding="utf-8")
    await service.module.poll_once()
    assert result.exists()  # setup may still be about to read it
    stamp = time.time() - 121
    os.utime(result, (stamp, stamp))
    await service.module.poll_once()
    assert not result.exists()
