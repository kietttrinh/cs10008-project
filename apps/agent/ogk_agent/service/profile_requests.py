"""Add a child to a paired PC while the service keeps running (T-109 stage 2, F4.1).

Why the service does it: only the service may use the PC's refresh token, and it is the one
process that keeps DNS and enforcement alive. `setup add-child` (run by an Administrator)
drops one request file into the data folder, which only SYSTEM and Administrators can
open; this module answers with a result file that holds a short code and nothing secret.

The request holds the pairing code, so it is deleted BEFORE the server is called. The POST
is not repeated: the code works once, and an unknown outcome is reported as such.

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Awaitable, Callable, Collection
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import structlog
from ogk_core.protocol.messages import normalize_enroll_code

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.ports import SecretStoreError
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import InvalidResponse, Reply, SyncApi
from ogk_agent.setup.enroll import _PROBLEM_CODES, _transport_code
from ogk_agent.store.atomic import read_bytes_with_retry, write_bytes_atomic
from ogk_agent.store.profiles import (
    AccountAlreadyBoundError,
    ProfileLimitError,
    ProfileStore,
    _validate_sid,
)
from ogk_agent.store.tokens import AccessToken, RefreshUncertain, Unauthorized

log = structlog.get_logger()

REQUEST_FILENAME = "add_child.request.json"
RESULT_FILENAME = "add_child.result.json"
POLL_SEC = 2.0
STALE_SEC = 120.0
# Sign-in and POST together: the result must be on disk before setup stops waiting (45 s).
CALL_TIMEOUT_SEC = 35.0
_REQUEST_BYTES = 1024
_REPLY_BYTES = 2048
_ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")

RESULT_CODES = frozenset(
    {"ok", "account_mapped", "code_not_found", "code_used", "code_expired", "code_malformed", "too_many_tries",
     "profile_limit", "not_supported", "unreachable", "untrusted", "server_error", "outcome_unknown", "pair_first"}
)  # fmt: skip
# Answers that prove the server bound nothing.
# `profile_limit` is not one: it says the server already binds children this PC may not know.
_NOTHING_BOUND = RESULT_CODES - {"ok", "server_error", "outcome_unknown", "profile_limit"}


@dataclass(frozen=True, slots=True)
class ProfileRequest:
    """One checked request. The account and the code never show in a repr.

    Owner: SV-Client · Task: T-109
    """

    request_id: str
    sid: str = field(repr=False)
    code: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class Outcome:
    """The result code for setup, with the wait of a rate limit.

    Owner: SV-Client · Task: T-109
    """

    code: str
    seconds: int | None = None
    server_bound: bool = False  # the server accepted the code, whatever happened here afterwards


@dataclass(frozen=True, slots=True)
class ProfileHooks:
    """What the running service does around a new binding.

    Owner: SV-Client · Task: T-109
    """

    add_child: Callable[[str], None]  # open the child's policy slot
    removal_pending: Callable[[], Collection[str]]  # children whose removal is not finished
    refresh: Callable[[], None]  # look at the console account again and fetch policies
    expect_more: Callable[[], Callable[[], None]]  # keep the server's map coming; returns the undo


def write_request(data_dir: Path, request_id: str, sid: str, code: str) -> None:
    """Publish a request in one step, so the service never reads half of it.

    Owner: SV-Client · Task: T-109
    """
    body = {"id": request_id, "sid": sid, "code": code}
    write_bytes_atomic(data_dir / REQUEST_FILENAME, json.dumps(body).encode("utf-8"))


def read_result(data_dir: Path, request_id: str) -> Outcome | None:
    """The answer to this very request, or None while there is none.

    Owner: SV-Client · Task: T-109
    """
    try:
        body = json.loads(read_bytes_with_retry(data_dir / RESULT_FILENAME, limit=_REQUEST_BYTES))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(body, dict) or body.get("id") != request_id:
        return None
    code, seconds = body.get("result"), body.get("seconds")
    if not isinstance(code, str) or code not in RESULT_CODES:
        return None
    return Outcome(code, seconds if type(seconds) is int and seconds >= 0 else None)


def remove_request_files(data_dir: Path) -> None:
    """Delete the request, the result and any half-written copy of either.

    Owner: SV-Client · Task: T-109
    """
    for name in (REQUEST_FILENAME, RESULT_FILENAME):
        for path in (data_dir / name, *data_dir.glob(f"{name}.*.tmp")):
            with suppress(OSError):
                path.unlink(missing_ok=True)


def _parse_request(raw: bytes) -> ProfileRequest | None:
    """Accept only the three expected fields; anything else is not a request."""
    try:
        body: Any = json.loads(raw)
        if len(raw) > _REQUEST_BYTES or set(body) != {"id", "sid", "code"} or not _ID_RE.fullmatch(body["id"]):
            return None
        return ProfileRequest(body["id"], _validate_sid(body["sid"]), normalize_enroll_code(body["code"]))
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None


def _retry_seconds(value: str | None) -> int:
    text = (value or "").strip()
    return int(text) if len(text) <= 9 and text.isascii() and text.isdecimal() else 60


def _problem_code(reply: Reply) -> str | None:
    """The `code` of a problem body, or None when there is no such body."""
    if reply.content_type != "application/problem+json":
        return None
    try:
        body = json.loads(reply.body)
    except (ValueError, RecursionError):
        return None
    code = body.get("code") if isinstance(body, dict) else None
    return code if isinstance(code, str) else None


def _refusal(reply: Reply) -> Outcome:
    """Decide by the problem code, not by the status alone (spec §3b)."""
    code = _problem_code(reply)
    if reply.status == 429:
        return Outcome("too_many_tries", _retry_seconds(reply.retry_after))
    if reply.status == 404 and code in (None, "not_found"):
        return Outcome("not_supported")  # no such route: an older server says `not_found` in a problem body
    if reply.status == 409 and code == "profile_limit":
        return Outcome("profile_limit")
    if reply.status == 409 and code == "device_idle":
        return Outcome("pair_first")  # the server knows no child here any more: only a new pairing helps
    return Outcome(_PROBLEM_CODES.get(code or "", "server_error"))


def _bound_child(reply: Reply) -> str | None:
    try:
        return str(UUID(json.loads(reply.body)["child_id"]))
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None


class ProfileRequests(Module):
    """Poll for a request from setup; an absent file costs no network traffic.

    Owner: SV-Client · Task: T-109
    """

    name = "profile_requests"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        api: SyncApi,
        device_id: str,
        profiles: ProfileStore,
        hooks: ProfileHooks,
        wall: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
        timeout_sec: float = CALL_TIMEOUT_SEC,
    ) -> None:
        super().__init__(bus, ctx)
        self._api, self._device_id, self._profiles, self._hooks = api, device_id, profiles, hooks
        self._wall, self._sleep, self._timeout = wall, sleep, timeout_sec
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name=self.name)

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def health(self) -> HealthReport:
        return HealthReport(ok=self._task is not None and not self._task.done())

    async def _run(self) -> None:
        while True:
            try:
                await self.poll_once()
            except Exception as error:  # one bad file or disk fault must not end the loop
                log.warning("profile_request_failed", error_type=type(error).__name__)
            await self._sleep(POLL_SEC)

    async def poll_once(self) -> None:
        """Serve the request that is waiting, if there is one.

        Owner: SV-Client · Task: T-109
        """
        data_dir = self.ctx.data_dir
        self._drop_leftovers()
        request = self._take()
        if request is None:
            return
        outcome = await self._serve(request)
        body: dict[str, object] = {"id": request.request_id, "result": outcome.code}
        if outcome.seconds is not None:
            body["seconds"] = outcome.seconds
        write_bytes_atomic(data_dir / RESULT_FILENAME, json.dumps(body).encode("utf-8"))
        log.info("profile_request_done", code=outcome.code)

    def _drop_leftovers(self) -> None:
        """Delete what a stopped setup left: half-written requests and an answer nobody read."""
        data_dir = self.ctx.data_dir
        for path in (data_dir / RESULT_FILENAME, *data_dir.glob("add_child.*.tmp")):
            if self._is_stale(path):
                path.unlink(missing_ok=True)

    def _is_stale(self, path: Path) -> bool:
        """By modification time. A clock set back must not make an old file look new."""
        try:
            return abs(self._wall() - path.stat().st_mtime) > STALE_SEC
        except FileNotFoundError:
            return False

    def _take(self) -> ProfileRequest | None:
        """Read the request and delete it; if it cannot be deleted, nothing is sent."""
        path = self.ctx.data_dir / REQUEST_FILENAME
        if not path.exists():
            return None
        stale = self._is_stale(path)
        raw = b"" if stale else read_bytes_with_retry(path, limit=_REQUEST_BYTES)
        path.unlink(missing_ok=True)
        if stale:
            log.warning("profile_request_stale")
            return None
        return _parse_request(raw)

    async def _serve(self, request: ProfileRequest) -> Outcome:
        if self._profiles.child_of(request.sid) is not None:
            return Outcome("account_mapped")  # before the code is spent
        undo = self._hooks.expect_more()  # saved first: a cut after the POST must still be noticed
        outcome = await self._claim(request)
        if outcome.code in _NOTHING_BOUND and not outcome.server_bound:
            undo()
        return outcome

    async def _claim(self, request: ProfileRequest) -> Outcome:
        """Sign in, then POST once, both under one deadline."""
        deadline = asyncio.get_running_loop().time() + self._timeout
        try:
            async with asyncio.timeout_at(deadline):
                access = await self._api.access()
        except Unauthorized:
            return Outcome("pair_first")
        except (httpx.HTTPError, OSError, TimeoutError) as error:
            return Outcome("untrusted" if _transport_code(error) == "untrusted" else "unreachable")
        except (RefreshUncertain, InvalidResponse, SecretStoreError):
            return Outcome("server_error")
        try:
            async with asyncio.timeout_at(deadline):
                reply = await self._post(request.code, access)
            return self._bind(request.sid, reply)
        except Unauthorized:
            return Outcome("pair_first")
        except (httpx.RequestError, OSError) as error:
            return Outcome(_transport_code(error))
        except Exception as error:  # the server may have bound the child: never claim it did not
            log.warning("profile_request_unclear", error_type=type(error).__name__)
            return Outcome("outcome_unknown")

    async def _post(self, code: str, access: AccessToken) -> Reply:
        content = json.dumps({"code": code}).encode("utf-8")
        path = f"/devices/{self._device_id}/profiles"
        return await self._api.post_once(path, content, access=access, limit=_REPLY_BYTES)

    def _bind(self, sid: str, reply: Reply) -> Outcome:
        """No await in here: the map is read and written before anything else can run."""
        if reply.status not in (200, 201):
            return _refusal(reply)
        child_id = _bound_child(reply)
        if child_id is None:
            return Outcome("outcome_unknown")
        if child_id in self._hooks.removal_pending():
            return Outcome("server_error")  # the unfinished removal would wipe the new binding
        try:
            self._profiles.bind(sid, child_id)
        except ProfileLimitError:
            return Outcome("profile_limit", server_bound=True)
        except AccountAlreadyBoundError:
            return Outcome("account_mapped", server_bound=True)
        self._hooks.add_child(child_id)
        self._hooks.refresh()
        return Outcome("ok")
