"""parent_console: the parent's side of a demo against the real server's routes.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from devkit.parent_console import Console, ConsoleError, ParentSession, closed_now, main
from ogk_core.domain.schedule import Schedule

ORIGIN = "https://ogk.example"
CHILD = "00000000-0000-4000-8000-0000000000c1"
DEVICE = "00000000-0000-4000-8000-0000000000d1"


class FakeServer:
    """Checks what a browser would have to send, and answers like the real routes."""

    def __init__(self, *, polls_before_ack: int = 0, version: int = 4) -> None:
        self.version, self.polls_left = version, polls_before_ack
        self.result, self.code = "done", ""
        self.seen: list[tuple[str, str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login":
            return httpx.Response(200, text='<meta name="csrf-token" content="pre-token">')
        expected = "pre-token" if path in ("/api/v1/auth/login", "/api/v1/auth/session") else "session-token"
        if request.headers.get("X-CSRF-Token") != expected or request.headers.get("Origin") != ORIGIN:
            return httpx.Response(403, json={"code": "csrf_failed"})
        body = json.loads(request.content) if request.content else None
        self.seen.append((request.method, path, body))
        if path == "/api/v1/auth/session":
            return httpx.Response(200, json={"account_name": "Parent", "csrf_token": "session-token"})
        if path.endswith("/policy"):
            if body["base_version"] != self.version:
                return httpx.Response(409, json={"code": "policy_conflict", "current_version": self.version})
            return httpx.Response(200, json={"version": self.version + 1, "changed": True})
        if path.endswith("/commands"):
            return httpx.Response(202, json={"cmd_id": "c1"})
        if path.endswith("/commands/c1"):
            self.polls_left -= 1
            if self.polls_left >= 0:
                return httpx.Response(200, json={"status": "pending", "result": None, "code": None})
            return httpx.Response(200, json={"status": "acked", "result": self.result, "code": self.code})
        if path.endswith("/domains/911.example"):
            return httpx.Response(422, json={"code": "nt6_protected"})
        return httpx.Response(200, json={})


def _console(server: FakeServer) -> Console:
    client = httpx.Client(base_url=ORIGIN, transport=httpx.MockTransport(server))
    session = ParentSession(client)
    assert session.login("demo-parent@ogk.example", "a password") == "Parent"
    ticks = iter(range(1000))
    return Console(session, {"An": CHILD, "PC": DEVICE}, monotonic=lambda: float(next(ticks)), sleep=lambda _: None)


def test_quota_uses_the_version_the_server_names() -> None:
    server = FakeServer(version=7)
    assert '"version": 8' in _console(server).run("quota An 3 5 night")
    method, path, body = server.seen[-1]
    assert (method, path) == ("PUT", f"/api/v1/children/{CHILD}/policy")
    assert body["base_version"] == 7
    assert body["quota_min"] == {"weekday": 3, "weekend": 5}
    assert Schedule.from_b64(body["schedule"]["weekday"]) == Schedule.night_lock()


@pytest.mark.parametrize(("hour", "minute", "closed"), [(9, 10, (18, 19)), (23, 45, (47, 47))])
def test_f1_2_close_now_shuts_only_the_current_and_next_half_hour(
    hour: int, minute: int, closed: tuple[int, int]
) -> None:
    now = datetime(2026, 12, 26, hour, minute, tzinfo=UTC)
    grid = closed_now(now)
    shut = {(day, slot) for day in range(7) for slot in range(48) if not grid.is_open(day, slot)}
    assert shut == {(now.weekday(), slot) for slot in closed}


def test_send_waits_for_the_pc_and_prints_the_time() -> None:
    server = FakeServer(polls_before_ack=2)
    assert _console(server).run("send PC An add_minutes 15").startswith("add_minutes: done after ")
    posted = next(body for _, path, body in server.seen if path.endswith("/commands"))
    assert posted == {"child_id": CHILD, "kind": "add_minutes", "minutes": 15}


def test_send_shows_why_the_pc_refused() -> None:
    server = FakeServer()
    server.result, server.code = "rejected", "gate_closed"
    assert _console(server).run("send PC An lock").startswith("lock: rejected gate_closed after ")


def test_send_says_so_when_the_pc_never_answers() -> None:
    assert "no answer within 10 s" in _console(FakeServer(polls_before_ack=1000)).run("send PC An lock")


def test_a_refusal_shows_the_servers_code_and_bad_input_shows_help() -> None:
    console = _console(FakeServer())
    with pytest.raises(ConsoleError, match="HTTP 422 nt6_protected"):
        console.run("domain An 911.example social block")
    for line in ("quota An x 3", "quota An", "unknown An"):
        with pytest.raises(ConsoleError, match="type help"):
            console.run(line)


def test_decision_goes_to_the_childs_request() -> None:
    server = FakeServer()
    _console(server).run("decide An r1 approved")
    assert server.seen[-1] == ("POST", f"/api/v1/children/{CHILD}/requests/r1/decision", {"decision": "approved"})


def test_the_password_is_never_printed(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("OGK_DEMO_PASSWORD", "secret-for-this-test")
    argv = ["--url", ORIGIN, "--ca", "unused.pem", "--name", f"An={CHILD}", "report", "An"]
    assert main(argv, transport=httpx.MockTransport(FakeServer())) == 0
    assert main(["--url", ORIGIN, "--ca", "unused.pem", "nope"], transport=httpx.MockTransport(FakeServer())) == 1
    output = capsys.readouterr()
    assert "secret-for-this-test" not in output.out + output.err


def test_a_new_child_is_remembered_for_the_next_run(tmp_path: Path) -> None:
    names = tmp_path / "names.json"
    names.write_text(json.dumps({"An": CHILD}), encoding="utf-8")
    client = httpx.Client(
        base_url=ORIGIN, transport=httpx.MockTransport(lambda _: httpx.Response(201, json={"child_id": "c2"}))
    )
    Console(ParentSession(client), {}, names_file=names).run("create-child Minh 2017")
    assert json.loads(names.read_text(encoding="utf-8")) == {"An": CHILD, "Minh": "c2"}
