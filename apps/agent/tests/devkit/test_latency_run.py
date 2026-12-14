"""latency_run: p50 and p99 of urgent commands, measured on the development server's clock.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from devkit import latency_run
from devkit.latency_run import main, percentile

ADMIN = "admin-token-for-tests"
START = datetime(2026, 10, 27, 9, 0, tzinfo=UTC)


class FakeDevServer:
    """Answers the two development routes. `delays_ms[i]` is how long command i takes; None is never."""

    def __init__(self, delays_ms: list[int | None], result: str = "done") -> None:
        self.delays_ms = delays_ms
        self.result = result
        self.posted: list[dict[str, Any]] = []
        self.acks: list[dict[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.headers.get("X-Dev-Token") != ADMIN:
            return httpx.Response(401)
        if request.url.path == "/dev/acks":
            return httpx.Response(200, json={"acks": self.acks})
        assert request.url.path == "/dev/commands"
        self.posted.append(json.loads(request.content))
        number = len(self.posted) - 1
        cmd_id = f"cmd-{number}"
        delay = self.delays_ms[number]
        if delay is not None:
            acked_at = (START + timedelta(milliseconds=delay)).isoformat().replace("+00:00", "Z")
            self.acks.append({"cmd_id": cmd_id, "result": self.result, "acked_at": acked_at})
        return httpx.Response(200, json={"body": {"cmd_id": cmd_id, "issued_at": START.isoformat()}})


def _run(server: FakeDevServer, *extra: str) -> int:
    argv = ["--token", ADMIN, "--count", str(len(server.delays_ms)), "--timeout", "0", *extra]
    return main(argv, transport=httpx.MockTransport(server))


@pytest.mark.parametrize(("percent", "expected"), [(50, 50), (99, 99), (100, 100), (1, 1)])
def test_f4_2_percentile_is_nearest_rank(percent: int, expected: int) -> None:
    assert percentile([float(value) for value in range(100, 0, -1)], percent) == expected


def test_f4_2_latency_report(capsys: pytest.CaptureFixture[str]) -> None:
    server = FakeDevServer([300, 100, 200])
    assert _run(server) == 0
    out = capsys.readouterr().out
    assert "sent=3 done=3 rejected=0 missing=0" in out
    assert "p50_ms=200 p99_ms=300" in out
    assert server.posted == [{"kind": "lock"}] * 3
    assert ADMIN not in out


def test_f4_2_missing_and_rejected_commands_fail_the_run(capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(FakeDevServer([100, None])) == 1
    assert "sent=2 done=1 rejected=0 missing=1" in capsys.readouterr().out
    assert _run(FakeDevServer([100], result="rejected")) == 1
    out = capsys.readouterr().out
    assert "sent=1 done=0 rejected=1 missing=0" in out
    assert "p50_ms" not in out  # a refusal is not a latency sample


def test_f4_2_minutes_and_device_are_sent_when_given() -> None:
    server = FakeDevServer([5])
    device = "0192f0c4-7a1e-4c3b-9a55-1f2e3d4c5b6a"
    assert _run(server, "--kind", "add_minutes", "--minutes", "15", "--device-id", device) == 0
    assert server.posted == [{"kind": "add_minutes", "minutes": 15, "device_id": device}]


def test_f4_2_server_error_prints_a_code_only(capsys: pytest.CaptureFixture[str]) -> None:
    server = FakeDevServer([1])
    argv = ["--token", "wrong-token", "--count", "1"]
    assert main(argv, transport=httpx.MockTransport(server)) == 2
    captured = capsys.readouterr()
    assert "dev_server_request_failed" in captured.err
    assert "wrong-token" not in captured.out + captured.err


def test_f4_2_token_may_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(latency_run.TOKEN_VARIABLE, ADMIN)
    server = FakeDevServer([1])
    assert main(["--count", "1"], transport=httpx.MockTransport(server)) == 0


@pytest.mark.parametrize("argv", [[], ["--token", ADMIN, "--count", "0"]])
def test_f4_2_bad_arguments_are_refused(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(latency_run.TOKEN_VARIABLE, raising=False)
    with pytest.raises(SystemExit):
        main(argv, transport=httpx.MockTransport(FakeDevServer([])))


def test_f4_2_a_real_run_needs_the_dev_ca(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--token", ADMIN])
    assert "--ca" in capsys.readouterr().err
