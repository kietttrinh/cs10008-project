"""The developer tray stand-in and the name squatter, on fakes.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from devkit import pipe_squat, tray_stub
from ogk_agent.platform.fake.foreground import FakeForegroundReader
from ogk_agent.platform.fake.lock import FakeLocker
from ogk_agent.platform.fake.pipe import FakePipeServer
from ogk_agent.platform.fake.pipe_client import FakePipeClient
from ogk_core.protocol import ipc

DECISION = ipc.DecisionView(
    kind="quota", subject="private.example", reason_code="quota_exhausted", category="", set_by="Parent"
)


class Rig:
    def __init__(self, *, max_locks: int | None = 2, send_unlock: bool = False, name: str | None = "game.EXE") -> None:
        self.client = FakePipeClient()
        self.desktop = FakeLocker()
        self.lines: list[str] = []
        self.stub = tray_stub.TrayStub(
            self.client,
            self.desktop,
            FakeForegroundReader(name),
            session_id=3,
            output=self.lines.append,
            max_locks=max_locks,
            send_unlock=send_unlock,
        )

    def receive(self, *messages: ipc.ServiceToTray) -> None:
        for message in messages:
            self.client.incoming += ipc.frame(message)


def test_nt1_stub_says_hello_first_then_reports_idle_time_and_the_exe_name_only() -> None:
    rig = Rig()
    rig.desktop.idle_sec = 7
    assert rig.stub.step(100.0)
    assert rig.client.sent_messages() == [
        ipc.Hello(session_id=3, tray_version="stub"),
        ipc.InputActivity(idle_sec=7),
        ipc.ForegroundApp(exe="game.exe"),
    ]


def test_nt1_stub_reports_once_per_second() -> None:
    rig = Rig()
    for now in (100.0, 100.5, 100.9, 101.0):
        rig.stub.step(now)
    assert [message.type for message in rig.client.sent_messages()] == [
        "hello",
        "input",
        "foreground",
        "input",
        "foreground",
    ]


@pytest.mark.parametrize("name", [None, "", "not-a-program", "C:\\Games\\game.exe"])
def test_nt1_stub_never_sends_anything_but_a_plain_exe_name(name: str | None) -> None:
    rig = Rig(name=name)
    rig.stub.step(100.0)
    assert [message.type for message in rig.client.sent_messages()] == ["hello", "input"]


def test_nt1_stub_sends_no_input_while_the_desktop_is_locked() -> None:
    rig = Rig()
    rig.desktop.idle_sec = None
    rig.stub.step(100.0)
    assert [message.type for message in rig.client.sent_messages()] == ["hello", "foreground"]


def test_nt4_stub_prints_codes_without_subjects_even_for_split_frames() -> None:
    rig = Rig()
    data = ipc.frame(ipc.ShowBlocked(decision=DECISION)) + ipc.frame(ipc.Warn(minutes_left=5))
    rig.client.incoming += data[:9]
    rig.stub.step(100.0)
    rig.client.incoming += data[9:]
    rig.stub.step(100.1)
    assert "tray_stub: received=blocked reason=quota_exhausted" in rig.lines
    assert "tray_stub: received=warn" in rig.lines
    assert all("private.example" not in line for line in rig.lines)


def test_f1_1_stub_locks_on_lock_now_up_to_the_limit() -> None:
    rig = Rig(max_locks=2)
    for _ in range(3):
        rig.receive(ipc.LockNow(decision=DECISION))
    rig.stub.step(100.0)
    assert rig.desktop.calls == 2
    assert "tray_stub: lock_skipped reason=demo_limit" in rig.lines


def test_f1_1_stub_does_not_lock_a_desktop_that_is_already_locked() -> None:
    rig = Rig()
    rig.desktop.idle_sec = None
    rig.receive(ipc.LockNow(decision=DECISION))
    rig.stub.step(100.0)
    assert rig.desktop.calls == 0


def test_f1_1_stub_acknowledges_the_lock_screen_with_its_generation() -> None:
    rig = Rig()
    rig.receive(ipc.ShowLockScreen(generation=4, decision=DECISION))
    rig.stub.step(100.0)
    assert rig.client.sent_messages()[-1] == ipc.LockScreenShown(generation=4)
    assert rig.desktop.calls == 0


def test_nt1_stub_can_send_a_home_made_unlock_to_show_that_it_is_ignored() -> None:
    rig = Rig(send_unlock=True)
    rig.stub.step(100.0)
    assert rig.client.sent_bodies()[1] == b'{"type":"unlock"}'
    assert "tray_stub: sent=unlock_attempt" in rig.lines


def test_nt1_stub_reconnects_and_says_hello_again_after_a_broken_pipe() -> None:
    rig = Rig()
    rig.client.available = False
    assert not rig.stub.step(100.0)
    rig.client.available = True
    assert rig.stub.step(101.0)
    rig.client.broken = True
    assert not rig.stub.step(102.0)
    rig.client.broken = False
    rig.client.sent.clear()
    assert rig.stub.step(103.0)
    assert rig.client.sent_messages()[0] == ipc.Hello(session_id=3, tray_version="stub")


@pytest.mark.parametrize("data", [(ipc.MAX_FRAME + 1).to_bytes(4, "big"), b"\x00\x00\x00\x02{}"])
def test_nt1_stub_survives_bad_data_from_the_server(data: bytes) -> None:
    rig = Rig()
    rig.client.incoming += data
    rig.stub.step(100.0)
    assert rig.stub.step(101.0)


def test_nt1_stub_run_stops_cleanly_on_ctrl_c() -> None:
    rig = Rig()

    def interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    assert tray_stub.run(rig.stub, clock=lambda: 100.0, sleep=interrupt) == 0
    assert rig.client.closed


def test_nt1_stub_allow_any_server_flag_prints_warning_and_passes_option(capsys: pytest.CaptureFixture[str]) -> None:
    rig = Rig()
    seen: dict[str, object] = {}

    def build(
        max_locks: int, send_unlock: bool, *, allow_any_server: bool = False, ask_today: bool = False
    ) -> tray_stub.TrayStub:
        assert not ask_today
        seen.update({"max_locks": max_locks, "send_unlock": send_unlock, "allow_any_server": allow_any_server})
        return rig.stub

    def interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    code = tray_stub.main(["--allow-any-server"], platform="win32", build_stub=build, sleep=interrupt)
    assert code == 0
    assert seen["allow_any_server"] is True
    assert "warning=pipe_owner_check_disabled" in capsys.readouterr().out


def test_nt1_stub_reports_untrusted_server_code() -> None:
    rig = Rig()

    def reject() -> bool:
        raise OSError("pipe_server_untrusted")

    rig.client.connect = reject  # type: ignore[method-assign]
    assert not rig.stub.step(100.0)
    assert rig.client.closed
    assert "tray_stub: refused code=pipe_server_untrusted" in rig.lines


@pytest.mark.parametrize("main", [tray_stub.main, pipe_squat.main], ids=["tray_stub", "pipe_squat"])
def test_nt1_devkit_pipe_tools_refuse_other_systems(main: object, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([], platform="darwin") == 2  # type: ignore[operator]
    assert "windows_only" in capsys.readouterr().out


async def test_nt1_squatter_is_refused_when_the_name_is_taken() -> None:
    lines: list[str] = []

    async def hold() -> None:
        raise AssertionError("nothing to hold")

    assert await pipe_squat.squat(FakePipeServer(taken=True), output=lines.append, hold=hold) == 1
    assert lines == ["pipe_squat: refused code=pipe_name_taken"]


async def test_nt1_squatter_holds_a_free_name_and_releases_it() -> None:
    server = FakePipeServer()
    held: list[bool] = []

    async def hold() -> None:
        held.append(server.running)

    assert await pipe_squat.squat(server, output=lambda _line: None, hold=hold) == 0
    assert held == [True]
    assert not server.running


def test_nt5_stub_asks_for_today_on_connect_and_every_thirty_seconds() -> None:
    client = FakePipeClient()
    stub = tray_stub.TrayStub(
        client,
        FakeLocker(),
        FakeForegroundReader("game.exe"),
        session_id=3,
        output=lambda _line: None,
        ask_today=True,
    )
    assert stub.step(100.0)
    assert client.sent_messages()[0] == ipc.Hello(session_id=3, tray_version="stub")
    query = ipc.QueryView(view="today")
    assert client.sent_messages().count(query) == 1
    assert stub.step(129.9)
    assert client.sent_messages().count(query) == 1
    assert stub.step(130.0)
    assert client.sent_messages().count(query) == 2
    stub.close()
    assert stub.step(131.0)
    assert client.sent_messages().count(query) == 3


def test_nt2_stub_prints_today_counts_and_seconds_without_program_names() -> None:
    rig = Rig()
    rig.receive(
        ipc.TodayReport(
            items=[
                ipc.TodayItem(subject="private.exe", category="games", seconds=7),
                ipc.TodayItem(subject="other.exe", category="", seconds=8),
            ]
        )
    )
    assert rig.stub.step(100.0)
    assert rig.lines == ["tray_stub: connected", "tray_stub: received=today items=2 seconds=15"]
    assert ipc.QueryView(view="today") not in rig.client.sent_messages()


def test_nt5_stub_ask_today_flag_reaches_the_factory() -> None:
    rig = Rig()
    seen: list[bool] = []

    def build(_max_locks: int, _send_unlock: bool, *, allow_any_server: bool, ask_today: bool) -> tray_stub.TrayStub:
        assert not allow_any_server
        seen.append(ask_today)
        return rig.stub

    def interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    assert tray_stub.main(["--ask-today"], platform="win32", build_stub=build, sleep=interrupt) == 0
    assert seen == [True]


def test_nt5_stub_asks_for_changes_on_connect_and_every_five_seconds() -> None:
    client = FakePipeClient()
    stub = tray_stub.TrayStub(
        client,
        FakeLocker(),
        FakeForegroundReader("game.exe"),
        session_id=3,
        output=lambda _line: None,
        ask_changes=True,
    )
    query = ipc.QueryView(view="changes")
    assert stub.step(100.0)
    assert client.sent_messages().count(query) == 1
    assert stub.step(104.9)
    assert client.sent_messages().count(query) == 1
    assert stub.step(105.0)
    assert client.sent_messages().count(query) == 2
    stub.close()
    assert stub.step(106.0)  # a new connection asks at once
    assert client.sent_messages().count(query) == 3
    assert ipc.QueryView(view="today") not in client.sent_messages()


def test_nt5_stub_does_not_ask_for_changes_by_default() -> None:
    rig = Rig()
    rig.stub.step(100.0)
    assert ipc.QueryView(view="changes") not in rig.client.sent_messages()


def test_nt5_stub_prints_changes_count_and_codes_without_names() -> None:
    rig = Rig()
    stamp = datetime(2026, 4, 15, 19, 30, tzinfo=UTC)
    items = [
        ipc.AuditItemView(ts=stamp, actor_display="Secret Parent", action_code=code, target="private.example")
        for code in ("policy.domain_blocked", "policy.quota_updated", "policy.first_applied")
    ]
    rig.receive(ipc.PolicyChanges(items=items), ipc.PolicyChanges(items=[]))
    assert rig.stub.step(100.0)
    assert rig.lines == [
        "tray_stub: connected",
        "tray_stub: received=changes items=3 first=policy.domain_blocked last=policy.first_applied",
        "tray_stub: received=changes items=0",
    ]
    assert all("private.example" not in line and "Secret" not in line for line in rig.lines)


def test_nt5_stub_ask_changes_flag_reaches_the_factory() -> None:
    rig = Rig()
    seen: list[bool] = []

    def build(
        _max_locks: int, _send_unlock: bool, *, allow_any_server: bool, ask_today: bool, ask_changes: bool
    ) -> tray_stub.TrayStub:
        assert not allow_any_server and not ask_today
        seen.append(ask_changes)
        return rig.stub

    def interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    assert tray_stub.main(["--ask-changes"], platform="win32", build_stub=build, sleep=interrupt) == 0
    assert seen == [True]
