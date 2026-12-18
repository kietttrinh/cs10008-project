"""Verify the peer image only while its process handle is held.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

from collections import deque
from pathlib import PureWindowsPath

import pytest
from ogk_agent.platform.windows.pipe_api import Win32PipeApi

EXE = PureWindowsPath(r"C:\Program Files\OGK\ogk-tray\ogk-tray.exe")


class PeerCalls:
    def __init__(self, pid_again: int, image: str) -> None:
        self.pids = deque((20, pid_again))
        self.image_path = image
        self.opened = False
        self.closed = False
        self.images = 0

    def client_pid(self, pipe: object) -> int:
        pid = self.pids.popleft()
        assert self.opened == (len(self.pids) == 0)
        return pid

    def open_process(self, pid: int, access: int) -> object:
        assert (pid, access) == (20, 0x1000)
        self.opened = True
        return self

    def image(self, handle: object) -> str:
        assert handle is self and self.opened and not self.closed
        self.images += 1
        return self.image_path

    def session_of_pid(self, pid: int) -> int:
        assert pid == 20 and self.opened and not self.closed
        return 7

    def creation_time(self, handle: object) -> int:
        assert handle is self and self.opened and not self.closed
        return 100

    def close(self, handle: object) -> None:
        assert handle is self and self.opened and not self.closed
        self.closed = True


@pytest.mark.parametrize(
    ("pid_again", "image", "verified", "queries"),
    [(20, str(EXE).lower(), True, 1), (20, r"C:\Elsewhere\ogk-tray.exe", False, 1), (21, str(EXE), False, 0)],
)
def test_t101_holds_peer_handle_across_pid_recheck_and_image_query(
    pid_again: int, image: str, verified: bool, queries: int
) -> None:
    calls = PeerCalls(pid_again, image)
    api = Win32PipeApi(image_path=EXE, peer_calls=calls)
    peer = api.client_peer(object())
    assert (peer is not None) == verified
    if peer is not None:
        assert (peer.session_id, peer.pid) == (7, 20)
    assert calls.closed and calls.images == queries


def test_t101_missing_image_fails_closed_without_opening_process() -> None:
    calls = PeerCalls(20, str(EXE))
    assert Win32PipeApi(image_path=None, peer_calls=calls).client_peer(object()) is None
    assert not calls.opened
    assert list(calls.pids) == [20, 20]


def test_t101_pipe_peer_captures_creation_time_from_held_handle() -> None:
    class TimedPeerCalls(PeerCalls):
        def creation_time(self, handle: object) -> int:
            assert handle is self and self.opened and not self.closed
            return 123

    peer = Win32PipeApi(image_path=EXE, peer_calls=TimedPeerCalls(20, str(EXE))).client_peer(object())
    assert peer is not None and peer.creation_time == 123
