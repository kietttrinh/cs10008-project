"""A `NamedPipeApi` made of Python threads, so the Windows server logic runs on any OS.

Calls block the calling thread exactly like the real ones and end when data arrives, the
client leaves or the abort signal is set.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from ogk_agent.ipc.pipe_server import PipeNameTaken
from ogk_agent.platform.ports import NamedPipeApi, PipePeer

_GUARD_SEC = 5.0  # a call that never ends fails the test instead of hanging it


@dataclass(eq=False)
class _Handle:
    """Stands for a pipe or a signal handle."""

    kind: str
    is_set: bool = False
    peer: PipePeer | None = None


class FakeNamedPipeApi(NamedPipeApi):
    """One pipe instance with a scripted client; counts calls so tests can check cleanup.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self, *, taken: bool = False) -> None:
        self.taken = taken
        self.fail_connect = False
        self.stall_writes = False
        self.open_handles: set[_Handle] = set()
        self.written: list[bytes] = []
        self.creates = self.disconnects = 0
        self.connect_calls = self.read_calls = self.write_calls = 0
        self.pending_calls = 0  # blocking calls that have not returned yet
        self._changed = threading.Condition()
        self._clients: deque[PipePeer | None] = deque()
        self._inbound = bytearray()
        self._client_gone = False

    # ------------------------------------------------------------- the client side

    def client_connect(self, session_id: int | None = 1, *, image_matches: bool = True) -> None:
        with self._changed:
            self._clients.append(PipePeer(session_id) if image_matches else None)
            self._changed.notify_all()

    def client_send(self, data: bytes) -> None:
        with self._changed:
            self._inbound += data
            self._changed.notify_all()

    def client_close(self) -> None:
        with self._changed:
            self._client_gone = True
            self._changed.notify_all()

    def wait_until(self, condition: Callable[[], bool]) -> None:
        """Block the calling thread until `condition` is true."""
        with self._changed:
            if not self._changed.wait_for(condition, _GUARD_SEC):
                raise AssertionError("fake_pipe_condition_timeout")

    # ------------------------------------------------------------- the port

    def create(self) -> object:
        if self.taken:
            raise PipeNameTaken
        self.creates += 1
        return self._open("pipe")

    def new_signal(self) -> object:
        return self._open("signal")

    def signal(self, signal: object) -> None:
        handle = self._handle(signal)
        with self._changed:
            handle.is_set = True
            self._changed.notify_all()

    def connect(self, pipe: object, abort: object) -> bool:
        handle, stop = self._handle(pipe), self._handle(abort)
        with self._changed:
            self.connect_calls += 1
            if self.fail_connect:
                raise OSError("pipe_connect_failed")
            self._block(lambda: stop.is_set or bool(self._clients))
            if stop.is_set:
                return False
            handle.peer = self._clients.popleft()
            self._client_gone = False
            return True

    def read(self, pipe: object, size: int, abort: object) -> bytes | None:
        self._handle(pipe)
        stop = self._handle(abort)
        with self._changed:
            self.read_calls += 1
            self._block(lambda: stop.is_set or bool(self._inbound) or self._client_gone)
            if stop.is_set or not self._inbound:
                return None
            piece = bytes(self._inbound[:size])
            del self._inbound[:size]
            return piece

    def write(self, pipe: object, data: bytes, abort: object) -> bool:
        self._handle(pipe)
        stop = self._handle(abort)
        with self._changed:
            self.write_calls += 1
            if self.stall_writes:
                self._block(lambda: stop.is_set)
            if stop.is_set or self._client_gone:
                return False
            self.written.append(data)
            return True

    def client_peer(self, pipe: object) -> PipePeer | None:
        return self._handle(pipe).peer

    def disconnect(self, pipe: object) -> None:
        self._handle(pipe).peer = None
        with self._changed:
            self.disconnects += 1
            self._inbound.clear()
            self._changed.notify_all()

    def close(self, handle: object) -> None:
        self.open_handles.remove(self._handle(handle))

    # ------------------------------------------------------------- helpers

    def _open(self, kind: str) -> _Handle:
        handle = _Handle(kind)
        self.open_handles.add(handle)
        return handle

    def _handle(self, value: object) -> _Handle:
        """Using a closed handle is a bug the real API would answer with an error."""
        if not isinstance(value, _Handle) or value not in self.open_handles:
            raise AssertionError("fake_pipe_closed_handle")
        return value

    def _block(self, ready: Callable[[], bool]) -> None:
        """Wait (the condition is already held) and tell watchers that a call is blocked."""
        self.pending_calls += 1
        self._changed.notify_all()
        try:
            if not self._changed.wait_for(ready, _GUARD_SEC):
                raise AssertionError("fake_pipe_call_timeout")
        finally:
            self.pending_calls -= 1
