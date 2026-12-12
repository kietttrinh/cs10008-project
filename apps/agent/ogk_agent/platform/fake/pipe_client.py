"""A scripted `PipeClient` for tests of the developer tray stand-in.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from ogk_core.protocol import ipc

from ogk_agent.platform.ports import PipeClient


class FakePipeClient(PipeClient):
    """Records what was sent and hands out the bytes the test put into `incoming`.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self) -> None:
        self.available = True  # False: no service is listening
        self.broken = False  # True: every send and receive fails
        self.closed = False
        self.connects = 0
        self.sent: list[bytes] = []
        self.incoming = bytearray()

    def connect(self) -> bool:
        if not self.available:
            return False
        self.connects += 1
        self.closed = False
        return True

    def send(self, data: bytes) -> None:
        self._check()
        self.sent.append(data)

    def receive(self) -> bytes:
        self._check()
        data = bytes(self.incoming)
        self.incoming.clear()
        return data

    def close(self) -> None:
        self.closed = True

    def sent_bodies(self) -> list[bytes]:
        """The JSON body of every frame sent, without the 4-byte length."""
        return [frame[4:] for frame in self.sent]

    def sent_messages(self) -> list[ipc.TrayToService]:
        return [ipc.parse_from_tray(body) for body in self.sent_bodies()]

    def _check(self) -> None:
        if self.broken or self.closed:
            raise OSError("pipe_broken")
