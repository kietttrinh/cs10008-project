"""Fake for the UDP socket preparation of `platform/windows/udp_socket.py`.

Owner: SV-Client · Task: T-005
"""

from __future__ import annotations


class FakeUdpTuner:
    """Remembers which sockets it was asked to prepare."""

    def __init__(self) -> None:
        self.filenos: list[int] = []

    def __call__(self, fileno: int) -> None:
        self.filenos.append(fileno)
