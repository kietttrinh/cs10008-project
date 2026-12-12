"""The shared port helpers must survive a long run of numbers that UDP cannot use.

On a Windows runner a block of port numbers can be reserved for UDP only, and the OS may hand out
the TCP numbers of that block one after the other. A helper that asks the OS a fixed number of times
can then fail every time (seen in CI), so it must also try numbers from a wider range.

Owner: SV-Client · Task: T-091
"""

import errno
import socket

import pytest

DENIED_UDP_BINDS = 40  # longer than the OS-picked tries, shorter than all tries


class Observed:
    """What the patched `bind` saw: how many UDP binds it refused and which fixed TCP numbers were tried.

    Owner: SV-Client · Task: T-091
    """

    def __init__(self) -> None:
        self.denied = 0
        self.tcp_fixed_numbers: list[int] = []


@pytest.fixture
def reserved_udp_numbers(monkeypatch: pytest.MonkeyPatch) -> Observed:
    """Make the first UDP binds on a fixed number fail like Windows does for a reserved number (10013)."""
    observed = Observed()
    real_bind = socket.socket.bind

    def bind(self: socket.socket, address: tuple[str, int]) -> None:
        if self.type == socket.SOCK_STREAM and address[1] != 0:
            observed.tcp_fixed_numbers.append(address[1])
        if self.type == socket.SOCK_DGRAM and address[1] != 0 and observed.denied < DENIED_UDP_BINDS:
            observed.denied += 1
            raise PermissionError(errno.EACCES, "simulated: port number reserved for another protocol")
        real_bind(self, address)

    monkeypatch.setattr(socket.socket, "bind", bind)
    return observed


def test_t091_busy_tcp_port_survives_a_long_run_of_reserved_numbers(
    reserved_udp_numbers: Observed, request: pytest.FixtureRequest
) -> None:
    # Ask for the fixture only now, so the patch above is certainly in place before it looks for a number.
    port = request.getfixturevalue("busy_tcp_port")
    assert reserved_udp_numbers.denied == DENIED_UDP_BINDS
    assert reserved_udp_numbers.tcp_fixed_numbers, "the helper must also try numbers other than the OS's pick"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", port))  # a usable number: UDP binds, and the fixture holds the TCP side
