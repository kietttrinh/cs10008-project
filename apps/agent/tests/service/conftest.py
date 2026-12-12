"""Shared fixtures for the agent service tests.

Owner: SV-Client · Task: T-089
"""

import errno
import socket
from collections.abc import Iterator

import pytest
from ogk_agent.service.dev_tray import flush_console_lines

# Errors that mean "this port number is taken or reserved", so another number is worth trying.
# Windows reports a number reserved for the other protocol as "access denied" (WSAEACCES, 10013).
PORT_UNUSABLE = (errno.EADDRINUSE, errno.EACCES)


@pytest.fixture(autouse=True)
def drain_dev_tray_console() -> Iterator[None]:
    """Make every queued dev tray line reach stdout before the next test starts.

    The dev tray writes through a helper thread so a paused Windows console cannot block the
    agent. A line queued near the end of one test could otherwise reach stdout during the next
    test and break its exact output check. This fixture is a barrier between tests only: a test
    that wants to read its own queued lines must call `flush_console_lines()` before reading.
    """
    yield
    assert flush_console_lines(), "the dev tray console did not drain within its timeout"


def udp_can_bind(host: str, port: int) -> bool:
    """True if a UDP socket can bind this number now; other errors (for example EMFILE) are raised."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.bind((host, port))
    except OSError as error:
        if error.errno not in PORT_UNUSABLE:
            raise
        return False
    return True


def hold_tcp_port_usable_by_udp(host: str) -> socket.socket:
    """Return a listening TCP socket whose port number a UDP socket could also bind.

    A DNS server binds UDP first and TCP second on the same number. Tests that want the TCP bind
    to fail hold the number with this socket. The OS picks the number for TCP, but Windows keeps a
    separate list of excluded numbers per protocol, so a number UDP cannot use is replaced.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for _ in range(20):
        holder = socket.socket(family, socket.SOCK_STREAM)
        try:
            holder.bind((host, 0))
            holder.listen()
            if udp_can_bind(host, holder.getsockname()[1]):
                return holder
        except BaseException:
            holder.close()
            raise
        holder.close()
    pytest.fail("no TCP port number that UDP can also use")


@pytest.fixture
def busy_tcp_port() -> Iterator[int]:
    """A 127.0.0.1 port held by a listening TCP socket, so a DNS server's TCP bind fails there."""
    with hold_tcp_port_usable_by_udp("127.0.0.1") as holder:
        yield holder.getsockname()[1]


@pytest.fixture
def busy_tcp_port_v6() -> Iterator[int]:
    """The same as `busy_tcp_port` on ::1; the test is skipped where ::1 cannot be bound."""
    try:
        holder = hold_tcp_port_usable_by_udp("::1")
    except OSError:
        pytest.skip("::1 cannot be bound on this machine")
    with holder:
        yield holder.getsockname()[1]
