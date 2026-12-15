"""Shared fixtures for the agent service tests.

Owner: SV-Client · Task: T-089
"""

import errno
import random
import socket
from collections.abc import Callable, Iterator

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


def udp_bind_error(host: str, port: int) -> OSError | None:
    """None if a UDP socket can bind this number now, else the "number taken or reserved" error.

    Any other error (for example EMFILE) is a real problem and is raised.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.bind((host, port))
    except OSError as error:
        if error.errno not in PORT_UNUSABLE:
            raise
        return error
    return None


_OS_PICKED_TRIES = 5
_RANDOM_TRIES = 200
_RANDOM_RANGE = (20_000, 48_000)  # below the dynamic range that the OS hands out to client sockets


def port_candidates() -> Iterator[int]:
    """Yield port numbers to try: 0 (the OS picks) a few times, then random numbers from a wide range.

    Asking the OS alone is not enough. On a Windows runner a block of numbers can be reserved for UDP
    only, and the OS may hand out the TCP numbers of that block one after the other, so every try lands
    in it (seen in CI). Random numbers from a wide range step out of such a block.

    Owner: SV-Client · Task: T-091
    """
    for _ in range(_OS_PICKED_TRIES):
        yield 0
    for _ in range(_RANDOM_TRIES):
        yield random.randint(*_RANDOM_RANGE)


@pytest.fixture
def port_candidates_factory() -> Callable[[], Iterator[int]]:
    """Let a test module use `port_candidates` (tests cannot import conftest under importlib mode).

    Owner: SV-Client · Task: T-091
    """
    return port_candidates


def hold_tcp_port_usable_by_udp(host: str) -> socket.socket:
    """Return a listening TCP socket whose port number a UDP socket could also bind.

    A DNS server binds UDP first and TCP second on the same number. Tests that want the TCP bind
    to fail hold the number with this socket. Windows keeps a separate list of excluded numbers per
    protocol, so a number UDP cannot use is replaced by the next candidate.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    last_error: OSError | None = None
    for candidate in port_candidates():
        holder = socket.socket(family, socket.SOCK_STREAM)
        try:
            holder.bind((host, candidate))
            holder.listen()
            udp_error = udp_bind_error(host, holder.getsockname()[1])
            if udp_error is None:
                return holder
            last_error = udp_error
        except OSError as error:
            if error.errno not in PORT_UNUSABLE:
                holder.close()
                raise
            last_error = error
        except BaseException:
            holder.close()
            raise
        holder.close()
    pytest.fail(f"no port number that both TCP and UDP can use (last error: {last_error})")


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
    except OSError as error:
        if error.errno not in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
            raise  # for example EMFILE is a real problem, not a missing IPv6 stack
        pytest.skip("::1 cannot be bound on this machine")
    with holder:
        yield holder.getsockname()[1]
