"""Windows only: keep a UDP listener reading when a client disappears.

Owner: SV-Client · Task: T-005
"""

from __future__ import annotations

import sys

# From the Windows header mstcpip.h: `_WSAIOW(IOC_VENDOR, 12)` and `_WSAIOW(IOC_VENDOR, 15)`.
_SIO_UDP_CONNRESET = 0x9800000C  # reports ICMP "port unreachable" (error 10054)
_SIO_UDP_NETRESET = 0x9800000F  # reports ICMP "time exceeded" (error 10052)


def ignore_port_unreachable(fileno: int) -> None:
    """Stop Windows from failing later reads of this socket because of an ICMP error report.

    When the DNS proxy answers a client that has already closed its socket, the client's side
    sends back ICMP "port unreachable". Windows then fails a RECEIVE on the listening socket
    with error 10054 (connection reset), although UDP has no connection, and asyncio stops
    reading that socket for good. One impatient program could switch the DNS filter off.
    The socket options below turn that report, and the similar "net reset" one, off. Other
    systems do not do this to an unconnected socket, so there is nothing to do there.

    Raises `OSError` when Windows refuses an option, so that the listener does not start in
    the fragile state.
    """
    if sys.platform != "win32":
        return
    for code in (_SIO_UDP_CONNRESET, _SIO_UDP_NETRESET):
        _switch_off(fileno, code)


def _switch_off(fileno: int, code: int) -> None:
    """Call `WSAIoctl(socket, code, FALSE)`; the signature is the one in winsock2.h."""
    if sys.platform != "win32":
        return
    import ctypes
    from ctypes import wintypes

    ws2 = ctypes.WinDLL("ws2_32", use_last_error=True)
    ws2.WSAIoctl.argtypes = [
        ctypes.c_size_t,  # SOCKET
        wintypes.DWORD,  # control code
        ctypes.c_void_p,  # input buffer
        wintypes.DWORD,
        ctypes.c_void_p,  # output buffer (none)
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),  # bytes returned
        ctypes.c_void_p,  # overlapped (none)
        ctypes.c_void_p,  # completion routine (none)
    ]
    ws2.WSAIoctl.restype = ctypes.c_int
    enabled, returned = wintypes.BOOL(False), wintypes.DWORD(0)
    size = ctypes.sizeof(enabled)
    if ws2.WSAIoctl(fileno, code, ctypes.byref(enabled), size, None, 0, ctypes.byref(returned), None, None):
        raise OSError(f"udp_option_failed:{ctypes.get_last_error()}")
