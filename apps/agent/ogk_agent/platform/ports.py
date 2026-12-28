"""Ports: the small interfaces between agent modules and the operating system.

A module such as AppGuard or DnsConfigModule never calls Windows directly. It talks to
one of these interfaces, and two implementations exist for each: the real one in
`platform/windows/` and a fake in `platform/fake/` that tests (and macOS) use. That is
the Hexagonal rule of `docs/en/02_ARCHITECTURE.md` section 4.6 and the project rule
"Windows APIs only in `platform/windows/`, always with a fake".

The ports are deliberately thin: they read or change system state and nothing else.
The decisions (what to block, when to back up, when to restore) stay in the modules,
where they can be tested on any machine.

Owner: SV-Client · Tasks: T-030, T-031, T-052, T-079, T-083
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from threading import Event
from typing import Literal, Protocol

# ---------------------------------------------------------------- lock screen (T-079)


@dataclass(frozen=True, slots=True)
class LockScreenRequest:
    """What the lock overlay must show to the child.

    `generation` identifies this lock announcement so stale acknowledgements are ignored.
    `reason_code` and `set_by` are required by NT4 ("reason and who set the rule") so a lock
    screen can never be shown without an explanation.

    Owner: SV-Client · Task: T-079
    """

    generation: int
    reason_code: str
    set_by: str

    def __post_init__(self) -> None:
        if type(self.generation) is not int or self.generation < 1:
            raise ValueError("generation must be a positive int")
        if not self.reason_code.strip():
            raise ValueError("reason_code must not be empty (NT4)")
        if not self.set_by.strip():
            raise ValueError("set_by must not be empty (NT4)")


class LockPresenter(Protocol):
    """Displays or dismisses the lock overlay in the child's session.

    Owner: SV-Client · Task: T-079
    """

    async def show(self, request: LockScreenRequest) -> None:
        """Ask the user-session UI to display the lock screen for `request`."""

    async def clear(self, generation: int) -> None:
        """Ask the user-session UI to dismiss the lock screen up to `generation`."""


@dataclass(frozen=True, slots=True)
class LaunchResult:
    """Outcome of one launch call, with the identity of the tray started.

    Owner: SV-Client · Task: T-101
    """

    status: Literal["launched", "not_ready", "fault"]
    code: str
    pid: int | None = None
    creation_time: int | None = None


class TrayLauncher(Protocol):
    """Start and manage the pinned tray process.

    Owner: SV-Client · Task: T-101
    """

    async def launch_in_session(self, session_id: int, *, cancelled: Event | None = None) -> LaunchResult:
        """Launch the tray in the requested session."""

    async def is_running(self, pid: int) -> bool:
        """Check whether the pinned process is still alive."""

    async def terminate(self, pid: int) -> None:
        """End the process only after verifying its image and recorded identity."""


# ---------------------------------------------------------------- named pipe (T-015)


@dataclass(frozen=True, slots=True)
class PipePeer:
    """Identity captured from a connected client after its image was verified.

    Owner: SV-Client · Task: T-101
    """

    session_id: int | None
    pid: int | None = None
    creation_time: int | None = None


class NamedPipeApi(Protocol):
    """The blocking Win32 calls behind the pipe server. They run on worker threads.

    `connect`, `read` and `write` also wait for an "abort" signal: signalling it is the only
    way another thread ends them, which is what lets the server stop without leaving a
    thread or a handle behind.

    Owner: SV-Client · Task: T-015
    """

    def create(self) -> object:
        """Create the single pipe instance. Raise `PipeNameTaken` or `OSError`."""

    def new_signal(self) -> object:
        """A new abort signal that is not yet set."""

    def signal(self, signal: object) -> None:
        """Set the signal; every call waiting on it returns."""

    def connect(self, pipe: object, abort: object) -> bool:
        """Wait for a client. False when aborted; raise `OSError` when the call fails."""

    def read(self, pipe: object, size: int, abort: object) -> bytes | None:
        """Up to `size` bytes, or None when the client is gone or the call was aborted."""

    def write(self, pipe: object, data: bytes, abort: object) -> bool:
        """True only when all of `data` was written."""

    def client_peer(self, pipe: object) -> PipePeer | None:
        """Return the verified peer, or None when its identity cannot be trusted."""

    def disconnect(self, pipe: object) -> None:
        """Drop the client so the instance can be connected again. Never raises."""

    def close(self, handle: object) -> None:
        """Release a pipe or a signal."""


class PipeClient(Protocol):
    """The client end of the service pipe, as the developer tray stand-in uses it.

    Owner: SV-Client · Task: T-015
    """

    def connect(self) -> bool:
        """False while no service is listening or its only instance is in use."""

    def send(self, data: bytes) -> None:
        """Write the bytes. Raise `OSError` when the pipe is broken."""

    def receive(self) -> bytes:
        """The bytes waiting right now (possibly none). Raise `OSError` when broken."""

    def close(self) -> None:
        """Release the handle. Idempotent."""


class ForegroundReader(Protocol):
    """Which program is in front in the current session.

    Owner: SV-Client · Task: T-015
    """

    def exe_name(self) -> str | None:
        """The executable's FILE NAME only (NT2: never a path or a window title), or None."""


# ---------------------------------------------------------------- secrets (T-053)

_SECRET_NAME = re.compile(r"[a-z0-9_]{1,32}")


def check_secret_name(name: str) -> str:
    """Secret names are short fixed codes: they become file names, so nothing else is accepted."""
    if _SECRET_NAME.fullmatch(name) is None:
        raise ValueError("secret_name")
    return name


SecretErrorCode = Literal[
    "secret_too_large",
    "secret_encrypt_failed",
    "secret_decrypt_failed",
    "secret_read_failed",
    "secret_write_failed",
    "secret_delete_failed",
]


class SecretStoreError(Exception):
    """Raised when a secret cannot be read, written, deleted or decrypted.

    It lives next to the `SecretStore` port, not in the Windows adapter, so that `store/` and `modules/`
    can catch it without importing `platform/windows/` (the import contract). It carries only a fixed
    code, so neither a secret value nor a file path can leak into exception text or logs.

    Owner: SV-Client · Task: T-053
    """

    def __init__(self, code: SecretErrorCode) -> None:
        self.code = code
        super().__init__(code)

    def __repr__(self) -> str:
        return f"SecretStoreError({self.code!r})"


class SecretStore(Protocol):
    """Keeps small secrets (device key, refresh token) away from ordinary users.

    Implementations never log or print a value; errors are `SecretStoreError` and carry codes only.

    Owner: SV-Client · Task: T-053
    """

    def load(self, name: str) -> bytes | None:
        """Return the stored value, or None when there is none."""

    def save(self, name: str, value: bytes) -> None:
        """Store `value`, replacing any earlier one in a single step."""

    def delete(self, name: str) -> None:
        """Remove the value; removing a missing one is not an error."""


# ---------------------------------------------------------------- processes (T-030)


FileOwnerReader = Callable[[str], str | None]
"""Maps a file path to the owner's SID text (for example `S-1-5-18`), or None if unreadable."""


@dataclass(frozen=True, slots=True)
class ProcessStart:
    """A process that has just started (or is running now).

    `name` is the executable FILE NAME only, never a path or a command line (NT2).
    `create_time` (seconds, from the OS) together with `pid` identifies the process:
    Windows reuses PIDs, so a kill must always check both.

    `session_id` (the Windows session the process runs in) and `user` (its owner, as the OS
    prints it, for example `DOMAIN\\kid` or `NT AUTHORITY\\SYSTEM`) tell AppGuard WHOSE process
    this is. Both are optional: None means "could not be read" and the guard then leaves the
    process alone. The user name is never logged or sent anywhere (NT2).
    """

    pid: int
    name: str
    create_time: float
    session_id: int | None = None
    user: str | None = None


class ProcessMonitor(Protocol):
    """Reports process starts and can end a process safely.

    `kind` is `"wmi"` (event driven, preferred), `"poll"` (diff every 2 s, fallback) or
    `"fake"`. The module reports it as health detail `monitor=<kind>`.
    """

    kind: str

    async def start(self) -> None:
        """Begin watching. Raise if the monitor cannot work (the Supervisor then restarts it)."""

    async def stop(self) -> None:
        """Stop watching and release OS resources. Idempotent."""

    def events(self) -> AsyncIterator[ProcessStart]:
        """Yield each new process. Ends when the monitor stops."""

    def running(self) -> list[ProcessStart]:
        """Processes alive now (used to scan once when a policy or budget changes)."""

    def exe_path(self, pid: int, create_time: float) -> Path | None:
        """Full image path, or None if the process is gone, is not the same process
        (create time differs) or cannot be read."""

    def terminate(self, pid: int, create_time: float) -> bool:
        """End the process only if `pid` still has this `create_time`. True if it ended."""

    def healthy(self) -> bool:
        """False when the watching thread or subscription has died."""


class ProcessHandleError(Exception):
    """A process handle could not be opened, queried or used (gone, access denied ...)."""


class ProcessHandleApi(Protocol):
    """Thin view of the Windows process-handle calls used to end a process safely.

    A handle is bound to ONE process from the moment it is opened, so checking the creation
    time on the handle and then ending that same handle leaves no window for PID reuse.
    Every method raises `ProcessHandleError` on failure.
    """

    def open(self, pid: int) -> object:
        """Open the process for ending and for reading its creation time."""

    def creation_time(self, handle: object) -> float:
        """Creation time of the process behind the handle, in epoch seconds."""

    def terminate(self, handle: object) -> None:
        """End the process behind the handle."""

    def close(self, handle: object) -> None:
        """Release the handle."""


# ---------------------------------------------------------------- DNS settings (T-031)


class DohBackupError(ValueError):
    """The saved DoH policy snapshot cannot be trusted, so nothing is changed from it (a fixed code is the message)."""


DOH_BUSY_CODE = "doh_apply_busy"


class DohBusyError(RuntimeError):
    """Another `doh-apply` or `doh-restore` holds the writer lock; the message is the fixed code.

    Owner: SV-Client · Task: T-083
    """

    def __init__(self) -> None:
        super().__init__(DOH_BUSY_CODE)


class WriterLock(Protocol):
    """Allow one writer of the firewall rules and browser policies at a time.

    Owner: SV-Client · Task: T-083
    """

    def acquire(self) -> AbstractContextManager[None]:
        """Hold the lock for the `with` block, or raise `DohBusyError` at once if it is taken."""


@dataclass(frozen=True, slots=True)
class AdapterDns:
    """DNS client settings of one network adapter for one IP family."""

    index: int  # interface index (an int, never interpolated into a command as text)
    alias: str  # display name, for logs at DEBUG only
    family: Literal["ipv4", "ipv6"]
    up: bool
    dhcp: bool  # True: servers come from DHCP; False: set by hand
    servers: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ConnectedDns:
    """The resolvers one connected adapter has on record, found without a slow question to Windows.

    Owner: SV-Client · Task: T-116
    """

    guid: str  # adapter GUID, lower case, no braces
    static: tuple[str, ...]  # typed by hand (never our own loopback)
    dhcp: tuple[str, ...]  # given by the router


class SystemDnsConfigurator(Protocol):
    """Reads and writes the DNS client settings of the machine. No policy inside."""

    def adapters(self) -> list[AdapterDns]:
        """Every adapter and family, with its CURRENT settings."""

    def set_servers(self, index: int, family: Literal["ipv4", "ipv6"], servers: tuple[str, ...]) -> None:
        """Set a static server list on one adapter and family."""

    def reset_to_dhcp(self, index: int, family: Literal["ipv4", "ipv6"]) -> None:
        """Give the adapter back to DHCP for this family."""

    def dhcp_upstreams(self) -> list[str]:
        """DNS servers learned from DHCP (never loopback), IPv4 first."""

    def default_gateways(self) -> list[str]:
        """Default gateway addresses, the last-resort upstream."""

    def flush(self) -> None:
        """Flush the Windows DNS client cache."""


# ---------------------------------------------------------------- DoH blocking (T-052)


@dataclass(frozen=True, slots=True)
class DohEndpoint:
    """A known DNS-over-HTTPS provider: its host name and its addresses."""

    host: str
    ips: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DohStatus:
    """Summarize managed firewall rules and browser values without exposing their targets.

    Owner: SV-Client · Task: T-081
    """

    firewall_rules: int  # enabled rules that OGK owns (staged or stale disabled rules do not count)
    browser_policies: tuple[str, ...]  # names of the registry values OGK has set
    doh_rules: int = 0
    dot_rules: int = 0
    dns_rules: int = 0


type DotRuleStatus = Literal["ok", "mismatch", "missing"]


class DohBlocker(Protocol):
    """Closes the DNS-over-HTTPS side doors. Everything OGK creates is named `OGK ...`."""

    def apply(
        self, endpoints: Sequence[DohEndpoint], *, allow_proxy: bool = False, dot_server: str | None = None
    ) -> None:
        """Apply DNS protections with optional browser proxies and a strict DoT resolver.

        Owner: SV-Client · Tasks: T-081, T-082
        """

    def restore(self, *, clear_backup: bool = True) -> None:
        """Remove OGK block rules and put back the browser values saved by apply.

        When `clear_backup` is False, the saved policy snapshot stays on disk so an
        uninstaller can keep it until its deletion gate has passed.

        Owner: SV-Client · Tasks: T-081, T-060
        """

    @property
    def unrestored_policies(self) -> tuple[str, ...]:
        """Names of browser policies left untouched by the latest `restore()` because they changed.

        Owner: SV-Client · Task: T-060
        """

    def status(self) -> DohStatus: ...

    def dot_exemption_status(self, address: str | None) -> DotRuleStatus:
        """Compare the active 853 rules with the plan for this resolver (`None`: no exemption) without changing them.

        Owner: SV-Client · Task: T-082
        """


# ---------------------------------------------------------------- port 53 owner (T-031)


@dataclass(frozen=True, slots=True)
class PortOwner:
    protocol: Literal["udp", "tcp"]
    pid: int | None
    process: str | None  # image name only
    service: str | None  # Windows service name when the process hosts one


class PortOwnerProbe(Protocol):
    def owners_of(self, port: int) -> list[PortOwner]:
        """Who listens on this local port (both protocols). Empty list: nobody."""
