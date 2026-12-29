"""Every event that agent modules send to each other through the EventBus.

Why one file: modules never call each other (they only publish and subscribe, see
docs/en/02 section 4.5). When each work package invented its own events, two branches would
add the same name twice and fight in a merge. Writing the whole list once, up front, keeps
the parallel branches apart.

These are AGENT-INTERNAL events. They are not the `UsageEvent` of `ogk_core.domain.events`
(the 7-field schema that leaves the PC) and not the messages of `ipc.py`. They never leave
the process, but they still follow the privacy rules: no field may carry a window title,
a file path or a full URL (NT2). Domains and exe names appear only where a rule needs
them to decide something.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:  # only for the type checker; avoids an import cycle at run time
    from ogk_core.domain.policy import Policy
    from ogk_core.protocol.ipc import RequestReason
    from ogk_core.protocol.messages import SignedEnvelope

# ---------------------------------------------------------------- policy


@dataclass(frozen=True, slots=True)
class PolicyReceived:
    """A signed policy arrived (from the local file at start, or from SyncClient)."""

    envelope: SignedEnvelope
    source: Literal["cache", "local_file", "server"]


@dataclass(frozen=True, slots=True)
class PolicyActivated:
    """The policy passed every check and is now the one in force. Published exactly once."""

    policy: Policy


@dataclass(frozen=True, slots=True)
class PolicyRejected:
    """A policy failed a check; the previous policy (or the safe default) keeps running."""

    code: Literal["bad_signature", "unknown_kid", "rollback", "wrong_child", "malformed", "expired_cache"]
    version: int | None  # the version that was refused, when it could be read
    # The bound child it was for; None when unknown. Not compared: it only scopes consumers.
    child_id: str | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class OfflineModeChanged:
    """The offline strategy switched mode; the tray tells the child (NT4)."""

    mode: Literal["normal", "degraded_safe"]


@dataclass(frozen=True, slots=True)
class ServerContact:
    """A heartbeat succeeded. `server_time` re-anchors trusted time."""

    server_time: datetime


# ---------------------------------------------------------------- session and power


@dataclass(frozen=True, slots=True)
class SessionChanged:
    """A Windows session signal (WTS_SESSION_*), already reduced to a small set of kinds."""

    kind: Literal["lock", "unlock", "logon", "logoff", "console_connect", "console_disconnect"]
    session_id: int


@dataclass(frozen=True, slots=True)
class PowerEvent:
    """PBT_APMSUSPEND / PBT_APMRESUMEAUTOMATIC."""

    kind: Literal["suspend", "resume"]


@dataclass(frozen=True, slots=True)
class ActiveProfileChanged:
    """Which child is at the console, published only when the answer changes (F4.1).

    Three outcomes; a consumer must not merge the last two:

    - `child_id` set, `resolved=True`: that child is at the PC; apply their rules and counters.
    - `child_id=None`, `resolved=True`: a confirmed unmapped account (the parent). Do not count,
      block, filter or ask for a tray.
    - `child_id=None`, `resolved=False`: unknown (no console session, failed lookup, damaged
      profile map). Pass through as well, but show a suspended state: a retry is running, and
      this is not proof that the parent is there.

    Locking the screen publishes nothing: the binding stays.

    Owner: SV-Client · Task: T-084
    """

    child_id: str | None
    resolved: bool


# ---------------------------------------------------------------- tray (NT1 gate)


@dataclass(frozen=True, slots=True)
class TrayConnected:
    """The tray said Hello on the pipe: a visible UI exists, so enforcement may start (NT1)."""

    session_id: int
    pid: int | None = None
    creation_time: int | None = None


@dataclass(frozen=True, slots=True)
class TrayLost:
    """The tray pipe closed or the tray stopped answering: enforcement must stop (NT1)."""

    session_id: int | None = None


@dataclass(frozen=True, slots=True)
class UserInput:
    """Idle seconds reported by the tray (a session-0 service cannot read input itself)."""

    idle_sec: int


@dataclass(frozen=True, slots=True)
class ChildRequested:
    """The child asked for more time or reported a wrong block in the tray (NT3).

    Only a request: nothing is granted until a signed command from a parent arrives.
    `subject` is an app name or a domain, and may be empty for a request about time.
    `reason` is the coded reason of a `more_time` request. `session_id` is the Windows session
    of the tray connection that sent it, taken from the OS and never from the tray (T-100).
    """

    kind: Literal["more_time", "wrong_block"]
    subject: str
    minutes: int
    reason: RequestReason | None = None
    session_id: int | None = None
    child_id: str | None = field(default=None, compare=False)  # the child at the console (T-084)


@dataclass(frozen=True, slots=True)
class RequestAnswered:
    """The service tells the tray what became of a child's request (module to tray bridge).

    The fields mirror `ipc.RequestUpdate`; the bridge turns this into that message. Only codes
    travel here: `reason_code` is a short machine code such as `unsent` or `rate_limited`,
    never a sentence. `session_id` is the tray session that should receive it (T-100).
    """

    request_id: str
    status: Literal["pending", "approved", "rejected"]
    kind: Literal["more_time", "wrong_block"] | None = None
    subject: str = ""
    minutes: int | None = None
    reason_code: str = ""
    session_id: int | None = None


@dataclass(frozen=True, slots=True)
class RequestOffered:
    """The tray bridge really queued a `RequestAnswered` for the tray of `session_id` (tray bridge to service).

    Only this proves a decision reached a tray; publishing the answer alone does not (the bridge
    drops it when no tray is connected or the session is another one). T-100.
    """

    request_id: str
    session_id: int


@dataclass(frozen=True, slots=True)
class ForegroundReported:
    """Forward only the executable name so AppGuard can look up its category."""

    exe_name: str


@dataclass(frozen=True, slots=True)
class ForegroundChanged:
    """The tray reported the foreground exe name only (NT2); `category` comes from the policy."""

    exe_name: str
    category: str


# ---------------------------------------------------------------- time and enforcement


@dataclass(frozen=True, slots=True)
class QuotaWarning:
    minutes_left: int
    child_id: str | None = field(default=None, compare=False)  # whose time it is (T-084)


@dataclass(frozen=True, slots=True)
class GraceStarted:
    seconds: int
    reason_code: str


@dataclass(frozen=True, slots=True)
class LockRequested:
    """The meter asks the tray to lock the screen. Never published while the gate is closed."""

    reason_code: Literal["quota_exhausted", "schedule_closed", "parent_lock", "degraded_night"]
    set_by: str
    child_id: str | None = field(default=None, compare=False)  # whose lock it is (T-084)


@dataclass(frozen=True, slots=True)
class UnlockGranted:
    """The parent lock or a closed slot was lifted, so the lock screen may clear.

    `source="command"`: a verified parent command did it (never the tray, never a local
    request). `source="new_day"`: the daily reset cleared an old parent lock, so no parent
    granted anything and the event recorder must not report an override (NT5). An explicit
    field keeps consumers from matching on the `cmd_id` text.
    """

    cmd_id: str
    source: Literal["command", "new_day"] = "command"
    child_id: str | None = field(default=None, compare=False)  # whose lock was lifted (T-084)


@dataclass(frozen=True, slots=True)
class LockShown:
    """The tray acknowledged displaying the lock overlay for `generation` in `session_id`."""

    generation: int
    session_id: int


@dataclass(frozen=True, slots=True)
class TrayUnavailable:
    """The tray could not be brought back in a known child session; enforcement stops (NT1).

    Published once per outage, whether or not a lock was active.
    """

    code: str


@dataclass(frozen=True, slots=True)
class ClockTamperDetected:
    skew_sec: int


@dataclass(frozen=True, slots=True)
class BudgetExhausted:
    """A category budget reached zero, so apps and domains of that category are blocked."""

    category: str
    child_id: str | None = field(default=None, compare=False)  # whose budget (T-084)


@dataclass(frozen=True, slots=True)
class BudgetsChanged:
    """The set of exhausted categories changed (DnsGuard rebuilds its rule trie from it)."""

    exhausted: frozenset[str]
    child_id: str | None = field(default=None, compare=False)  # whose budgets (T-084)


# ---------------------------------------------------------------- blocks and logging


@dataclass(frozen=True, slots=True)
class AppBlocked:
    exe_name: str
    category: str
    reason_code: str
    set_by: str
    # Whose rules blocked it, so a queued event is not recorded under the next child (T-084).
    child_id: str | None = field(default=None, compare=False)
    policy_id: str | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class DomainBlocked:
    domain: str  # eTLD+1 or the rule suffix, never a full URL
    category: str
    reason_code: str
    set_by: str
    child_id: str | None = field(default=None, compare=False)  # as in AppBlocked
    policy_id: str | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class CommandReceived:
    """A signed command passed verification (signature, expiry, one-time cmd_id).

    `kind` uses the names on the wire (docs/en/02 section 6), so nothing has to translate them.
    """

    cmd_id: str
    kind: Literal["lock", "unlock", "add_minutes", "refresh_policy", "purge"]
    params: dict[str, Any]
    child_id: str | None = field(default=None, compare=False)  # from the signed body (T-084)
    already_applied: bool = False  # Observers can hear about a direct command without applying it again.
    # The sending parent's name from the signed body (NT4); not in `repr`, so it cannot slip into a log line.
    actor_display: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class StatusChanged:
    """Something the heartbeat reports changed (flags such as `clock_tamper`, last policy error)."""

    flags: frozenset[str]
    last_policy_error: str | None
