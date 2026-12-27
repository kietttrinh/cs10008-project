"""CommandVerifier: decides whether a signed urgent command may run (F4.2).

Like `PolicyVerifier` it never touches the bus. It also never records anything: the intake
records the id right before it publishes the command.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Literal

import structlog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.crypto.signing import SignatureRejected, verify
from ogk_core.domain.clock import TrustedTime
from ogk_core.protocol.messages import SignedEnvelope
from pydantic import ValidationError

from ogk_agent.modules.command_body import CommandBody
from ogk_agent.store.seen_commands import SeenCommands

log = structlog.get_logger()

MAX_LIFETIME = timedelta(hours=24)

CommandRejectCode = Literal[
    "bad_signature",
    "unknown_kid",
    "malformed",
    "wrong_device",
    "wrong_child",
    "time_unknown",
    "expired",
    "replay",
    "unknown_kind",
]


@dataclass(frozen=True, slots=True)
class CommandAccepted:
    """Every check passed. The id is not yet recorded.

    Owner: SV-Client · Task: T-045
    """

    command: CommandBody


@dataclass(frozen=True, slots=True)
class CommandRejected:
    """Refused. `cmd_id` is filled only for a signed command meant for this device.

    `report` is True when the server should be told. It stays False for a command that already
    ran (answering "rejected" would overwrite "done") and for `time_unknown` (the server should
    deliver the command again once the clock has synced).

    Owner: SV-Client · Task: T-045
    """

    code: CommandRejectCode
    cmd_id: str | None = None
    report: bool = False
    expired_grant: CommandBody | None = None


class CommandVerifier:
    """Checks in a fixed order: signature, shape, device, child, server time, expiry, replay, kind.

    Owner: SV-Client · Task: T-045
    """

    def __init__(
        self,
        pinned: dict[str, Ed25519PublicKey],
        *,
        device_id: str,
        trusted_time: TrustedTime,
        seen: SeenCommands,
        knows_kind: Callable[[str], bool],
        child_id: str | None = None,
        bound_children: Callable[[], frozenset[str]] | None = None,
    ) -> None:
        self._pinned = pinned
        self._device_id = device_id.lower()
        self._child_id = child_id.lower() if child_id else None
        self._bound_children = bound_children
        self._time = trusted_time
        self._seen = seen
        self._knows_kind = knows_kind

    def check(self, envelope: SignedEnvelope) -> CommandAccepted | CommandRejected:
        """Never raises: any unexpected failure on hostile input refuses the command."""
        try:
            return self._check(envelope)
        except Exception as exc:  # hostile input must never crash the caller, and never run
            log.warning("command_check_failed", error_type=type(exc).__name__)
            return CommandRejected("malformed")

    def _check(self, envelope: SignedEnvelope) -> CommandAccepted | CommandRejected:
        # (1) Signature first: until it passes, nothing inside the body is read or reported.
        try:
            signed = verify(self._pinned, envelope)
        except SignatureRejected as exc:
            return CommandRejected("unknown_kid" if str(exc) == "unknown_kid" else "bad_signature")
        try:
            body = CommandBody.model_validate(signed)  # (2) shape
        except ValidationError:
            return CommandRejected("malformed")
        if not hmac.compare_digest(body.device_id.encode(), self._device_id.encode()):  # (3) right device
            return CommandRejected("wrong_device")
        child_refusal = self._check_child(body)  # (3b) right child (local map, except deprovision)
        if child_refusal is not None:
            # A command that already ran stays a replay after its child has left the PC.
            return CommandRejected("replay", body.cmd_id) if self._is_used(body) else child_refusal
        refusal = self._check_expiry(body)  # (4)
        if refusal is not None:
            return refusal
        if self._is_used(body):  # (5) replay
            return CommandRejected("replay", body.cmd_id)
        if not self._knows_kind(body.kind):  # (6) kind
            return CommandRejected("unknown_kind", body.cmd_id, report=True)
        return CommandAccepted(body)

    def _check_child(self, body: CommandBody) -> CommandRejected | None:
        """Check `child_id` against the local profile map; `deprovision` is exempt (T-084 §3.10)."""
        if body.kind == "deprovision":
            return None
        if self._bound_children is not None:
            if body.child_id is None:
                return CommandRejected("wrong_child", body.cmd_id, report=True)
            bound = {cid.lower() for cid in self._bound_children()}
            if not any(hmac.compare_digest(body.child_id.encode(), cid.encode()) for cid in bound):
                return CommandRejected("wrong_child", body.cmd_id, report=True)
            return None
        if body.child_id is not None and self._child_id is not None:
            if not hmac.compare_digest(body.child_id.encode(), self._child_id.encode()):
                return CommandRejected("wrong_child", body.cmd_id, report=True)
        return None

    def is_expired(self, body: CommandBody) -> bool:
        """True once trusted time has reached `not_after` (re-checked right before publishing)."""
        return self._time.now() >= body.not_after

    def _check_expiry(self, body: CommandBody) -> CommandRejected | None:
        """Trusted time only: a child who turns the Windows clock back gains nothing."""
        if not self._time.has_server_time():
            # Until the first server sync, trusted time is only the PC clock and cannot judge expiry.
            return CommandRejected("time_unknown", body.cmd_id, report=False)
        now = self._time.now()
        if now >= body.not_after:
            unused = not self._is_used(body)
            # A verified, unused grant may close its request as not applied even though it cannot run.
            grant = body if unused and body.kind == "add_minutes" and body.args.request_id is not None else None
            return CommandRejected("expired", body.cmd_id, report=unused, expired_grant=grant)
        # A very long lifetime would keep a captured command usable (and its id stored) for too long.
        if body.not_after - now > MAX_LIFETIME:
            return CommandRejected("malformed", body.cmd_id, report=True)
        return None

    def _is_used(self, body: CommandBody) -> bool:
        return self._seen.is_used(body.cmd_id, body.issued_at, body.not_after)
