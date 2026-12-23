"""The one place that turns a command into signed bytes: send, heartbeat redelivery, the nudger, ``deprovision``.

A stored command is rebuilt from its row every time, so the WebSocket frame and the heartbeat copy are
byte for byte the same (Ed25519 is deterministic), and the agent's used-id store treats the second one
as a harmless replay. Times are whole seconds in UTC with a ``Z``; ``actor_display`` is decrypted here
and appears only for a command a parent sent.

Owner: SV-Server · Task: T-044, T-094, T-046
"""

from __future__ import annotations

import base64
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from ogk_core.protocol.messages import DEPROVISION, SignedEnvelope

from ogk_server.application.ports import CommandRecord, EncryptedColumn, FieldCipher, PolicySigner

COMMAND_LIFETIME = timedelta(minutes=5)  # every command T-044 creates (03 §10.1)


def wire_time(value: datetime) -> str:
    """``2026-12-19T10:00:00Z``: UTC, whole seconds, so the same row always signs to the same bytes."""
    return value.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


class CommandSigner:
    """Builds and signs command bodies with the policy key (02 §9: the key "signs policies/commands")."""

    def __init__(self, signer: PolicySigner, cipher: FieldCipher) -> None:
        self._signer = signer
        self._cipher = cipher

    def body(self, record: CommandRecord) -> dict[str, Any]:
        """The signed body of a stored command: only what the agent's ``CommandBody`` knows."""
        body: dict[str, Any] = {
            "cmd_id": str(record.id),
            "device_id": str(record.device_id),
            "child_id": str(record.child_id),
            "kind": record.kind,
            "args": dict(record.args),
            "issued_at": wire_time(record.created_at),
            "not_after": wire_time(record.not_after),
        }
        if record.actor_display_enc is not None:  # NT4: the child sees who sent it; system commands have none
            body["actor_display"] = self._cipher.decrypt(
                EncryptedColumn.COMMAND_ACTOR_DISPLAY, record.id, record.actor_display_enc
            )
        return body

    def sign(self, record: CommandRecord) -> SignedEnvelope:
        return self._envelope(self.body(record))

    def sign_system(self, kind: str, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> SignedEnvelope:
        """A command nobody stored or sent (the ``refresh_policy`` nudge): fresh id, no ``actor_display``."""
        body: dict[str, Any] = {
            "cmd_id": str(uuid.uuid4()),
            "device_id": str(device_id),
            "child_id": str(child_id),
            "kind": kind,
            "args": {},
            "issued_at": wire_time(now),
            "not_after": wire_time(now + COMMAND_LIFETIME),
        }
        return self._envelope(body)

    def sign_row(
        self, kind: str, device_id: uuid.UUID, child_id: uuid.UUID, cmd_id: uuid.UUID, issued_at: datetime
    ) -> SignedEnvelope:
        """A command re-signed from a row (``deprovision`` T-094, ``purge`` T-046): same inputs, same bytes (D2).

        No ``actor_display``: the server decided to send it, not a parent at that moment.
        """
        body: dict[str, Any] = {
            "cmd_id": str(cmd_id),
            "device_id": str(device_id),
            "child_id": str(child_id),
            "kind": kind,
            "args": {},
            "issued_at": wire_time(issued_at),
            "not_after": wire_time(issued_at + COMMAND_LIFETIME),
        }
        return self._envelope(body)

    def sign_removal(
        self, device_id: uuid.UUID, child_id: uuid.UUID, cmd_id: uuid.UUID, issued_at: datetime
    ) -> SignedEnvelope:
        """The ``deprovision`` of a ``device_removal`` row (T-094)."""
        return self.sign_row(DEPROVISION, device_id, child_id, cmd_id, issued_at)

    def _envelope(self, body: dict[str, Any]) -> SignedEnvelope:
        return SignedEnvelope(body=body, kid=self._signer.kid, sig=base64.b64encode(self._signer.sign(body)).decode())
