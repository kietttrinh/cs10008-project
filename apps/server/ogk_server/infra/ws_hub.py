"""WebSocket hub for urgent commands: the ``CommandPusher`` adapter.

Until the hub itself is built (T-044 step 11) ``NoCommandPusher`` stands in: nothing is connected, so
every command waits for the heartbeat, which is always correct (F4.6).

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import uuid

from ogk_core.protocol.messages import SignedEnvelope


class NoCommandPusher:
    """Delivers nothing: ``push`` says "not connected", so the command stays ``pending`` for the heartbeat."""

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        return False
