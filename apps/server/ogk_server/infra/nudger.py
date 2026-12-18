"""``PolicyNudger`` adapters. Until the WebSocket hub exists (T-044) nobody is nudged.

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import uuid

import structlog

log = structlog.get_logger(__name__)


class NoPolicyNudge:
    """Does nothing: the agent learns about a new policy at its next heartbeat (≤ 60 s, F4.2).

    T-044 replaces it in ``main._wire`` with an adapter that sends ``refresh_policy`` over the
    WebSocket of every PC of the child.
    """

    async def policy_published(self, child_id: uuid.UUID, version: int) -> None:
        log.debug("policy_nudge_skipped", child_id=str(child_id), version=version)
