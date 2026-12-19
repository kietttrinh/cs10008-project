"""``PolicyNudger`` adapters: tell a child's connected PCs that a new policy is waiting (F4.2, T-044 D3).

``HubPolicyNudger`` signs one ephemeral ``refresh_policy`` per connected PC of the child and queues it on
the PC's WebSocket, so a policy reaches the PC in about a second instead of up to 60 s (the heartbeat
still delivers it when the PC is offline). The nudge is never stored and is not in ``pending_commands``:
the heartbeat already says which policy version is newest.

Nudges are merged per child: the first goes out at once, later ones inside the next ``NUDGE_WINDOW_SEC``
become one that goes out when the window ends. Without this a parent saving ten times could fill the
agent's store of 512 used command ids, after which it refuses every command (spec T-044 §5).

``policy_published`` never waits on a socket. ``NoPolicyNudge`` stays for tests and for a server
without a hub.

Owner: SV-Server · Task: T-020, T-044
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from typing import Protocol

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.command_envelope import CommandSigner

log = structlog.get_logger(__name__)

NUDGE_WINDOW_SEC = 15.0


class NudgeHub(Protocol):
    """The part of ``InMemoryCommandHub`` the nudger uses."""

    def devices_of(self, child_id: uuid.UUID) -> list[uuid.UUID]: ...

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool: ...


class NoPolicyNudge:
    """Does nothing: the agent learns about a new policy at its next heartbeat (≤ 60 s, F4.2)."""

    async def policy_published(self, child_id: uuid.UUID, version: int) -> None:
        log.debug("policy_nudge_skipped", child_id=str(child_id), version=version)


class HubPolicyNudger:
    def __init__(
        self,
        hub: NudgeHub,
        signer: CommandSigner,
        clock: Clock,
        *,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> None:
        self._hub = hub
        self._signer = signer
        self._clock = clock
        self._sleep = sleep
        self._last_sent: dict[uuid.UUID, float] = {}  # monotonic second of the child's last nudge
        self._waiting: dict[uuid.UUID, asyncio.Task[None]] = {}

    async def policy_published(self, child_id: uuid.UUID, version: int) -> None:
        """Send now, or merge into the nudge waiting for the end of the window. Never waits on a socket."""
        if child_id in self._waiting:
            return  # already scheduled: it will carry this publish too
        now = self._clock.monotonic()
        self._forget_old(now)
        wait = self._last_sent.get(child_id, now - NUDGE_WINDOW_SEC) + NUDGE_WINDOW_SEC - now
        if wait <= 0:
            self._send(child_id, now)
            return
        self._waiting[child_id] = asyncio.create_task(self._send_later(child_id, wait))

    async def aclose(self) -> None:
        """Server shutdown: drop the nudges still waiting."""
        tasks = list(self._waiting.values())
        self._waiting.clear()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _send_later(self, child_id: uuid.UUID, wait: float) -> None:
        try:
            await self._sleep(wait)
            self._waiting.pop(child_id, None)  # before sending: a publish during the send starts a new window
            self._send(child_id, self._clock.monotonic())
        finally:
            self._waiting.pop(child_id, None)

    def _send(self, child_id: uuid.UUID, now: float) -> None:
        self._last_sent[child_id] = now
        try:
            for device_id in self._hub.devices_of(child_id):
                envelope = self._signer.sign_system("refresh_policy", device_id, child_id, self._clock.wall())
                self._hub.push(device_id, envelope)
        except Exception:  # the policy is committed; the heartbeat delivers it anyway (F4.2)
            log.warning("policy_nudge_failed", child_id=str(child_id))

    def _forget_old(self, now: float) -> None:
        """Keep the table small: a child whose window has ended is the same as a child never nudged."""
        for child in [
            c for c, at in self._last_sent.items() if now - at >= NUDGE_WINDOW_SEC and c not in self._waiting
        ]:
            del self._last_sent[child]
