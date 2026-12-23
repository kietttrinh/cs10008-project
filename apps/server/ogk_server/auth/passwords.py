"""Argon2id password hashing (04 §5.1), off the event loop, behind one shared limiter.

One Argon2id call takes about 64 MiB and 100–300 ms of CPU. Run on the event loop it would freeze
every WebSocket and heartbeat for that long, so each call runs in a worker thread, and at most two
run at a time (``ARGON2_LIMITER``, ≤ 128 MiB), whichever flow asks: login (T-050), signup and
password reset (T-085) share it. Callers hash **before** opening a write transaction, never while
holding the SQLite write lock.

``verify`` and ``verify_dummy`` cost the same, so a login for an email with no usable account
takes as long as a wrong password (no timing oracle, spec T-050 §2).

``busy()`` is True once 16 calls wait for the limiter (spec T-085 D6): login and the two confirms
then answer 503 ``server_busy`` instead of queueing without bound (T-050 sec-review L1). The routes
ask ``busy()`` before reading the body (cheap refusal), and every call here asks again and counts
itself in ``_admitted`` with no ``await`` in between (``to_thread.run_sync`` yields once before it
joins the limiter's queue, so the limiter's own count lags), so a burst that passed the route check
together still cannot queue more than 16 (``HashingBusy``, review #145).

Owner: SV-Server · Task: T-050, T-085
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from typing import TypeVar

import anyio
import anyio.to_thread
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from ogk_server.application.ports import HashingBusy

# 04 §5.1: Argon2id, t=3, m=64 MiB, p=1.
TIME_COST = 3
MEMORY_COST_KIB = 65_536
PARALLELISM = 1

ARGON2_LIMITER = anyio.CapacityLimiter(2)  # shared by every flow that hashes or verifies a password
BUSY_WAITING = 16  # ≈ 16 × 150 ms / 2 ≈ 1.2 s of queue: past that, answer 503 (spec T-085 D6)

T = TypeVar("T")


class PasswordService:
    """``hash``, ``verify`` (with rehash), ``verify_dummy``; every call in a thread behind the limiter.

    ``hasher`` is for tests (cheap parameters); production uses the 04 §5.1 parameters.
    """

    def __init__(self, hasher: PasswordHasher | None = None, limiter: anyio.CapacityLimiter | None = None) -> None:
        self._ph = hasher or PasswordHasher(time_cost=TIME_COST, memory_cost=MEMORY_COST_KIB, parallelism=PARALLELISM)
        self._limiter = limiter or ARGON2_LIMITER
        self._dummy_hash: str | None = None  # built on first use: startup stays fast
        self._admitted = 0  # calls of this service that passed the check and have not finished

    def busy(self) -> bool:
        """True when ``BUSY_WAITING`` calls or more already wait for the limiter."""
        own_waiting = self._admitted - int(self._limiter.total_tokens)
        return max(self._limiter.statistics().tasks_waiting, own_waiting) >= BUSY_WAITING

    async def hash(self, password: str) -> str:
        return await self._run(self._ph.hash, password)

    async def verify(self, stored: str, password: str) -> tuple[bool, str | None]:
        """``(ok, new_hash)``; ``new_hash`` is set when ``stored`` uses weaker parameters than today's."""
        return await self._run(self._verify_sync, stored, password)

    async def verify_dummy(self, password: str) -> None:
        """Spend the time of one verification when there is no usable account (always "wrong")."""
        await self._run(self._dummy_sync, password)

    async def _run(self, func: Callable[..., T], *args: str) -> T:
        """Check and count synchronously (one step on the event loop), then queue for a thread."""
        if self.busy():
            raise HashingBusy
        self._admitted += 1
        try:
            return await anyio.to_thread.run_sync(func, *args, limiter=self._limiter)
        finally:
            self._admitted -= 1

    def _verify_sync(self, stored: str, password: str) -> tuple[bool, str | None]:
        try:
            self._ph.verify(stored, password)
        except VerifyMismatchError:
            return False, None
        except (InvalidHashError, VerificationError):
            self._dummy_sync(password)  # a placeholder like "!" must not answer faster than a real hash
            return False, None
        return True, self._ph.hash(password) if self._ph.check_needs_rehash(stored) else None

    def _dummy_sync(self, password: str) -> None:
        if self._dummy_hash is None:
            self._dummy_hash = self._ph.hash(secrets.token_urlsafe(32))  # random: no input can match it
        try:
            self._ph.verify(self._dummy_hash, password)
        except VerificationError:
            pass
