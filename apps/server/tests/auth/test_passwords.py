"""PasswordService: Argon2id parameters, verify + rehash, dummy verify, the shared limiter.

Owner: SV-Server · Task: T-050, T-085
"""

from __future__ import annotations

import asyncio
import threading
import time

import anyio
import pytest
from argon2 import PasswordHasher
from ogk_server.application.ports import HashingBusy
from ogk_server.auth.passwords import ARGON2_LIMITER, BUSY_WAITING, PasswordService

CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)  # fast for tests


@pytest.fixture
def service() -> PasswordService:
    return PasswordService(CHEAP)


async def test_default_parameters_follow_04_5_1() -> None:
    """Argon2id, m=64 MiB, t=3, p=1, readable in the stored hash itself."""
    stored = await PasswordService().hash("correct horse battery")
    assert stored.startswith("$argon2id$v=19$m=65536,t=3,p=1$")


async def test_verify_right_and_wrong_password(service: PasswordService) -> None:
    stored = await service.hash("correct horse battery")
    assert await service.verify(stored, "correct horse battery") == (True, None)
    assert await service.verify(stored, "Correct horse battery") == (False, None)


async def test_password_is_used_exactly_as_typed(service: PasswordService) -> None:
    """No strip, no normalisation (spec T-085 §3.5)."""
    stored = await service.hash(" pässwörd ")
    assert (await service.verify(stored, "pässwörd"))[0] is False
    assert (await service.verify(stored, " pässwörd "))[0] is True


async def test_weaker_stored_hash_is_rehashed_on_success() -> None:
    weak = CHEAP.hash("correct horse battery")
    strong = PasswordHasher(time_cost=2, memory_cost=16, parallelism=1)
    ok, new_hash = await PasswordService(strong).verify(weak, "correct horse battery")
    assert ok and new_hash is not None
    assert new_hash.startswith("$argon2id$v=19$m=16,t=2,p=1$")
    assert strong.verify(new_hash, "correct horse battery")


async def test_no_rehash_after_a_failure() -> None:
    weak = CHEAP.hash("correct horse battery")
    strong = PasswordHasher(time_cost=2, memory_cost=16, parallelism=1)
    assert await PasswordService(strong).verify(weak, "wrong") == (False, None)


@pytest.mark.parametrize("stored", ["!", "x", "", "$argon2id$garbage"])
async def test_placeholder_hash_never_matches(service: PasswordService, stored: str) -> None:
    """The dev demo parent (``!``) and test rows (``x``) cannot be logged into with any password."""
    assert await service.verify(stored, "!") == (False, None)
    assert await service.verify(stored, stored) == (False, None)


async def test_verify_dummy_returns_nothing_and_never_raises(service: PasswordService) -> None:
    assert await service.verify_dummy("anything") is None


async def test_unknown_account_costs_as_much_as_a_wrong_password() -> None:
    """Spec T-050 §2: the dummy verify runs the real parameters, so timing does not reveal the account."""
    service = PasswordService()
    stored = await service.hash("correct horse battery")
    await service.verify_dummy("warm-up")  # builds the dummy hash once
    start = time.perf_counter()
    await service.verify(stored, "wrong")
    wrong = time.perf_counter() - start
    start = time.perf_counter()
    await service.verify_dummy("wrong")
    dummy = time.perf_counter() - start
    assert dummy > wrong / 3  # same order of magnitude (CI timing is noisy)


async def test_f5_password_hashing_does_not_block_the_event_loop() -> None:
    """Argon2 runs in a thread: the loop keeps serving (heartbeats, WebSockets) meanwhile."""
    service = PasswordService()
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0.005)

    task = asyncio.create_task(ticker())
    await service.hash("correct horse battery")
    task.cancel()
    assert ticks >= 3


async def test_at_most_two_hashes_run_at_once() -> None:
    """The shared limiter bounds memory: ≤ 2 × 64 MiB whatever the number of parallel logins."""
    running = peak = 0
    lock = threading.Lock()

    class Slow(PasswordHasher):
        def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
            nonlocal running, peak
            with lock:
                running += 1
                peak = max(peak, running)
            time.sleep(0.05)
            with lock:
                running -= 1
            return "h"

    service = PasswordService(Slow(time_cost=1, memory_cost=8, parallelism=1))
    await asyncio.gather(*(service.hash(str(i)) for i in range(6)))
    assert peak == 2


def test_the_limiter_is_shared_and_sized_two() -> None:
    assert ARGON2_LIMITER.total_tokens == 2
    assert isinstance(ARGON2_LIMITER, anyio.CapacityLimiter)


async def test_f5_busy_once_16_calls_wait_for_the_limiter() -> None:
    """Spec T-085 D6: login and both confirms answer 503 instead of queueing without bound."""
    assert BUSY_WAITING == 16
    gate = threading.Event()

    class Blocking(PasswordHasher):
        def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
            gate.wait(5)
            return "h"

    service = PasswordService(Blocking(time_cost=1, memory_cost=8, parallelism=1), anyio.CapacityLimiter(1))
    assert service.busy() is False
    running = [asyncio.create_task(service.hash("x"))]  # holds the only token
    for _ in range(BUSY_WAITING - 1):
        running.append(asyncio.create_task(service.hash("x")))
    await asyncio.sleep(0.05)
    assert service.busy() is False  # 15 waiting
    running.append(asyncio.create_task(service.hash("x")))
    await asyncio.sleep(0.05)
    assert service.busy() is True  # 16 waiting
    gate.set()
    await asyncio.gather(*running)
    assert service.busy() is False


async def test_a_burst_never_queues_more_than_16() -> None:
    """Review #145: ``busy()`` in the route is a soft cap; each call checks again right before it queues."""
    gate = threading.Event()

    class Blocking(PasswordHasher):
        def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
            gate.wait(5)
            return "h"

    service = PasswordService(Blocking(time_cost=1, memory_cost=8, parallelism=1), anyio.CapacityLimiter(2))
    burst = [asyncio.create_task(service.hash("x")) for _ in range(30)]  # all passed a route check together
    await asyncio.sleep(0.05)
    gate.set()
    results = await asyncio.gather(*burst, return_exceptions=True)
    refused = [r for r in results if isinstance(r, HashingBusy)]
    assert len(refused) == 30 - 2 - BUSY_WAITING and results.count("h") == 2 + BUSY_WAITING


@pytest.mark.parametrize("method", ["hash", "verify", "verify_dummy"])
async def test_every_call_refuses_when_busy(
    service: PasswordService, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    monkeypatch.setattr(service, "busy", lambda: True)
    args = ("stored", "pw") if method == "verify" else ("pw",)
    with pytest.raises(HashingBusy):
        await getattr(service, method)(*args)
