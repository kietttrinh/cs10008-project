"""Verify refresh rotation and persistence. Owner: SV-Client · Task: T-014."""

from __future__ import annotations

import asyncio

import pytest
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.store.tokens import TokenPair, TokenStore


def pair(access: str, refresh: str) -> TokenPair:
    return TokenPair(access_token=access, refresh_token=refresh, access_expires_in=60, refresh_expires_in=600)


async def test_f5_concurrent_unauthorized_callers_rotate_once() -> None:
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")
    store = TokenStore(secrets)
    entered, release = asyncio.Event(), asyncio.Event()
    rotations: list[str] = []

    async def refresh(secret: str) -> TokenPair:
        rotations.append(secret)
        if secret == "initial":  # pragma: allowlist secret
            return pair("old_access", "old_refresh")
        entered.set()
        await release.wait()
        return pair("new_access", "new_refresh")

    rejected = await store.access(refresh)
    async with asyncio.TaskGroup() as group:
        first = group.create_task(store.access(refresh, rejected=rejected))
        await entered.wait()
        second = group.create_task(store.access(refresh, rejected=rejected))
        release.set()
    assert first.result() is second.result()
    assert first.result().value == "new_access"
    assert secrets.load("refresh_token") == b"new_refresh"
    assert rotations == ["initial", "old_refresh"]
    assert await store.access(refresh, rejected=rejected) is first.result()


async def test_f5_failed_save_retries_persistence_before_exposing_access() -> None:
    class FailingStore(FakeSecretStore):
        fail = False

        def save(self, name: str, value: bytes) -> None:
            if self.fail:
                raise OSError("save_failed")
            super().save(name, value)

    secrets = FailingStore()
    secrets.save("refresh_token", b"initial")
    store = TokenStore(secrets)
    calls = 0

    async def refresh(secret: str) -> TokenPair:
        nonlocal calls
        calls += 1
        assert secret == "initial"  # pragma: allowlist secret
        return pair("new_access", "new_refresh")

    secrets.fail = True
    with pytest.raises(OSError):
        await store.access(refresh)
    assert secrets.load("refresh_token") == b"initial"
    secrets.fail = False
    assert (await store.access(refresh)).value == "new_access"
    assert secrets.load("refresh_token") == b"new_refresh"
    assert secrets.load("access_token") is None
    assert calls == 1


async def test_f5_cancelled_waiter_does_not_cancel_refresh_rotation() -> None:
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")
    store = TokenStore(secrets)
    entered, release = asyncio.Event(), asyncio.Event()

    async def refresh(secret: str) -> TokenPair:
        assert secret == "initial"  # pragma: allowlist secret
        entered.set()
        await release.wait()
        return pair("next_access", "next_refresh")

    waiter = asyncio.create_task(store.access(refresh))
    await entered.wait()
    waiter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    release.set()
    await store.wait_for_refresh()
    assert secrets.load("refresh_token") == b"next_refresh"
    assert (await store.access(refresh)).value == "next_access"
