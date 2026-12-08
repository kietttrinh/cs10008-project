"""Device token use cases: issue a token pair, rotate a refresh token, contain reuse (04 §5.3).

Rotation: every refresh token works once and is replaced by a new one in the same family.
Reuse (pen-test S7): a token that was already used is presented again, so two parties hold a
copy and the server cannot tell which is genuine. The whole family is made unusable, the device
is revoked (re-pairing needed) and ``token_reuse_detected`` is audited once, with the caller's
IP. An expired token only gets a plain 401: it must not let anyone knock out a healthy device.
Every failure is the same ``InvalidRefresh("invalid_refresh")`` so a thief learns nothing.

Two steps (review PR #50 #4): a read-only look first rejects unknown and expired tokens without
taking the database write lock, so a flood of made-up tokens cannot delay real requests. Only a
token that may be rotated enters the write transaction, where everything is checked again.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import TokenPair

from ogk_server.application.ports import Actor, RefreshTokenRecord, TokenIssuer, UnitOfWork

PURGE_BATCH = 100  # expired hashes deleted per enroll/refresh: ~96 new rows per device per day


class InvalidRefresh(Exception):
    """Unknown, expired, reused or revoked-device refresh token. Deliberately unspecific."""

    def __init__(self) -> None:
        super().__init__("invalid_refresh")


async def issue_token_pair(
    uow: UnitOfWork, tokens: TokenIssuer, clock: Clock, device_id: uuid.UUID, family_id: uuid.UUID
) -> TokenPair:
    """New access + refresh token for a device, inside the caller's open unit of work.

    ``/enroll`` passes a new ``family_id``; a rotation passes the family of the token it replaces.
    Also deletes a bounded batch of expired hashes (PRIVACY.md keeps them 30 days): no scheduler
    needed, and an expired token gets the same 401 whether its row still exists or not.
    """
    await uow.refresh_tokens.purge_expired(clock.wall(), PURGE_BATCH)
    refresh_token, refresh_hash = tokens.new_refresh()
    expires_at = clock.wall() + timedelta(seconds=tokens.refresh_ttl_sec)
    await uow.refresh_tokens.add(refresh_hash, device_id, family_id, expires_at)
    return TokenPair(
        access_token=tokens.issue_access(device_id),
        access_expires_in=tokens.access_ttl_sec,
        refresh_token=refresh_token,
        refresh_expires_in=tokens.refresh_ttl_sec,
    )


class RefreshDeviceTokens:
    """``POST /token/refresh``: trade a refresh token for a new pair (one transaction)."""

    def __init__(self, uow: UnitOfWork, tokens: TokenIssuer, clock: Clock, *, reader: UnitOfWork) -> None:
        """``uow`` writes (takes the lock); ``reader`` is a read-only unit of work for the first look."""
        self._uow = uow
        self._reader = reader
        self._tokens = tokens
        self._clock = clock

    async def __call__(self, refresh_token: str, ip: str | None) -> TokenPair:
        token_hash = self._tokens.hash_refresh(refresh_token)
        async with self._reader as reader:
            self._reject_unknown_or_expired(await reader.refresh_tokens.get(token_hash))
        async with self._uow as uow:
            record = await uow.refresh_tokens.get(token_hash)  # again: it may have changed meanwhile
            record = self._reject_unknown_or_expired(record)
            # Already used, or used by a concurrent request a moment ago: either way a second copy exists.
            if record.used or not await uow.refresh_tokens.mark_used(token_hash):
                await self._contain_reuse(uow, record, ip)
                await uow.commit()
                raise InvalidRefresh
            if await uow.devices.get_active(record.device_id) is None:
                raise InvalidRefresh  # rolled back: the token is not consumed
            pair = await issue_token_pair(uow, self._tokens, self._clock, record.device_id, record.family_id)
            await uow.commit()
        return pair

    def _reject_unknown_or_expired(self, record: RefreshTokenRecord | None) -> RefreshTokenRecord:
        if record is None or record.expires_at <= self._clock.wall():
            raise InvalidRefresh
        return record

    @staticmethod
    async def _contain_reuse(uow: UnitOfWork, record: RefreshTokenRecord, ip: str | None) -> None:
        """S7: kill the family and the device; audit only the call that actually revoked it."""
        await uow.refresh_tokens.revoke_family(record.family_id)
        if await uow.devices.revoke(record.device_id, Actor.system()):
            await uow.audit.append(
                Actor.system(),
                ip,
                "token_reuse_detected",
                f"device:{record.device_id}",
                new={"family_id": str(record.family_id)},
            )
