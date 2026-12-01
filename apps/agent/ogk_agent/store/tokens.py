"""Keep rotating refresh secrets in the platform store and access tokens in memory.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from ogk_agent.platform.ports import SecretStore

_REFRESH_NAME = "refresh_token"
_UNCERTAIN_NAME = "refresh_uncertain"


class Unauthorized(Exception):
    """The server refused credentials or there were no usable credentials.

    Owner: SV-Client · Task: T-014
    """


class RefreshUncertain(Exception):
    """The refresh may have succeeded on the server without reaching the agent.

    Owner: SV-Client · Task: T-014
    """


class TokenPair(BaseModel):
    """Validate the device credentials returned by the refresh endpoint.

    Owner: SV-Client · Task: T-014
    """

    # Ignore unknown server fields so newer servers do not break older agents.
    model_config = ConfigDict(extra="ignore", strict=True, hide_input_in_errors=True)
    access_token: str = Field(min_length=1, max_length=4096, pattern=r"^[A-Za-z0-9._~+/=-]+$", repr=False)
    access_expires_in: int = Field(gt=0)
    refresh_token: str = Field(min_length=1, max_length=4096, repr=False)
    refresh_expires_in: int = Field(gt=0)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class AccessToken:
    """An in-memory credential whose identity marks one rotation.

    Owner: SV-Client · Task: T-014
    """

    value: str


type Refresh = Callable[[str], Awaitable[TokenPair]]


class TokenStore:
    """Share one refresh operation among callers on the agent event loop.

    Owner: SV-Client · Task: T-014
    """

    def __init__(self, secrets: SecretStore) -> None:
        self._secrets = secrets
        self._access: AccessToken | None = None
        self._rotation: asyncio.Task[AccessToken] | None = None
        self._pending: TokenPair | None = None

    async def access(self, refresh: Refresh, *, rejected: AccessToken | None = None) -> AccessToken:
        """Bootstrap from the refresh secret or replace a specific rejected access token."""
        rotation = self._rotation
        if rotation is None or rotation.done():
            current = self._access
            if current is not None and current is not rejected and self._pending is None:
                return current
            # There is no await before publication, so all callers see the same task.
            rotation = asyncio.create_task(self._rotate(refresh))
            rotation.add_done_callback(self._observe_rotation)
            self._rotation = rotation
        # A cancelled HTTP or WebSocket caller must not interrupt a server-side rotation.
        return await asyncio.shield(rotation)

    def _load_refresh_secret(self) -> tuple[bytes, str]:
        secret = self._secrets.load(_REFRESH_NAME)
        if not secret:
            raise Unauthorized("sync_unauthorized")
        try:
            return secret, secret.decode("utf-8")
        except UnicodeDecodeError:
            raise Unauthorized("sync_unauthorized") from None

    async def _rotate(self, refresh: Refresh) -> AccessToken:
        if self._pending is None:
            secret, value = self._load_refresh_secret()
            marker = _uncertain_marker(secret)
            existing = self._secrets.load(_UNCERTAIN_NAME)
            # Block replay if this secret (or an opaque startup marker) was left uncertain.
            if existing is not None and (len(existing) != len(marker) or hmac.compare_digest(existing, marker)):
                raise RefreshUncertain("refresh_outcome_unknown")
            # Persist the marker before sending so a crash mid-flight cannot replay the old token.
            self._secrets.save(_UNCERTAIN_NAME, marker)
            try:
                self._pending = await refresh(value)
            except (RefreshUncertain, asyncio.CancelledError):
                raise
            except Exception:
                # Server did not rotate (for example 401, 429, 503, or connect error); clear the marker.
                self._secrets.delete(_UNCERTAIN_NAME)
                raise

        pair = self._pending
        # Hold on to the pair if saving fails. Retrying the old token could revoke the device.
        self._secrets.save(_REFRESH_NAME, pair.refresh_token.encode("utf-8"))
        self._secrets.delete(_UNCERTAIN_NAME)
        self._access = AccessToken(pair.access_token)
        self._pending = None
        return self._access

    async def wait_for_refresh(self) -> None:
        """Let a rotation finish before the owner closes its HTTP client."""
        if self._rotation is not None:
            await asyncio.wait([self._rotation])

    @staticmethod
    def _observe_rotation(task: asyncio.Task[AccessToken]) -> None:
        # The last waiter may have been cancelled. Retrieve any error even in that case.
        if not task.cancelled():
            task.exception()


def _uncertain_marker(secret: bytes) -> bytes:
    """Hash the in-flight refresh secret so the marker matches it without duplicating plaintext."""
    return hashlib.sha256(secret).digest()
