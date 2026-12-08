"""15-minute EdDSA access JWT + rotating refresh token, reuse detection (04 §5.3).

The access token proves "I am device X" on every agent request without a DB lookup of the token
itself: it is signed with the server's *token* key (never the policy key, see ``settings``).
Only ``alg=EdDSA`` with our ``kid`` is accepted, so ``alg=none``, HS256 keyed with the public
key, or a token signed by any other key all fail. Times are checked against the injected
``Clock`` (not the system clock inside pyjwt) so expiry is testable and uses server time.
Every failure raises the same ``InvalidAccessToken("invalid_token")``: the caller learns nothing
about which check failed.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from typing import Any

import jwt
from ogk_core.domain.clock import Clock

from ogk_server.settings import SigningKey

ACCESS_TTL_SEC = 900  # 15 minutes (F5, 04 §5.3)
REFRESH_TTL_SEC = 30 * 24 * 3600  # 30 days, rotated on every use (04 §5.3)
LEEWAY_SEC = 30  # tolerated clock difference between server processes
AUDIENCE = "ogk-agent"
ISSUER = "ogk-server"
_ALGORITHM = "EdDSA"
_REQUIRED_CLAIMS = ["sub", "aud", "iss", "iat", "exp", "jti"]
# pyjwt would compare exp/iat with the system clock: we check them with the injected Clock instead.
_DECODE_OPTIONS: Any = {"require": _REQUIRED_CLAIMS, "verify_exp": False, "verify_iat": False, "verify_nbf": False}


class InvalidAccessToken(Exception):
    """The access token is not one we issued, or no longer valid. Deliberately unspecific."""

    def __init__(self) -> None:
        super().__init__("invalid_token")


class DeviceTokenService:
    """Token cryptography: signs/verifies access JWTs, mints refresh tokens and their hashes.

    Storing, rotating and reuse detection of refresh tokens is the ``RefreshDeviceTokens`` use case
    (``application/tokens.py``); this class never touches the database.
    """

    access_ttl_sec = ACCESS_TTL_SEC
    refresh_ttl_sec = REFRESH_TTL_SEC

    def __init__(self, key: SigningKey, clock: Clock) -> None:
        self._key = key
        self._public = key.private.public_key()
        self._clock = clock

    def new_refresh(self) -> tuple[str, str]:
        """A fresh refresh token (256 random bits, URL-safe) and the SHA-256 hex to store instead of it."""
        token = secrets.token_urlsafe(32)
        return token, self.hash_refresh(token)

    @staticmethod
    def hash_refresh(token: str) -> str:
        """What the database holds: a leaked table gives no usable token (04 §5.3)."""
        return hashlib.sha256(token.encode()).hexdigest()

    def issue_access(self, device_id: uuid.UUID) -> str:
        """A signed JWT naming only the device (NT2): ``sub``, ``aud``, ``iss``, ``iat``, ``exp``, ``jti``."""
        now = int(self._clock.wall().timestamp())
        claims = {
            "sub": str(device_id),
            "aud": AUDIENCE,
            "iss": ISSUER,
            "iat": now,
            "exp": now + ACCESS_TTL_SEC,
            "jti": str(uuid.uuid4()),
        }
        return jwt.encode(claims, self._key.private, algorithm=_ALGORITHM, headers={"kid": self._key.kid})

    def verify_access(self, token: str) -> uuid.UUID:
        """Return the device id of a valid token; raise ``InvalidAccessToken`` otherwise.

        Checking that the device still exists and is ``active`` is the caller's job
        (``auth.deps.current_device``), because it needs the database.
        """
        try:
            if jwt.get_unverified_header(token).get("kid") != self._key.kid:
                raise InvalidAccessToken
            claims = jwt.decode(
                token, self._public, algorithms=[_ALGORITHM], audience=AUDIENCE, issuer=ISSUER, options=_DECODE_OPTIONS
            )
            self._check_times(claims)
            if not isinstance(claims["jti"], str):
                raise InvalidAccessToken
            uuid.UUID(claims["jti"])  # ValueError → rejected: we only ever issue UUID ids
            return uuid.UUID(claims["sub"])
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise InvalidAccessToken from None

    def _check_times(self, claims: dict[str, Any]) -> None:
        """``exp``/``iat``/``nbf`` against the injected clock; the lifetime must be exactly ours."""
        now = self._clock.wall().timestamp()
        exp, iat, nbf = claims["exp"], claims["iat"], claims.get("nbf", claims["iat"])
        if not all(_is_timestamp(value) for value in (exp, iat, nbf)):
            raise InvalidAccessToken
        if exp - iat != ACCESS_TTL_SEC:  # a token living longer than 15 min was not issued by us
            raise InvalidAccessToken
        if now > exp + LEEWAY_SEC or iat > now + LEEWAY_SEC or nbf > now + LEEWAY_SEC:
            raise InvalidAccessToken


def _is_timestamp(value: Any) -> bool:
    """An int number of seconds; ``True``/``False`` are ints in Python but not timestamps."""
    return isinstance(value, int) and not isinstance(value, bool)
