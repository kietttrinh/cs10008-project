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

import uuid
from typing import Any

import jwt
from ogk_core.domain.clock import Clock

from ogk_server.settings import SigningKey

ACCESS_TTL_SEC = 900  # 15 minutes (F5, 04 §5.3)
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
    """Issues and verifies device access tokens (refresh tokens: T-011 step 5)."""

    def __init__(self, key: SigningKey, clock: Clock) -> None:
        self._key = key
        self._public = key.private.public_key()
        self._clock = clock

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
            return uuid.UUID(claims["sub"])
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise InvalidAccessToken from None

    def _check_times(self, claims: dict[str, Any]) -> None:
        now = self._clock.wall().timestamp()
        exp, iat = claims["exp"], claims["iat"]
        if not isinstance(exp, int) or not isinstance(iat, int):
            raise InvalidAccessToken
        if now > exp + LEEWAY_SEC or iat > now + LEEWAY_SEC:
            raise InvalidAccessToken
