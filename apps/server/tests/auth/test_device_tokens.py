"""Device access tokens: EdDSA JWT, 15 minutes, only our key and our claims are accepted (F4.5).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.protocol.messages import JWT_PATTERN, REFRESH_PATTERN
from ogk_server.auth.device_tokens import (
    ACCESS_TTL_SEC,
    REFRESH_TTL_SEC,
    DeviceTokenService,
    InvalidAccessToken,
)
from ogk_server.infra.clock import FixedClock
from ogk_server.settings import SigningKey

START = datetime(2026, 11, 29, 9, 15, 2, tzinfo=UTC)
KID = "tok-2026-11"
DEVICE = uuid.UUID("0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a")


@pytest.fixture
def key() -> SigningKey:
    return SigningKey(KID, Ed25519PrivateKey.generate())


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(START)


@pytest.fixture
def tokens(key: SigningKey, clock: FixedClock) -> DeviceTokenService:
    return DeviceTokenService(key, clock)


def _b64(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def _claims(**override: Any) -> dict[str, Any]:
    now = int(START.timestamp())
    claims = {"sub": str(DEVICE), "aud": "ogk-agent", "iss": "ogk-server", "iat": now, "exp": now + 900}
    return {**claims, "jti": str(uuid.uuid4()), **override}


def _sign(key: SigningKey, claims: dict[str, Any], kid: str = KID) -> str:
    return jwt.encode(claims, key.private, algorithm="EdDSA", headers={"kid": kid})


# --- issue_access ----------------------------------------------------------------------------


def test_f4_5_access_token_claims(tokens: DeviceTokenService) -> None:
    """Only the device id travels in the token (no child, no name): NT2, PRIVACY.md unchanged."""
    token = tokens.issue_access(DEVICE)
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False})
    assert header["alg"] == "EdDSA" and header["kid"] == KID
    assert set(claims) == {"sub", "aud", "iss", "iat", "exp", "jti"}
    assert claims["sub"] == str(DEVICE)
    assert (claims["aud"], claims["iss"]) == ("ogk-agent", "ogk-server")
    assert claims["iat"] == int(START.timestamp())
    assert claims["exp"] - claims["iat"] == ACCESS_TTL_SEC == 900
    uuid.UUID(claims["jti"])


def test_f4_5_access_tokens_have_unique_ids(tokens: DeviceTokenService) -> None:
    first, second = (jwt.decode(tokens.issue_access(DEVICE), options={"verify_signature": False}) for _ in range(2))
    assert first["jti"] != second["jti"]


def test_f4_5_access_token_fits_the_token_pair_contract(tokens: DeviceTokenService) -> None:
    token = tokens.issue_access(DEVICE)
    assert re.match(JWT_PATTERN, token) and len(token) <= 2048


# --- verify_access: accepted -----------------------------------------------------------------


def test_f4_5_access_token_round_trip(tokens: DeviceTokenService) -> None:
    assert tokens.verify_access(tokens.issue_access(DEVICE)) == DEVICE


def test_f4_5_access_token_valid_until_expiry_plus_leeway(tokens: DeviceTokenService, clock: FixedClock) -> None:
    """30 s leeway absorbs small clock differences between server processes."""
    token = tokens.issue_access(DEVICE)
    clock.advance(timedelta(seconds=900 + 30))
    assert tokens.verify_access(token) == DEVICE


# --- verify_access: rejected -----------------------------------------------------------------


def test_f4_5_access_token_expired(tokens: DeviceTokenService, clock: FixedClock) -> None:
    token = tokens.issue_access(DEVICE)
    clock.advance(timedelta(seconds=900 + 31))
    with pytest.raises(InvalidAccessToken):
        tokens.verify_access(token)


def test_f4_5_access_token_from_the_future_is_rejected(key: SigningKey, tokens: DeviceTokenService) -> None:
    later = int(START.timestamp()) + 31
    with pytest.raises(InvalidAccessToken):
        tokens.verify_access(_sign(key, _claims(iat=later, exp=later + 900)))


@pytest.mark.parametrize(
    "claims",
    [
        _claims(nbf=int(START.timestamp()) + 600),  # not valid yet
        _claims(exp=int(START.timestamp()) + 86400),  # a day instead of 15 minutes
        _claims(exp=int(START.timestamp()) + 899),
        _claims(jti="not-a-uuid"),
        _claims(jti=12345),
        _claims(iat=True),  # bool is an int subclass in Python: not a timestamp
        _claims(nbf="0"),
    ],
    ids=["nbf in the future", "exp = iat + 1 day", "exp = iat + 899", "jti not uuid", "jti int", "iat bool", "nbf str"],
)
def test_f4_5_access_token_rejects_claims_outside_the_contract(
    key: SigningKey, tokens: DeviceTokenService, claims: dict[str, Any]
) -> None:
    """Our signature alone is not enough: the claims must be exactly what ``issue_access`` produces."""
    with pytest.raises(InvalidAccessToken):
        tokens.verify_access(_sign(key, claims))


def test_f4_5_access_token_accepts_a_past_nbf(key: SigningKey, tokens: DeviceTokenService) -> None:
    """``nbf`` is optional (we never set it); when present it is checked against the injected clock."""
    assert tokens.verify_access(_sign(key, _claims(nbf=int(START.timestamp())))) == DEVICE


def _alg_none(claims: dict[str, Any]) -> str:
    return f"{_b64({'alg': 'none', 'typ': 'JWT', 'kid': KID})}.{_b64(claims)}."


def _forged_tokens(key: SigningKey) -> dict[str, str]:
    public_raw = key.private.public_key().public_bytes_raw()
    return {
        "alg none": _alg_none(_claims()),
        "HS256 keyed with our public key": jwt.encode(_claims(), public_raw, algorithm="HS256", headers={"kid": KID}),
        "another Ed25519 key": _sign(SigningKey(KID, Ed25519PrivateKey.generate()), _claims()),
        "unknown kid": _sign(key, _claims(), kid="tok-other"),
        "no kid": jwt.encode(_claims(), key.private, algorithm="EdDSA"),
    }


@pytest.mark.parametrize(
    "case", ["alg none", "HS256 keyed with our public key", "another Ed25519 key", "unknown kid", "no kid"]
)
def test_f4_5_access_token_rejects_forged_tokens(key: SigningKey, tokens: DeviceTokenService, case: str) -> None:
    with pytest.raises(InvalidAccessToken):
        tokens.verify_access(_forged_tokens(key)[case])


def test_f4_5_access_token_rejects_a_tampered_payload(tokens: DeviceTokenService) -> None:
    """Swap the payload for one naming another device: the signature no longer matches."""
    header, _, signature = tokens.issue_access(DEVICE).split(".")
    other = _b64(_claims(sub=str(uuid.uuid4())))
    with pytest.raises(InvalidAccessToken):
        tokens.verify_access(f"{header}.{other}.{signature}")


@pytest.mark.parametrize(
    "claims",
    [
        _claims(aud="ogk-dashboard"),  # a token meant for someone else
        _claims(iss="someone-else"),
        _claims(sub="not-a-uuid"),
        {k: v for k, v in _claims().items() if k != "exp"},  # never expires
        {k: v for k, v in _claims().items() if k != "jti"},
        {k: v for k, v in _claims().items() if k != "sub"},
    ],
    ids=["aud", "iss", "sub not uuid", "no exp", "no jti", "no sub"],
)
def test_f4_5_access_token_rejects_wrong_or_missing_claims(
    key: SigningKey, tokens: DeviceTokenService, claims: dict[str, Any]
) -> None:
    with pytest.raises(InvalidAccessToken):
        tokens.verify_access(_sign(key, claims))


@pytest.mark.parametrize("garbage", ["", "abc", "a.b.c", "Bearer x.y.z"])
def test_f4_5_access_token_rejects_garbage(tokens: DeviceTokenService, garbage: str) -> None:
    with pytest.raises(InvalidAccessToken):
        tokens.verify_access(garbage)


def test_f4_5_invalid_token_error_says_nothing_specific(key: SigningKey, tokens: DeviceTokenService) -> None:
    """One generic error: an attacker must not learn which check failed."""
    with pytest.raises(InvalidAccessToken) as expired:
        tokens.verify_access(_sign(key, _claims(exp=int(START.timestamp()) - 60)))
    with pytest.raises(InvalidAccessToken) as forged:
        tokens.verify_access(_alg_none(_claims()))
    assert str(expired.value) == str(forged.value) == "invalid_token"
    for caught in (expired.value, forged.value):  # no pyjwt detail chained onto the error
        assert caught.__cause__ is None and (caught.__context__ is None or caught.__suppress_context__)


# --- refresh tokens (crypto part only; rotation is the RefreshDeviceTokens use case) ----------


def test_f4_5_refresh_token_is_256_random_bits_in_the_contract_format(tokens: DeviceTokenService) -> None:
    token, _ = tokens.new_refresh()
    assert re.match(REFRESH_PATTERN, token)  # secrets.token_urlsafe(32): 43 URL-safe characters
    assert len(base64.urlsafe_b64decode(token + "=")) == 32


def test_f4_5_refresh_token_is_stored_only_as_its_sha256(tokens: DeviceTokenService) -> None:
    token, token_hash = tokens.new_refresh()
    assert token_hash == hashlib.sha256(token.encode()).hexdigest() == tokens.hash_refresh(token)
    assert token not in token_hash


def test_f4_5_refresh_tokens_never_repeat(tokens: DeviceTokenService) -> None:
    assert len({tokens.new_refresh()[0] for _ in range(100)}) == 100


def test_f4_5_token_lifetimes() -> None:
    assert (ACCESS_TTL_SEC, REFRESH_TTL_SEC) == (900, 30 * 24 * 3600)
