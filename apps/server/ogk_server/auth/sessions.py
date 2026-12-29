"""Parent session primitives (04 §5.1, 03 §3.4): ids, CSRF secrets, cookie strings, ``Origin`` check.

The cookie holds a 256-bit random id; the database keeps only its SHA-256, so a leaked database
cannot be used to hijack a session. Each session has its own ``csrf_secret`` (synchronizer token,
04 §5.6) that the dashboard sends back as ``X-CSRF-Token``. Every ``Set-Cookie`` string is built
here, in one place, so the attributes cannot drift between login and logout. Pure functions: no
database, no FastAPI.

Owner: SV-Server · Task: T-050, T-099, T-124
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from urllib.parse import urlsplit

from ogk_server.application.login import MFA_TTL, SESSION_TTL
from ogk_server.settings import canonical_origin

SESSION_COOKIE = "__Host-ogk_sid"  # the browser refuses this name from another subdomain or over http
_OLD_SESSION_COOKIE = "ogk_sid"  # the name before T-124: only ever expired, never read
MFA_COOKIE = "__Host-ogk_mfa"  # the pending second step of a login (T-099); never accepted as a session
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})  # every other method must pass the CSRF check
_SESSION_ATTRS = "Path=/; HttpOnly; Secure; SameSite=Lax"
_MFA_ATTRS = "Path=/; HttpOnly; Secure; SameSite=Strict"


class CsrfFailed(Exception):
    """403 ``csrf_failed``: missing or wrong ``X-CSRF-Token``, or an ``Origin`` that is not the dashboard's."""


def new_session_id() -> tuple[str, str]:
    """``(sid, sha256_hex)``: the cookie gets ``sid`` (256 random bits), the database the hash."""
    sid = secrets.token_urlsafe(32)
    return sid, hash_session_id(sid)


def hash_session_id(sid: str) -> str:
    return hashlib.sha256(sid.encode()).hexdigest()


def new_csrf_secret() -> str:
    """The per-session synchronizer token (43 characters, fits ``session.csrf_secret``)."""
    return secrets.token_urlsafe(32)


class SessionIdService:
    """Implements ``application.ports.SessionIds`` with the functions above."""

    def new(self) -> tuple[str, str]:
        return new_session_id()

    def hash(self, sid: str) -> str:
        return hash_session_id(sid)

    def new_csrf_secret(self) -> str:
        return new_csrf_secret()


def csrf_matches(expected: str, given: str | None) -> bool:
    """Constant-time comparison of the session's token with the ``X-CSRF-Token`` header."""
    return given is not None and hmac.compare_digest(expected.encode(), given.encode())


def session_cookie(sid: str) -> str:
    """``Set-Cookie`` value of a new session, exactly as 03 §3.4."""
    return f"{SESSION_COOKIE}={sid}; {_SESSION_ATTRS}; Max-Age={int(SESSION_TTL.total_seconds())}"


def clear_session_cookie() -> str:
    """``Set-Cookie`` value that makes the browser drop the session cookie (logout)."""
    return f"{SESSION_COOKIE}=; {_SESSION_ATTRS}; Max-Age=0"


def expire_old_session_cookie() -> str:
    """Sent with every login and logout: a browser from before T-124 forgets its dead ``ogk_sid``."""
    return f"{_OLD_SESSION_COOKIE}=; {_SESSION_ATTRS}; Max-Age=0"


def mfa_cookie(ticket: str) -> str:
    """``Set-Cookie`` value of the pending second step (5 minutes)."""
    return f"{MFA_COOKIE}={ticket}; {_MFA_ATTRS}; Max-Age={int(MFA_TTL.total_seconds())}"


def clear_mfa_cookie() -> str:
    return f"{MFA_COOKIE}=; {_MFA_ATTRS}; Max-Age=0"


def origin_matches(origin: str | None, referer: str | None, public_origin: str) -> bool:
    """CSRF origin check (04 §5.6): ``Origin`` must equal ``OGK_PUBLIC_ORIGIN``.

    Without ``Origin``, the origin part of ``Referer`` must; with neither, the request is refused.
    A present but different ``Origin`` (``null`` included) is refused even if ``Referer`` matches.
    """
    if origin is not None:
        return hmac.compare_digest(origin.encode(), public_origin.encode())
    if not referer:
        return False
    try:
        parts = urlsplit(referer)
    except ValueError:
        return False
    return canonical_origin(f"{parts.scheme}://{parts.netloc}") == public_origin
