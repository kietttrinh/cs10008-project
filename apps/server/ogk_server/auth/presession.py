"""CSRF before login (spec T-085 §3.7, T-050 D11): a token bound to a cookie, a form and a time.

Before login there is no session, hence no ``csrf_secret``. A page that holds an anonymous form
(the login page here; T-085 adds four) sets the cookie ``__Host-ogk_pre`` = a random nonce and
embeds ``token = b64url(issued) "." b64url(HMAC-SHA256(csrf_key, purpose|nonce|issued))``, where
``issued`` is the server's **monotonic** time in whole seconds. The ``POST`` recomputes the HMAC
from the cookie and its own purpose. A token of another form, older than one hour, or from the
future is refused. ``csrf_key`` lives only in RAM: a restart expires the open pages (reload).

Owner: SV-Server · Task: T-050 (login), T-085 (the four signup and reset forms)
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets

from ogk_core.domain.clock import Clock

PRE_COOKIE = "__Host-ogk_pre"
PRE_TTL_SEC = 3600
LOGIN = "login"
SIGNUP_REQUEST = "signup-request"  # the four anonymous forms of T-085 (spec T-085 §3.7)
SIGNUP_CONFIRM = "signup-confirm"
RESET_REQUEST = "reset-request"
RESET_CONFIRM = "reset-confirm"
ALL_PURPOSES = frozenset({LOGIN, SIGNUP_REQUEST, SIGNUP_CONFIRM, RESET_REQUEST, RESET_CONFIRM})
_NONCE_LEN = 32
_ISSUED_LEN = 8
_PRE_ATTRS = "Path=/; HttpOnly; Secure; SameSite=Strict"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str, length: int) -> bytes | None:
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == length and _b64(raw) == text else None  # one spelling per value


class PreSessionCsrf:
    """Issues and checks pre-session tokens for a fixed set of form purposes."""

    def __init__(self, clock: Clock, purposes: frozenset[str] = frozenset({LOGIN}), key: bytes | None = None) -> None:
        self._clock = clock
        self._purposes = purposes
        self._key = key if key is not None else secrets.token_bytes(32)  # RAM only (spec T-085 §3.7)

    def __repr__(self) -> str:
        return f"PreSessionCsrf(purposes={sorted(self._purposes)})"

    def issue(self, purpose: str) -> tuple[str, str]:
        """``(cookie_value, token)`` for a page holding the form of ``purpose``."""
        self._known(purpose)
        nonce = secrets.token_bytes(_NONCE_LEN)
        issued = int(self._clock.monotonic()).to_bytes(_ISSUED_LEN, "big")
        return _b64(nonce), f"{_b64(issued)}.{_b64(self._mac(purpose, nonce, issued))}"

    def verify(self, purpose: str, cookie: str | None, token: str | None) -> int | None:
        """Age of the token in seconds if it is valid for this form and cookie; None otherwise."""
        self._known(purpose)
        if cookie is None or token is None or token.count(".") != 1:
            return None
        issued_text, mac_text = token.split(".")
        nonce, issued, mac = _unb64(cookie, _NONCE_LEN), _unb64(issued_text, _ISSUED_LEN), _unb64(mac_text, 32)
        if nonce is None or issued is None or mac is None:
            return None
        if not hmac.compare_digest(mac, self._mac(purpose, nonce, issued)):
            return None
        age = int(self._clock.monotonic()) - int.from_bytes(issued, "big")
        return age if 0 <= age <= PRE_TTL_SEC else None

    @staticmethod
    def cookie(value: str) -> str:
        """``Set-Cookie`` value of the pre-session cookie (``__Host-``: Secure, Path=/, no Domain)."""
        return f"{PRE_COOKIE}={value}; {_PRE_ATTRS}; Max-Age={PRE_TTL_SEC}"

    @staticmethod
    def clear_cookie() -> str:
        return f"{PRE_COOKIE}=; {_PRE_ATTRS}; Max-Age=0"

    def _known(self, purpose: str) -> None:
        if purpose not in self._purposes:
            raise ValueError(f"unknown pre-session purpose {purpose!r}")

    def _mac(self, purpose: str, nonce: bytes, issued: bytes) -> bytes:
        return hmac.new(self._key, purpose.encode() + b"|" + nonce + b"|" + issued, hashlib.sha256).digest()
