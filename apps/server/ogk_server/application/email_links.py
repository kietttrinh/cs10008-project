"""One-time link tokens and links, shared by signup and password reset (spec T-085 §3.13, §3.15).

``token = secrets.token_urlsafe(32)``: 256 bits, 43 characters. Only ``SHA-256(token)`` is stored:
the token has full entropy, so a fast hash is enough, and a leaked database holds no usable link.
The link is built from ``OGK_PUBLIC_ORIGIN`` only, never from the request's ``Host`` (host header
injection), and carries the token in the fragment, which browsers never send to the server.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import hashlib
import re
import secrets

_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


def new_token() -> tuple[str, str]:
    """``(token, sha256_hex)``: the mail gets the token, the database the hash."""
    token = secrets.token_urlsafe(32)
    return token, token_hash(token)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def well_formed_token(token: str) -> bool:
    """The shape of ``token_urlsafe(32)``; anything else is answered like an unknown token."""
    return _TOKEN.fullmatch(token) is not None


def build_link(public_origin: str, path: str, token: str) -> str:
    return f"{public_origin}{path}#t={token}"
