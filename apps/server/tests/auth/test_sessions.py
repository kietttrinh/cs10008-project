"""Session ids, CSRF secrets, cookie strings (03 §3.4) and the Origin check (04 §5.6).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import hashlib
import re

import pytest
from ogk_server.auth.sessions import (
    clear_session_cookie,
    csrf_matches,
    expire_old_session_cookie,
    hash_session_id,
    new_csrf_secret,
    new_session_id,
    origin_matches,
    session_cookie,
)

ORIGIN = "https://ogk.example"


def test_session_id_is_256_random_bits_and_only_its_hash_is_kept() -> None:
    sid, sid_hash = new_session_id()
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", sid)  # 32 bytes, base64url
    assert sid_hash == hashlib.sha256(sid.encode()).hexdigest() == hash_session_id(sid)
    assert sid not in sid_hash


def test_session_ids_and_csrf_secrets_are_fresh_every_time() -> None:
    assert len({new_session_id()[0] for _ in range(50)}) == 50
    assert len({new_csrf_secret() for _ in range(50)}) == 50
    assert len(new_csrf_secret()) <= 64  # session.csrf_secret is String(64)


def test_session_cookie_is_exactly_as_03_3_4() -> None:
    assert session_cookie("abc") == "__Host-ogk_sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200"


def test_f5_the_old_cookie_name_is_expired() -> None:
    """T-124: a browser drops it only if Path and Secure match how it was set."""
    assert expire_old_session_cookie() == "ogk_sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"


def test_logout_cookie_has_the_same_attributes_and_max_age_0() -> None:
    assert clear_session_cookie() == "__Host-ogk_sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"


@pytest.mark.parametrize(("given", "ok"), [("s3cret", True), ("s3creT", False), ("", False), (None, False)])
def test_csrf_matches(given: str | None, ok: bool) -> None:
    assert csrf_matches("s3cret", given) is ok


@pytest.mark.parametrize(
    ("origin", "referer", "ok"),
    [
        (ORIGIN, None, True),
        (ORIGIN, "https://evil.example/x", True),  # Origin wins when present
        ("https://evil.example", None, False),
        ("https://evil.example", ORIGIN + "/login", False),  # a wrong Origin is not saved by Referer
        ("null", ORIGIN + "/login", False),  # sandboxed iframe / privacy redirect
        ("https://ogk.example:443", None, False),  # browsers never send the default port
        ("http://ogk.example", None, False),
        (None, ORIGIN + "/children/1?tab=quota", True),
        (None, ORIGIN, True),
        (None, "https://ogk.example.evil.example/", False),
        (None, "https://evil.example/?next=https://ogk.example", False),
        (None, "https://OGK.example/login", True),  # same origin once canonical
        (None, "not a url", False),
        (None, "", False),
        (None, None, False),  # neither header: refused (04 §5.6)
    ],
)
def test_origin_matches(origin: str | None, referer: str | None, ok: bool) -> None:
    assert origin_matches(origin, referer, ORIGIN) is ok
