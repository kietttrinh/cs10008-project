"""normalise_email and the email shape check (spec T-085 §3.5, used by T-050 login).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import pytest
from ogk_server.application.emails import is_valid_email, normalise_email


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Lan@OGK.example", "lan@ogk.example"),
        ("  lan@ogk.example\t", "lan@ogk.example"),
        ("ｌａｎ@ogk.example", "lan@ogk.example"),  # full-width letters (NFKC)
        ("STRASSE@ogk.example", "strasse@ogk.example"),
        ("straße@ogk.example", "strasse@ogk.example"),  # casefold, not lower
    ],
)
def test_normalise_email(raw: str, expected: str) -> None:
    assert normalise_email(raw) == expected


def test_normalise_email_is_idempotent() -> None:
    once = normalise_email(" Ｌan@OGK.Example ")
    assert normalise_email(once) == once


@pytest.mark.parametrize("email", ["lan@ogk.example", "a@b", "mẹ.lan@ogk.example", "x+tag@ogk.test"])
def test_valid_emails(email: str) -> None:
    assert is_valid_email(normalise_email(email))


@pytest.mark.parametrize(
    "email",
    [
        "",
        "lan",
        "@ogk.example",
        "lan@",
        "lan@@ogk.example",
        "lan@a@ogk.example",
        "lan @ogk.example",
        "lan x@ogk.example",  # no-break space
        "lan​@ogk.example",  # zero-width space (format character)
        "lan\x00@ogk.example",
        "a" * 243 + "@ogk.example",  # 255 bytes
        "ệ" * 81 + "@ogk.example",  # 81 characters, but 243 + 12 = 255 UTF-8 bytes
    ],
)
def test_invalid_emails(email: str) -> None:
    assert not is_valid_email(normalise_email(email))


def test_254_bytes_is_the_limit() -> None:
    assert is_valid_email("a" * 242 + "@ogk.example")
