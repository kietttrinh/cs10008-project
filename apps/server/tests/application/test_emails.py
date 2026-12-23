"""normalise_email and the email shape check (spec T-085 §3.5, used by T-050 login).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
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


@pytest.mark.parametrize("raw", ["ß\u0301@example.test", "ẞ\u0301@example.test", "ǰ\u0323@example.test"])
def test_normalise_email_is_idempotent_after_casefold(raw: str) -> None:
    """Review #145 round 2, should-fix 3: ``casefold`` can undo NFKC (``ß`` + U+0301 gave ``s s◌́`` once and
    ``sś`` twice), so signup and reset (which normalise, then hash) disagreed with login (hash only)."""
    once = normalise_email(raw)
    assert normalise_email(once) == once


@given(st.text(max_size=12))
def test_normalise_email_is_idempotent_property(raw: str) -> None:
    once = normalise_email(raw)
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


@pytest.mark.parametrize(
    "email",
    [
        "x<attacker@evil.example>",
        "root,postmaster,a@evil.example",
        "a@b.example,root",
        "victim@school.example,",
        "victim@school.example;",
        '"a"@ogk.example',
        "a(comment)@ogk.example",
        "a@[127.0.0.1]",
        "a:b@ogk.example",
        "a\\b@ogk.example",
    ],
)
def test_email_shape_rejects_header_syntax(email: str) -> None:
    """Sec-review M1 (T-085): only a plain address, so the mail goes to exactly the address hashed."""
    assert not is_valid_email(normalise_email(email))


@pytest.mark.parametrize(
    "email",
    [
        "=?utf-8?q?victim?=@example.test",
        "victim@=?utf-8?q?example.test?=",
        "a@=?utf-8?q?x.test=2c_b=40evil.example?=",
        "a=?b@example.test",
        "a@example.test.",  # trailing dot: the header registry turns it into ``<>``
        "a@.example.test",
        "a@example..test",
        "a@-example.test",
        "a@example-.test",
        "a@exa_mple.test",
        "a@bücher.example",  # IDN U-label: SMTP would need SMTPUTF8
        "a@" + "x" * 64 + ".test",  # a label over 63 characters
    ],
)
def test_email_shape_rejects_encoded_words_and_non_ldh_domains(email: str) -> None:
    """Review #145 B1: every accepted address reaches SMTP exactly as it was hashed."""
    assert not is_valid_email(normalise_email(email))


@pytest.mark.parametrize("email", ["a@x-y.example", "a=b@example.test", "a?b@example.test", "a@" + "x" * 63 + ".test"])
def test_email_shape_keeps_plain_addresses(email: str) -> None:
    assert is_valid_email(normalise_email(email))
