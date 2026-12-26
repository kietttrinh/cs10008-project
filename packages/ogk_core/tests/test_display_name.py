"""``validate_display_name`` (spec T-085 §3.6, NT4): the name a child sees as "set by".

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import unicodedata

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_core.protocol.display_name import (
    MAX_LEN,
    DisplayNameError,
    validate_display_name,
)

ACCEPTED = [
    "Mẹ",
    "Bố mẹ",
    "Mum & Dad",
    "Đức",
    "Ông bà Năm",
    "Bà (ngoại)",
    "O'Neil",
    "Anh-Thư",
    "Mr. 2",
    "Bố mẹ 4 bé",
    "Ba 789",
    "Bố 9 Khoa",  # review #145 round 2: "9" no longer reads as "g" ("bo9khoa" held "ogk")
    "Nhà số 9 Kim",
    "Cô 9K",
    "H3th0n9",  # the accepted trade-off of dropping "9"
]


@pytest.mark.parametrize("name", ACCEPTED)
def test_f5_display_name_rule_accepts_vietnamese_and_english(name: str) -> None:
    assert validate_display_name(name) == unicodedata.normalize("NFC", name)


def test_f5_display_name_rule_returns_nfc() -> None:
    decomposed = unicodedata.normalize("NFD", "Mẹ")
    assert decomposed != "Mẹ"
    assert validate_display_name(decomposed) == "Mẹ"


@pytest.mark.parametrize(
    "name",
    [
        "",
        " ",
        " Mẹ",
        "Mẹ ",
        "Bố  mẹ",
        "a" * (MAX_LEN + 1),
        "&-'.()",  # no letter or digit
        "Mẹ\u200b",  # zero-width space
        "\u202eMẹ",  # right-to-left override
        "M\u00ade",  # soft hyphen
        "Bố\u3000mẹ",  # ideographic space
        "\u115f",
        "\u1160a",
        "\u2800a",
        "\u3164a",
        "\uffa0a",
        "Mẹ\n",
        "Mẹ\t",
        "ᴏk",  # Latin small capital
        "ıa",  # dotless i
        "øa",
        "Ｏa",  # fullwidth
        "Müller",  # U+0308 is not one of the eight Vietnamese marks
        "Ça",
        "Mẹ!",
        "a_b",
        "a@b",
    ],
)
def test_f5_display_name_rule_refuses_invalid(name: str) -> None:
    with pytest.raises(DisplayNameError) as caught:
        validate_display_name(name)
    assert caught.value.code == "invalid"


def test_f5_display_name_rule_max_length_counts_nfc_code_points() -> None:
    assert validate_display_name("ệ" * MAX_LEN) == "ệ" * MAX_LEN


@pytest.mark.parametrize("name", ["ОGК", "ΟGΚ", "Мẹ"])
def test_display_name_homoglyph_ogk_rejected(name: str) -> None:
    with pytest.raises(DisplayNameError):
        validate_display_name(name)


def test_display_name_mixed_script_rejected() -> None:
    with pytest.raises(DisplayNameError):
        validate_display_name("Mẹ Анна")


@pytest.mark.parametrize(
    "name",
    [
        "OGK",
        "ogk",
        "O.G.K",
        "0GK",
        "System",
        "5ystem",
        "Hệ thống",
        "he thong",
        "OGK Support",
        "Hệ thống OGK",
        "Bố mẹ (OGK)",
        "Thế Thông",  # accepted limit: "hethong" once the spaces are gone
        "Sys7em",  # review #145: "7" reads as "t" too
        "H3th0ng",
        "5y5t3m",
    ],
)
def test_display_name_contains_reserved_rejected(name: str) -> None:
    with pytest.raises(DisplayNameError) as caught:
        validate_display_name(name)
    assert caught.value.code == "reserved"


@pytest.mark.parametrize("mark", ["\u0338", "\u0335", "\u0336", "\u0308", "\u0327"])
def test_display_name_overlay_marks_rejected(mark: str) -> None:
    with pytest.raises(DisplayNameError) as caught:
        validate_display_name("O" + mark + "an")
    assert caught.value.code == "invalid"


def test_f5_display_name_rule_refuses_three_marks_on_one_letter() -> None:
    with pytest.raises(DisplayNameError):
        validate_display_name("e\u0323\u0302\u0301")


def test_f5_display_name_rule_refuses_non_string() -> None:
    with pytest.raises(DisplayNameError):
        validate_display_name(42)  # type: ignore[arg-type]


_ALLOWED_MARKS = {"\u0300", "\u0301", "\u0302", "\u0303", "\u0306", "\u0309", "\u031b", "\u0323"}


@given(st.text(max_size=40))
def test_f5_display_name_accepted_is_visible(text: str) -> None:
    """Whatever is accepted uses only the allowed characters and has a letter or a digit."""
    try:
        name = validate_display_name(text)
    except DisplayNameError:
        return
    assert 1 <= len(name) <= MAX_LEN
    assert any(ch.isalnum() for ch in name)
    for ch in unicodedata.normalize("NFD", name):
        assert (ch.isascii() and (ch.isalnum() or ch in " &-'.()")) or ch in _ALLOWED_MARKS or ch in "Đđ"
